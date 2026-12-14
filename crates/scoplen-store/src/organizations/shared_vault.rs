// SPDX-License-Identifier: AGPL-3.0-only
//! Transaction-current authority and key lifecycle for Organization-owned Shared vaults.

use scoplen_api::sync::{
    MAX_SYNC_VAULT_KEY_EPOCHS, MAX_SYNC_VAULT_RECIPIENTS, SessionVault, SyncAddVaultMemberRequest,
    SyncAddVaultMemberResponse, SyncChangesQuery, SyncCreateVaultRequest, SyncCreateVaultResponse,
    SyncPublishVaultEpochRequest, SyncPublishVaultEpochResponse, SyncReadLimits,
    SyncSharedObjectAuthor, SyncSharedVaultKey, SyncSharedVaultKeyDelivery,
    SyncSharedVaultKeyPublication, SyncVaultRecipient, SyncVaultRecipientsResponse, VaultKind,
};
use scoplen_crypto::{
    DeviceCertificate, ObjectEnvelope, SharedObjectAuthorityContext, SharedObjectAuthorityReceipt,
    SharedVaultAuthorityContext, SharedVaultAuthorityReceipt, SharedVaultKeyWrap,
    SharedVaultWrapContext, SharedVaultWrapOperation, SharedVaultWrapParty,
};
use sqlx::{Postgres, Row, Sqlite, Transaction};

use super::{
    CurrentPrincipal, OrganizationStoreError as Error, PostgresStore, SqliteStore, Uuid,
    actor_audit, append_audit_event_in_postgres_transaction, append_audit_event_in_transaction,
    lock_postgres, lock_sqlite, now_ms, postgres_actor, postgres_principal, sqlite_actor,
    sqlite_principal,
};
use crate::{
    kms::LocalAuditSigner,
    sync::{
        ChangePage, DeviceId, ObjectId, ObjectWrite, SharedVaultAccess, SyncChange, SyncStoreError,
        VaultId,
    },
};

pub(crate) struct SharedObjectWriter {
    organization: Uuid,
    membership: Uuid,
    admission: Uuid,
    root: [u8; 32],
    certificate: DeviceCertificate,
    certificate_bytes: Vec<u8>,
}

fn author_id(bytes: &[u8]) -> Result<Uuid, SyncStoreError> {
    Uuid::from_slice(bytes).map_err(|_| SyncStoreError::CorruptRow("shared object author"))
}

fn author_certificate(bytes: &[u8]) -> Result<DeviceCertificate, SyncStoreError> {
    let certificate = DeviceCertificate::decode(bytes)
        .map_err(|_| SyncStoreError::CorruptRow("shared object author certificate"))?;
    if !certificate.encode().is_ok_and(|canonical| canonical == bytes) {
        return Err(SyncStoreError::CorruptRow("shared object author certificate"));
    }
    Ok(certificate)
}

fn data_access_error(error: Error) -> SyncStoreError {
    match error {
        Error::NotFound => SyncStoreError::VaultNotFound,
        Error::AuthenticationRequired => SyncStoreError::AuthenticationRequired,
        _ => SyncStoreError::AuthorizationUnavailable,
    }
}

/// Fixed failures from the native Shared vault creation transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SharedVaultCreateError {
    #[error(transparent)]
    Organization(#[from] Error),
    #[error("the Account has reached its shared vault limit")]
    QuotaExceeded,
}

impl From<sqlx::Error> for SharedVaultCreateError {
    fn from(error: sqlx::Error) -> Self {
        Error::from(error).into()
    }
}

/// Public failure classes for adding a native Membership to a Shared vault.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SharedVaultAdmissionError {
    #[error(transparent)]
    Organization(#[from] Error),
    #[error("the shared vault requires a new epoch before admission")]
    RotationRequired,
    #[error("the shared vault quota would be exceeded")]
    QuotaExceeded(&'static str),
}

impl From<sqlx::Error> for SharedVaultAdmissionError {
    fn from(error: sqlx::Error) -> Self {
        Error::from(error).into()
    }
}

/// Public failure classes for publishing a complete Shared vault epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SharedVaultEpochError {
    #[error(transparent)]
    Organization(#[from] Error),
    #[error("the requested epoch does not follow the current epoch {0}")]
    EpochConflict(u64),
    #[error("the shared vault key response limit would be exceeded")]
    KeyResponseLimit,
}

impl From<sqlx::Error> for SharedVaultEpochError {
    fn from(error: sqlx::Error) -> Self {
        Error::from(error).into()
    }
}

struct AdmittedRecipient {
    publication: SyncVaultRecipient,
    admission_id: Uuid,
}

fn sqlite_shared_quota(
    _: &mut Transaction<'_, Sqlite>,
    _: [u8; 16],
) -> std::future::Ready<Result<(), Error>> {
    std::future::ready(Ok(()))
}

async fn postgres_shared_quota(
    tx: &mut Transaction<'_, Postgres>,
    account: [u8; 16],
) -> Result<(), Error> {
    crate::sync::lock_account_postgres(tx, account).await.map_err(|_| Error::StorageUnavailable)
}

fn wrap_party(recipient: &SyncVaultRecipient) -> SharedVaultWrapParty {
    SharedVaultWrapParty {
        account: recipient.account_id,
        membership: recipient.membership_id,
        revision: recipient.recipient_key_revision,
        signing_key: recipient.signing_public_key,
    }
}

fn key_publication(recipient: &SyncVaultRecipient) -> SyncSharedVaultKeyPublication {
    SyncSharedVaultKeyPublication {
        account_id: recipient.account_id,
        membership_id: recipient.membership_id,
        revision: recipient.recipient_key_revision,
        signing_public_key: recipient.signing_public_key,
        kem_public_key: recipient.kem_public_key,
    }
}

macro_rules! shared_vaults {
    ($store:ty, $db:ty, $begin:literal, $lock:ident, $actor:ident, $principal:ident,
     $audit:ident, $quota:ident, $page:ident, $versions:ident, $lock_data:ident) => {
        impl $store {
            async fn shared_data_participant(
                tx: &mut Transaction<'_, $db>, vault: VaultId, account: [u8; 16],
            ) -> Result<(u64, bool), SyncStoreError> {
                let row = sqlx::query::<$db>(
                    "SELECT s.key_epoch,v.rotation_pending FROM organization_shared_vaults o
                     JOIN sync_vaults v ON v.vault_id=o.vault_id AND v.kind='shared'
                     JOIN organization_shared_vault_recipients r ON r.vault_id=o.vault_id AND r.organization_id=o.organization_id
                     JOIN organization_memberships m ON m.id=r.membership_id AND m.organization_id=o.organization_id AND m.account_id=r.account_id AND m.status='active'
                     JOIN organization_shared_vault_admissions a ON a.vault_id=r.vault_id AND a.account_id=r.account_id AND a.membership_id=r.membership_id
                     JOIN sync_vault_members s ON s.vault_id=r.vault_id AND s.account_id=r.account_id AND s.role IN ('admin','member')
                     JOIN organization_shared_vault_key_evidence e ON e.vault_id=a.vault_id AND e.account_id=a.account_id AND e.admission_id=a.admission_id AND e.epoch=s.key_epoch
                     WHERE o.vault_id=$1 AND r.account_id=$2",
                ).bind(vault.as_slice()).bind(account.as_slice()).fetch_optional(&mut **tx).await?
                 .ok_or(SyncStoreError::VaultNotFound)?;
                let epoch = u64::try_from(row.try_get::<i64,_>("key_epoch")?)
                    .ok().filter(|epoch| *epoch>0).ok_or(SyncStoreError::AuthorizationUnavailable)?;
                Ok((epoch,row.try_get("rotation_pending")?))
            }

            pub(crate) async fn authorize_shared_data_tx(
                tx: &mut Transaction<'_, $db>, vault: VaultId, access: SharedVaultAccess<'_>,
            ) -> Result<(u64,bool), SyncStoreError> {
                $lock(tx, &access.device.account_id, false).await.map_err(data_access_error)?;
                $actor(tx, access.device, access.expires_at).await.map_err(data_access_error)?;
                let org = sqlx::query_scalar::<$db, Vec<u8>>(
                    "SELECT organization_id FROM organization_shared_vaults WHERE vault_id=$1",
                ).bind(vault.as_slice()).fetch_optional(&mut **tx).await?.ok_or(SyncStoreError::VaultNotFound)?;
                let organization = Uuid::from_slice(&org).map_err(|_| SyncStoreError::AuthorizationUnavailable)?;
                Self::lock_team(tx, organization).await.map_err(data_access_error)?;
                Self::shared_data_participant(tx, vault, access.device.account_id).await
            }

            pub(crate) async fn authorize_shared_write_tx(
                tx: &mut Transaction<'_, $db>, vault: VaultId, access: SharedVaultAccess<'_>, writes: &[ObjectWrite],
            ) -> Result<std::collections::BTreeMap<DeviceId, SharedObjectWriter>, SyncStoreError> {
                let mut signers = std::collections::BTreeMap::new();
                for write in writes {
                    let device = write.signer_device_id.ok_or(SyncStoreError::InvalidSharedEnvelope)?;
                    if let std::collections::btree_map::Entry::Vacant(entry) = signers.entry(device) {
                        let bytes = sqlx::query_scalar::<$db, Vec<u8>>(
                            "SELECT account_id FROM identity_devices WHERE device_id=$1",
                        ).bind(device.as_slice()).fetch_optional(&mut **tx).await?;
                        let account = bytes.map(<[u8;16]>::try_from).transpose()
                            .map_err(|_| SyncStoreError::AuthorizationUnavailable)?;
                        entry.insert(account);
                    }
                }
                let mut accounts = signers.values().copied().flatten().collect::<Vec<_>>();
                accounts.push(access.device.account_id);
                accounts.sort_unstable();
                accounts.dedup();
                for account in &accounts {
                    $lock(tx, account, false).await.map_err(data_access_error)?;
                }
                let (epoch, pending) = Self::authorize_shared_data_tx(tx, vault, access).await?;
                if pending {
                    return Err(SyncStoreError::RotationRequired);
                }
                for account in accounts.into_iter().filter(|account| *account != access.device.account_id) {
                    let (signer_epoch, _) = Self::shared_data_participant(tx, vault, account).await.map_err(|error| {
                        if matches!(error, SyncStoreError::VaultNotFound) { SyncStoreError::AccessDenied } else { error }
                    })?;
                    if signer_epoch != epoch {
                        return Err(SyncStoreError::AuthorizationUnavailable);
                    }
                }
                let mut certificates = std::collections::BTreeMap::new();
                for (device, account) in signers {
                    let account = account.ok_or(SyncStoreError::AccessDenied)?;
                    let principal = $principal(tx, device).await
                        .map_err(|error| data_access_error(Error::from(error)))?.ok_or(SyncStoreError::AccessDenied)?;
                    if principal.account_id != account {
                        return Err(SyncStoreError::AccessDenied);
                    }
                    let row = sqlx::query::<$db>(
                        "SELECT o.organization_id, a.membership_id, a.admission_id,
                                i.account_signing_public_key, d.certificate
                         FROM organization_shared_vaults o
                         JOIN organization_shared_vault_admissions a ON a.vault_id=o.vault_id
                         JOIN identity_devices d ON d.account_id=a.account_id
                         JOIN identity_accounts i ON i.account_id=d.account_id
                         WHERE o.vault_id=$1 AND a.account_id=$2 AND d.device_id=$3",
                    ).bind(vault.as_slice()).bind(account.as_slice()).bind(device.as_slice())
                        .fetch_optional(&mut **tx).await?.ok_or(SyncStoreError::AuthorizationUnavailable)?;
                    let certificate_bytes: Vec<u8> = row.try_get("certificate")?;
                    let certificate = author_certificate(&certificate_bytes)?;
                    if certificate.signing_public_key.as_slice() != principal.signing_public_key.as_slice() {
                        return Err(SyncStoreError::AuthorizationUnavailable);
                    }
                    let root: Vec<u8> = row.try_get("account_signing_public_key")?;
                    certificates.insert(device, SharedObjectWriter {
                        organization: author_id(&row.try_get::<Vec<u8>,_>("organization_id")?)?,
                        membership: author_id(&row.try_get::<Vec<u8>,_>("membership_id")?)?,
                        admission: author_id(&row.try_get::<Vec<u8>,_>("admission_id")?)?,
                        root: root.try_into().map_err(|_| SyncStoreError::CorruptRow("writer Account root"))?,
                        certificate, certificate_bytes,
                    });
                }
                for write in writes {
                    let envelope = ObjectEnvelope::decode(&write.envelope).map_err(|_| SyncStoreError::InvalidSharedEnvelope)?;
                    let signer = envelope.signer_device_id.into_bytes();
                    if write.signer_device_id != Some(signer) || write.key_epoch != u64::from(envelope.key_epoch) {
                        return Err(SyncStoreError::InvalidSharedEnvelope);
                    }
                    let writer = certificates.get(&signer).ok_or(SyncStoreError::AccessDenied)?;
                    envelope.verify_signature(Uuid::from_bytes(vault), Uuid::from_bytes(write.object_id), &writer.certificate.signing_public_key)
                        .map_err(|_| SyncStoreError::InvalidSharedEnvelope)?;
                    if write.key_epoch != epoch {
                        return Err(SyncStoreError::EpochConflict { current_epoch: epoch });
                    }
                }
                Ok(certificates)
            }

            pub(crate) async fn recheck_shared_device_tx(
                tx: &mut Transaction<'_, $db>, access: SharedVaultAccess<'_>,
            ) -> Result<(), SyncStoreError> {
                $actor(tx, access.device, access.expires_at).await.map_err(data_access_error)
            }

            /// Read a shared change or snapshot page under the same transaction as current admission.
            /// # Errors
            /// Rejects a foreign or withdrawn admission, invalid cursor or unavailable storage.
            pub async fn read_shared_sync_page(
                &self, vault: VaultId, access: SharedVaultAccess<'_>, query: SyncChangesQuery,
                exclude_purged_cursor: bool, limits: SyncReadLimits,
            ) -> Result<ChangePage, SyncStoreError> {
                let mut tx = self.pool.begin_with($begin).await?;
                Self::authorize_shared_data_tx(&mut tx, vault, access).await?;
                crate::sync::$lock_data(&mut tx, vault).await?;
                let page = crate::sync::read::$page(&mut tx, vault, query.after, query.limit, exclude_purged_cursor, Some(limits)).await?;
                Self::recheck_shared_device_tx(&mut tx, access).await?;
                tx.commit().await?;
                Ok(page)
            }

            /// Serve encrypted retained versions under current Device and vault admission.
            /// # Errors
            /// Rejects a foreign or withdrawn admission, unknown object or unavailable storage.
            pub async fn read_shared_sync_versions(
                &self, vault: VaultId, access: SharedVaultAccess<'_>, object: ObjectId, limits: SyncReadLimits,
            ) -> Result<Vec<SyncChange>, SyncStoreError> {
                let mut tx = self.pool.begin_with($begin).await?;
                Self::authorize_shared_data_tx(&mut tx, vault, access).await?;
                crate::sync::$lock_data(&mut tx, vault).await?;
                let history = crate::sync::read::$versions(&mut tx, vault, object, Some(limits)).await?;
                Self::recheck_shared_device_tx(&mut tx, access).await?;
                tx.commit().await?;
                Ok(history)
            }

            pub(crate) async fn retain_shared_object_author(
                tx: &mut Transaction<'_, $db>, vault: VaultId, change: &SyncChange,
                writer: &SharedObjectWriter, signer: &LocalAuditSigner,
            ) -> Result<(), SyncStoreError> {
                let context = SharedObjectAuthorityContext {
                    organization: writer.organization,
                    vault: Uuid::from_bytes(vault),
                    object: Uuid::from_bytes(change.object_id),
                    sequence: change.sequence,
                    epoch: u32::try_from(change.key_epoch)
                        .map_err(|_| SyncStoreError::InvalidSharedEnvelope)?,
                    tombstone: change.tombstone,
                    writer_account: writer.certificate.account_id,
                    writer_membership: writer.membership,
                    writer_admission: writer.admission,
                    writer_device: writer.certificate.device_id,
                };
                let receipt = signer.issue_shared_object_author(
                    context, &writer.root, &writer.certificate, &change.envelope,
                ).map_err(|_| SyncStoreError::AuthorizationUnavailable)?.encode();
                sqlx::query::<$db>(
                    "INSERT INTO organization_shared_object_author_evidence (
                        vault_id, object_id, sequence, writer_membership_id, writer_admission_id,
                        writer_account_signing_key, device_certificate, authority_receipt
                     ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
                ).bind(vault.as_slice()).bind(change.object_id.as_slice())
                    .bind(i64::try_from(change.sequence).map_err(|_| SyncStoreError::SequenceExhausted)?)
                    .bind(writer.membership.as_bytes().as_slice()).bind(writer.admission.as_bytes().as_slice())
                    .bind(writer.root.as_slice()).bind(&writer.certificate_bytes).bind(receipt.as_slice())
                    .execute(&mut **tx).await?;
                Ok(())
            }

            /// Serve the exact proof for one eligible retained Shared version.
            /// # Errors
            /// Rejects withdrawn access, missing or retired versions, and corrupt evidence.
            pub async fn read_shared_object_author(
                &self, vault: VaultId, object: ObjectId, sequence: u64, access: SharedVaultAccess<'_>,
                trusted_audit: &[u8;32], limits: SyncReadLimits,
            ) -> Result<SyncSharedObjectAuthor, SyncStoreError> {
                let sql_sequence = i64::try_from(sequence).map_err(|_| SyncStoreError::VaultNotFound)?;
                let max_envelope = i64::try_from(limits.max_envelope_bytes)
                    .map_err(|_| SyncStoreError::AuthorizationUnavailable)?;
                let mut tx = self.pool.begin_with($begin).await?;
                Self::authorize_shared_data_tx(&mut tx, vault, access).await?;
                crate::sync::$lock_data(&mut tx, vault).await?;
                let row = sqlx::query::<$db>(
                    "SELECT o.organization_id, v.signer_device_id, v.key_epoch, v.tombstone,
                            CASE WHEN length(v.envelope) <= $4 THEN v.envelope END AS envelope,
                            e.writer_membership_id, e.writer_admission_id, e.writer_account_signing_key,
                            e.device_certificate, e.authority_receipt
                     FROM sync_object_versions v
                     JOIN organization_shared_vaults o ON o.vault_id=v.vault_id
                     LEFT JOIN organization_shared_object_author_evidence e
                       ON e.vault_id=v.vault_id AND e.object_id=v.object_id AND e.sequence=v.sequence
                     WHERE v.vault_id=$1 AND v.object_id=$2 AND v.sequence=$3
                       AND NOT EXISTS (SELECT 1 FROM sync_vault_retired_epochs r
                                       WHERE r.vault_id=v.vault_id AND r.epoch=v.key_epoch)",
                ).bind(vault.as_slice()).bind(object.as_slice()).bind(sql_sequence).bind(max_envelope)
                    .fetch_optional(&mut *tx).await?.ok_or(SyncStoreError::VaultNotFound)?;
                let proof_bytes: Vec<u8> = row.try_get::<Option<Vec<u8>>,_>("authority_receipt")?
                    .ok_or(SyncStoreError::CorruptRow("shared object author receipt"))?;
                let envelope = row.try_get::<Option<Vec<u8>>,_>("envelope")?
                    .ok_or(SyncStoreError::CorruptRow("shared object author envelope"))?;
                let proof = SyncSharedObjectAuthor {
                    writer_membership: author_id(&row.try_get::<Vec<u8>,_>("writer_membership_id")?)?,
                    writer_admission: author_id(&row.try_get::<Vec<u8>,_>("writer_admission_id")?)?,
                    writer_account_signing_key: row.try_get::<Vec<u8>,_>("writer_account_signing_key")?
                        .try_into().map_err(|_| SyncStoreError::CorruptRow("writer Account root"))?,
                    device_certificate: author_certificate(&row.try_get::<Vec<u8>,_>("device_certificate")?)?,
                    authority_receipt: SharedObjectAuthorityReceipt::decode(&proof_bytes)
                        .map_err(|_| SyncStoreError::CorruptRow("shared object author receipt"))?,
                };
                let context = SharedObjectAuthorityContext {
                    organization: author_id(&row.try_get::<Vec<u8>,_>("organization_id")?)?,
                    vault: Uuid::from_bytes(vault),
                    object: Uuid::from_bytes(object),
                    sequence,
                    epoch: u32::try_from(row.try_get::<i64,_>("key_epoch")?)
                        .map_err(|_| SyncStoreError::CorruptRow("shared object author epoch"))?,
                    tombstone: row.try_get("tombstone")?,
                    writer_account: proof.device_certificate.account_id,
                    writer_membership: proof.writer_membership,
                    writer_admission: proof.writer_admission,
                    writer_device: author_id(&row.try_get::<Vec<u8>,_>("signer_device_id")?)?,
                };
                proof.authority_receipt.verify(
                    context, &proof.writer_account_signing_key, &proof.device_certificate,
                    &envelope, trusted_audit,
                ).map_err(|_| SyncStoreError::CorruptRow("shared object author signature"))?;
                Self::recheck_shared_device_tx(&mut tx, access).await?;
                tx.commit().await?;
                Ok(proof)
            }
            /// Create a Shared vault and its creator admission with audited authority evidence.
            ///
            /// The caller supplies its original verified sync-write Device principal and
            /// token expiry. The transaction checks current identity, the Owner Membership,
            /// Cedar, the reviewed Account publication and the exact vault key wrap before commit.
            ///
            /// # Errors
            /// Returns a fixed authority, conflict, quota, storage or unknown-commit failure.
            pub async fn create_organization_shared_vault(
                &self,
                expected: &CurrentPrincipal,
                expires_at: u64,
                request: &SyncCreateVaultRequest,
                audit_key: &LocalAuditSigner,
            ) -> Result<SyncCreateVaultResponse, SharedVaultCreateError> {
                request.validate().map_err(|_| Error::InvalidRequest)?;
                let mut tx = self.pool.begin_with($begin).await?;
                let account_id = expected.account_id;
                $lock(&mut tx, &account_id, false).await?;
                $quota(&mut tx, account_id).await?;
                $actor(&mut tx, expected, expires_at).await?;
                Self::lock_team(&mut tx, request.organization).await?;
                let now = now_ms()?;
                let wrap_context = Self::authorize_shared_vault_creation(
                    &mut tx, &account_id, request, now,
                ).await?;
                let wrap = SharedVaultKeyWrap::decode(&request.wrapped_vault_key)
                    .map_err(|_| Error::InvalidRequest)?;
                wrap.verify(&wrap_context).map_err(|_| Error::InvalidRequest)?;
                let party = wrap_context.author;
                let vault = request.vault_id.as_bytes().as_slice();
                let exists = sqlx::query_scalar::<$db, i64>(
                    "SELECT COUNT(*) FROM sync_vaults WHERE vault_id=$1",
                ).bind(vault).fetch_one(&mut *tx).await?;
                if exists != 0 { return Err(Error::Conflict.into()); }
                let count = sqlx::query_scalar::<$db, i64>(
                    "SELECT COUNT(*) FROM sync_vault_members m
                     JOIN sync_vaults v ON m.vault_id=v.vault_id
                     WHERE m.account_id=$1 AND v.kind='shared'",
                ).bind(account_id.as_slice()).fetch_one(&mut *tx).await?;
                if u64::try_from(count).map_err(|_| Error::StorageUnavailable)?
                    >= self.sync_cardinality_limits().max_shared_vaults_per_account
                {
                    return Err(SharedVaultCreateError::QuotaExceeded);
                }
                let inserted = sqlx::query::<$db>(
                    "INSERT INTO sync_vaults(vault_id,kind) VALUES ($1,'shared')
                     ON CONFLICT(vault_id) DO NOTHING",
                ).bind(vault).execute(&mut *tx).await?;
                if inserted.rows_affected() == 0 { return Err(Error::Conflict.into()); }

                let org = request.organization.as_bytes().as_slice();
                let account = account_id.as_slice();
                let membership = party.membership.as_bytes().as_slice();
                let admission = Uuid::now_v7();
                let admission_bytes = admission.as_bytes().as_slice();
                let wrapped_key = request.wrapped_vault_key.as_slice();
                sqlx::query::<$db>("INSERT INTO organization_shared_vaults(vault_id,organization_id)
                    VALUES ($1,$2)")
                    .bind(vault).bind(org).execute(&mut *tx).await?;
                sqlx::query::<$db>("INSERT INTO sync_vault_members(vault_id,account_id,role,key_epoch,wrapped_vault_key)
                    VALUES ($1,$2,'admin',1,$3)")
                    .bind(vault).bind(account).bind(wrapped_key).execute(&mut *tx).await?;
                sqlx::query::<$db>("INSERT INTO sync_vault_member_keys(vault_id,account_id,epoch,wrapped_vault_key)
                    VALUES ($1,$2,1,$3)")
                    .bind(vault).bind(account).bind(wrapped_key).execute(&mut *tx).await?;
                sqlx::query::<$db>("INSERT INTO organization_shared_vault_recipients(vault_id,organization_id,membership_id,account_id)
                    VALUES ($1,$2,$3,$4)")
                    .bind(vault).bind(org).bind(membership).bind(account).execute(&mut *tx).await?;
                sqlx::query::<$db>("INSERT INTO organization_shared_vault_admissions(vault_id,account_id,membership_id,admission_id)
                    VALUES ($1,$2,$3,$4)")
                    .bind(vault).bind(account).bind(membership).bind(admission_bytes).execute(&mut *tx).await?;
                let event = actor_audit(expected, serde_json::json!({
                    "action": "organization.shared_vault_created",
                    "organization_id": request.organization,
                    "account_id": party.account,
                    "membership_id": party.membership,
                    "vault_id": request.vault_id,
                    "admission_id": admission,
                    "at_ms": now,
                }))?;
                let event = $audit(&mut tx, request.organization.into_bytes(), &event, now)
                    .await.map_err(|_| Error::StorageUnavailable)?;
                let authority = SharedVaultAuthorityContext {
                    wrap: wrap_context, recipient_admission: admission,
                    author_kem_key: wrap_context.recipient_kem_key,
                };
                let receipt = audit_key.issue_shared_vault_authority(&authority, &wrap, event.sequence)
                    .map_err(|_| Error::StorageUnavailable)?.encode();
                sqlx::query::<$db>(
                    "INSERT INTO organization_shared_vault_key_evidence(
                         vault_id,account_id,epoch,admission_id,operation,author_account_id,author_membership_id,
                         author_key_revision,author_signing_key,author_kem_key,
                         recipient_key_revision,recipient_signing_key,recipient_kem_key,authority_receipt
                     ) VALUES ($1,$2,1,$3,1,$2,$4,$5,$6,$7,$5,$6,$7,$8)",
                ).bind(vault).bind(account).bind(admission_bytes).bind(membership)
                 .bind(party.revision.to_be_bytes().as_slice()).bind(party.signing_key.as_slice())
                 .bind(wrap_context.recipient_kem_key.as_slice())
                 .bind(receipt.as_slice()).execute(&mut *tx).await?;
                let response = SyncCreateVaultResponse { vault: SessionVault {
                    id: request.vault_id, kind: VaultKind::Shared { organization: request.organization },
                    seq: 0, key_epoch: 1, rotation_pending: false, organization: None,
                }};
                response.to_cbor().map_err(|_| Error::StorageUnavailable)?;
                $actor(&mut tx, expected, expires_at).await?;
                tx.commit().await.map_err(|_| Error::CommitOutcomeUnknown)?;
                Ok(response)
            }

            async fn authorize_shared_vault_creation(
                tx: &mut Transaction<'_, $db>,
                account_id: &[u8; 16],
                request: &SyncCreateVaultRequest,
                now: i64,
            ) -> Result<SharedVaultWrapContext, Error> {
                let organization = Self::read_organization_in_transaction(
                    tx, account_id, request.organization.as_bytes(),
                ).await?;
                if !organization.membership.roles.iter().any(|role| role == "owner") {
                    return Err(Error::PermissionDenied);
                }
                Self::authorize_organization_action(
                    tx, &organization, now, "manage_organization",
                ).await?;
                let bundle = sqlx::query::<$db>(
                    "SELECT b.revision,a.account_signing_public_key,a.account_kem_public_key
                     FROM sync_account_key_bundles b JOIN identity_accounts a
                       ON a.account_id=b.account_id WHERE b.account_id=$1",
                ).bind(account_id.as_slice()).fetch_optional(&mut **tx).await?.ok_or(Error::Conflict)?;
                let current_revision = u64::try_from(bundle.try_get::<i64, _>("revision")?)
                    .map_err(|_| Error::StorageUnavailable)?;
                if current_revision != request.creator_key_revision {
                    return Err(Error::Conflict);
                }
                let party = SharedVaultWrapParty {
                    account: Uuid::from_bytes(*account_id),
                    membership: organization.membership.id,
                    revision: current_revision,
                    signing_key: bundle.try_get::<Vec<u8>, _>("account_signing_public_key")?
                        .try_into().map_err(|_| Error::StorageUnavailable)?,
                };
                Ok(SharedVaultWrapContext {
                    operation: SharedVaultWrapOperation::Create,
                    organization: request.organization,
                    vault: request.vault_id,
                    epoch: 1,
                    author: party,
                    recipient: party,
                    recipient_kem_key: bundle.try_get::<Vec<u8>, _>("account_kem_public_key")?
                        .try_into().map_err(|_| Error::StorageUnavailable)?,
                })
            }

            /// List only Shared vault admissions held by the current native Device's Account.
            ///
            /// # Errors
            /// Returns current authentication or storage failure without a partial list.
            pub async fn list_organization_shared_vaults(
                &self, expected: &CurrentPrincipal, expires_at: u64,
            ) -> Result<Vec<SessionVault>, Error> {
                let mut tx = self.pool.begin().await?;
                let account_id = expected.account_id;
                $lock(&mut tx, &account_id, false).await?;
                $actor(&mut tx, expected, expires_at).await?;
                let rows = sqlx::query::<$db>(
                    "SELECT v.vault_id, r.organization_id, v.current_seq, m.key_epoch, v.rotation_pending
                     FROM organization_shared_vault_admissions a
                       JOIN organization_shared_vault_recipients r ON r.vault_id=a.vault_id AND r.account_id=a.account_id
                       JOIN organization_memberships member ON member.id=a.membership_id AND member.organization_id=r.organization_id
                       JOIN organizations o ON o.id=r.organization_id
                       JOIN sync_vaults v ON v.vault_id=r.vault_id
                       JOIN sync_vault_members m ON m.vault_id=r.vault_id AND m.account_id=a.account_id
                     WHERE a.account_id=$1 AND member.status='active' AND o.dissolved_at_ms IS NULL
                     ORDER BY v.vault_id",
                ).bind(account_id.as_slice()).fetch_all(&mut *tx).await?;
                let vaults = rows.iter().map(|row| {
                    let id = |column| Uuid::from_slice(&row.try_get::<Vec<u8>,_>(column)?)
                        .map_err(|_| Error::StorageUnavailable);
                    let number = |column| u64::try_from(row.try_get::<i64,_>(column)?)
                        .map_err(|_| Error::StorageUnavailable);
                    Ok(SessionVault {
                        id: id("vault_id")?,
                        kind: VaultKind::Shared { organization: id("organization_id")? },
                        seq: number("current_seq")?,
                        key_epoch: number("key_epoch")?,
                        rotation_pending: row.try_get("rotation_pending")?,
                        organization: None,
                    })
                }).collect::<Result<_,Error>>()?;
                $actor(&mut tx, expected, expires_at).await?;
                tx.commit().await?;
                Ok(vaults)
            }

            /// Read the roster and served epochs for a current vault administrator.
            ///
            /// # Errors
            /// Rejects missing membership, insufficient authority and incomplete key data.
            pub async fn shared_vault_recipient_roster(
                &self, expected: &CurrentPrincipal, expires_at: u64, vault: Uuid,
            ) -> Result<SyncVaultRecipientsResponse, Error> {
                let mut tx = self.pool.begin_with($begin).await?;
                $lock(&mut tx, &expected.account_id, false).await?;
                $actor(&mut tx, expected, expires_at).await?;
                let (organization, _, key_epoch, rotation_pending) =
                    Self::authorize_shared_vault_admin(&mut tx, &expected.account_id, vault).await?;
                let served_epochs = Self::shared_vault_served_epochs(&mut tx, vault, &expected.account_id).await?;
                let recipients = Self::shared_vault_current_recipients(&mut tx, organization, vault).await?
                    .into_iter().map(|recipient| recipient.publication).collect();
                let roster = SyncVaultRecipientsResponse { key_epoch, rotation_pending, served_epochs, recipients };
                roster.to_cbor().map_err(|_| Error::StorageUnavailable)?;
                $actor(&mut tx, expected, expires_at).await?;
                tx.commit().await?;
                Ok(roster)
            }

            async fn shared_vault_current_recipients(
                tx: &mut Transaction<'_, $db>, organization: Uuid, vault: Uuid,
            ) -> Result<Vec<AdmittedRecipient>, Error> {
                let rows = sqlx::query::<$db>(
                    "SELECT m.id,m.account_id,b.revision,i.account_signing_public_key,i.account_kem_public_key,a.admission_id
                     FROM organization_shared_vault_admissions a
                     JOIN organization_shared_vault_recipients r ON r.vault_id=a.vault_id AND r.account_id=a.account_id
                     JOIN organization_memberships m ON m.id=a.membership_id AND m.id=r.membership_id AND m.account_id=a.account_id
                     JOIN sync_vault_members member ON member.vault_id=a.vault_id AND member.account_id=a.account_id
                     LEFT JOIN sync_account_key_bundles b ON b.account_id=m.account_id
                     LEFT JOIN identity_accounts i ON i.account_id=m.account_id
                     WHERE a.vault_id=$1 AND m.organization_id=$2 AND m.status='active'
                     ORDER BY m.account_id LIMIT $3",
                ).bind(vault.as_bytes().as_slice()).bind(organization.as_bytes().as_slice())
                 .bind(i64::try_from(MAX_SYNC_VAULT_RECIPIENTS + 1).map_err(|_| Error::StorageUnavailable)?)
                 .fetch_all(&mut **tx).await?;
                rows.iter().map(|row| {
                    let publication = Self::shared_vault_recipient_from_row(row)?;
                    let admission_id = Uuid::from_slice(&row.try_get::<Vec<u8>,_>("admission_id")?)
                        .map_err(|_| Error::StorageUnavailable)?;
                    Ok(AdmittedRecipient { publication, admission_id })
                }).collect()
            }

            async fn shared_vault_served_epochs(
                tx: &mut Transaction<'_, $db>, vault: Uuid, account: &[u8; 16],
            ) -> Result<Vec<u64>, Error> {
                let epochs = sqlx::query_scalar::<$db, i64>(
                    "SELECT k.epoch FROM sync_vault_member_keys k
                     WHERE k.vault_id=$1 AND k.account_id=$2 AND NOT EXISTS (
                         SELECT 1 FROM sync_vault_retired_epochs e WHERE e.vault_id=k.vault_id AND e.epoch=k.epoch
                     ) ORDER BY k.epoch LIMIT $3",
                ).bind(vault.as_bytes().as_slice()).bind(account.as_slice())
                 .bind(i64::try_from(MAX_SYNC_VAULT_KEY_EPOCHS + 1).map_err(|_| Error::StorageUnavailable)?)
                 .fetch_all(&mut **tx).await?;
                if epochs.len() > MAX_SYNC_VAULT_KEY_EPOCHS {
                    return Err(Error::StorageUnavailable);
                }
                epochs.into_iter().map(|epoch| u64::try_from(epoch)
                    .map_err(|_| Error::StorageUnavailable)).collect()
            }

            /// Read a current Organization member's public key publication for review.
            ///
            /// # Errors
            /// Rejects missing or foreign members, insufficient authority and incomplete key data.
            pub async fn shared_vault_recipient(
                &self, expected: &CurrentPrincipal, expires_at: u64, vault: Uuid, membership: Uuid,
            ) -> Result<SyncVaultRecipient, Error> {
                let mut tx = self.pool.begin_with($begin).await?;
                $lock(&mut tx, &expected.account_id, false).await?;
                $actor(&mut tx, expected, expires_at).await?;
                let (organization, _, _, _) =
                    Self::authorize_shared_vault_admin(&mut tx, &expected.account_id, vault).await?;
                let recipient = Self::shared_vault_recipient_in_team(&mut tx, organization, membership).await?;
                $actor(&mut tx, expected, expires_at).await?;
                tx.commit().await?;
                Ok(recipient)
            }

            /// Read the current public keys of a distinct active teammate using a native Device.
            ///
            /// # Errors
            /// Rejects malformed identifiers, expired Device authority and unavailable publications.
            pub async fn teammate_key_publication(
                &self, expected: &CurrentPrincipal, expires_at: u64,
                organization: Uuid, membership: Uuid,
            ) -> Result<SyncVaultRecipient, Error> {
                if organization.get_version_num() != 7 || membership.get_version_num() != 7 {
                    return Err(Error::InvalidRequest);
                }
                let mut tx = self.pool.begin_with($begin).await?;
                $lock(&mut tx, &expected.account_id, false).await?;
                $actor(&mut tx, expected, expires_at).await?;
                Self::lock_team(&mut tx, organization).await?;
                let row = sqlx::query::<$db>(
                    "SELECT m.id,m.account_id,b.revision,i.account_signing_public_key,i.account_kem_public_key
                     FROM organization_memberships m
                     JOIN organization_memberships caller
                       ON caller.organization_id=m.organization_id AND caller.account_id=$3 AND caller.status='active'
                     JOIN sync_account_key_bundles b ON b.account_id=m.account_id
                     JOIN identity_accounts i ON i.account_id=m.account_id
                     WHERE m.id=$1 AND m.organization_id=$2 AND m.status='active' AND m.account_id<>caller.account_id",
                ).bind(membership.as_bytes().as_slice()).bind(organization.as_bytes().as_slice())
                 .bind(expected.account_id.as_slice()).fetch_optional(&mut *tx).await?.ok_or(Error::NotFound)?;
                let recipient = Self::shared_vault_recipient_from_row(&row)?;
                recipient.validate_for_membership(membership).map_err(|_| Error::StorageUnavailable)?;
                $actor(&mut tx, expected, expires_at).await?;
                tx.commit().await?;
                Ok(recipient)
            }

            async fn shared_vault_recipient_in_team(
                tx: &mut Transaction<'_, $db>, organization: Uuid, membership: Uuid,
            ) -> Result<SyncVaultRecipient, Error> {
                let row = sqlx::query::<$db>(
                    "SELECT m.id,m.account_id,b.revision,i.account_signing_public_key,i.account_kem_public_key
                     FROM organization_memberships m
                     LEFT JOIN sync_account_key_bundles b ON b.account_id=m.account_id
                     LEFT JOIN identity_accounts i ON i.account_id=m.account_id
                     WHERE m.id=$1 AND m.organization_id=$2 AND m.status='active'",
                ).bind(membership.as_bytes().as_slice()).bind(organization.as_bytes().as_slice())
                 .fetch_optional(&mut **tx).await?.ok_or(Error::NotFound)?;
                let recipient = Self::shared_vault_recipient_from_row(&row)?;
                recipient.validate_for_membership(membership).map_err(|_| Error::StorageUnavailable)?;
                Ok(recipient)
            }

            async fn authorize_shared_vault_admin(
                tx: &mut Transaction<'_, $db>, account: &[u8; 16], vault: Uuid,
            ) -> Result<(Uuid, Uuid, u64, bool), Error> {
                let vault = vault.as_bytes().as_slice();
                let org = sqlx::query_scalar::<$db, Vec<u8>>(
                    "SELECT organization_id FROM organization_shared_vaults WHERE vault_id=$1",
                ).bind(vault).fetch_optional(&mut **tx).await?.ok_or(Error::NotFound)?;
                let organization = Uuid::from_slice(&org).map_err(|_| Error::StorageUnavailable)?;
                Self::lock_team(tx, organization).await?;
                let row = sqlx::query::<$db>(
                    "SELECT m.id,member.role,member.key_epoch,v.rotation_pending
                     FROM organization_memberships m JOIN sync_vaults v ON v.vault_id=$1
                     LEFT JOIN organization_shared_vault_recipients r
                       ON r.vault_id=v.vault_id AND r.membership_id=m.id AND r.account_id=m.account_id
                     LEFT JOIN organization_shared_vault_admissions a
                       ON a.vault_id=r.vault_id AND a.account_id=r.account_id AND a.membership_id=m.id
                     LEFT JOIN sync_vault_members member ON member.vault_id=a.vault_id AND member.account_id=a.account_id
                     WHERE m.organization_id=$2 AND m.account_id=$3 AND m.status='active'",
                ).bind(vault).bind(org.as_slice()).bind(account.as_slice()).fetch_optional(&mut **tx)
                 .await?.ok_or(Error::NotFound)?;
                if row.try_get::<Option<String>,_>("role")?.as_deref() != Some("admin") {
                    return Err(Error::PermissionDenied);
                }
                let epoch = u64::try_from(row.try_get::<i64,_>("key_epoch")?)
                    .map_err(|_| Error::StorageUnavailable)?;
                let membership = Uuid::from_slice(&row.try_get::<Vec<u8>,_>("id")?)
                    .map_err(|_| Error::StorageUnavailable)?;
                Ok((organization, membership, epoch, row.try_get("rotation_pending")?))
            }

            fn shared_vault_recipient_from_row(row: &<$db as sqlx::Database>::Row) -> Result<SyncVaultRecipient, Error> {
                let id = |column| Uuid::from_slice(&row.try_get::<Vec<u8>,_>(column)?)
                    .map_err(|_| Error::StorageUnavailable);
                let key = |column| row.try_get::<Vec<u8>,_>(column)?.try_into()
                    .map_err(|_| Error::StorageUnavailable);
                Ok(SyncVaultRecipient {
                    membership_id: id("id")?,
                    account_id: id("account_id")?,
                    recipient_key_revision: u64::try_from(row.try_get::<i64,_>("revision")?)
                        .map_err(|_| Error::StorageUnavailable)?,
                    signing_public_key: key("account_signing_public_key")?,
                    kem_public_key: key("account_kem_public_key")?,
                })
            }

            /// Admit the exact reviewed Membership and every authenticated served epoch wrap.
            ///
            /// # Errors
            /// Rejects stale authority, key publications, epoch sets and exhausted quotas.
            pub async fn admit_organization_shared_vault_member(
                &self, expected: &CurrentPrincipal, expires_at: u64, vault: Uuid,
                request: &SyncAddVaultMemberRequest, signer: &LocalAuditSigner,
            ) -> Result<SyncAddVaultMemberResponse, SharedVaultAdmissionError> {
                request.validate().map_err(|_| Error::InvalidRequest)?;
                let mut tx = self.pool.begin_with($begin).await?;
                let account = *request.account_id.as_bytes();
                let mut key_locks = [expected.account_id, account];
                key_locks.sort_unstable();
                for id in &key_locks {
                    $lock(&mut tx, id, false).await?;
                }
                $quota(&mut tx, account).await?;
                $actor(&mut tx, expected, expires_at).await?;
                let (organization, author_member, key_epoch, rotation_pending) =
                    Self::authorize_shared_vault_admin(&mut tx, &expected.account_id, vault).await?;
                let recipient = Self::shared_vault_recipient_in_team(&mut tx, organization, request.membership_id).await?;
                if recipient.account_id != request.account_id {
                    return Err(Error::NotFound.into());
                }
                if rotation_pending {
                    return Err(SharedVaultAdmissionError::RotationRequired);
                }
                if recipient.recipient_key_revision != request.recipient_key_revision {
                    return Err(Error::Conflict.into());
                }
                let epochs = Self::shared_vault_served_epochs(&mut tx, vault, &expected.account_id).await?;
                if epochs.last().copied() != Some(key_epoch) {
                    return Err(Error::StorageUnavailable.into());
                }
                if !request.wrapped_keys.iter().map(|key| key.epoch).eq(epochs) {
                    return Err(Error::Conflict.into());
                }
                self.check_shared_vault_admission_capacity(&mut tx, vault, request.account_id).await?;
                let author = Self::shared_vault_recipient_in_team(&mut tx, organization, author_member).await?;
                let admission = Uuid::now_v7();
                let mut delivery = SyncSharedVaultKeyDelivery {
                    organization, vault_id: vault, account_id: request.account_id, membership_id: request.membership_id,
                    admission_id: admission, keys: Vec::with_capacity(request.wrapped_keys.len()),
                };
                let now = now_ms()?;
                let event = actor_audit(expected, serde_json::json!({
                    "action": "organization.shared_vault_member_admitted",
                    "organization_id": organization, "account_id": author.account_id,
                    "membership_id": author.membership_id, "vault_id": vault,
                    "recipient_account_id": request.account_id, "recipient_membership_id": request.membership_id,
                    "admission_id": admission, "at_ms": now,
                }))?;
                let audit = $audit(&mut tx, organization.into_bytes(), &event, now)
                    .await.map_err(|_| Error::StorageUnavailable)?;
                for key in &request.wrapped_keys {
                    let context = SharedVaultWrapContext {
                        operation: SharedVaultWrapOperation::Admit, organization, vault,
                        epoch: u32::try_from(key.epoch).map_err(|_| Error::StorageUnavailable)?,
                        author: wrap_party(&author), recipient: wrap_party(&recipient),
                        recipient_kem_key: recipient.kem_public_key,
                    };
                    let wrap = SharedVaultKeyWrap::decode(&key.wrapped_vault_key).map_err(|_| Error::InvalidRequest)?;
                    wrap.verify(&context).map_err(|_| Error::InvalidRequest)?;
                    let authority = SharedVaultAuthorityContext {
                        wrap: context, recipient_admission: admission, author_kem_key: author.kem_public_key,
                    };
                    let receipt = signer.issue_shared_vault_authority(&authority, &wrap, audit.sequence)
                        .map_err(|_| Error::StorageUnavailable)?;
                    delivery.keys.push(SyncSharedVaultKey {
                        epoch: context.epoch, operation: context.operation, author: key_publication(&author),
                        recipient: key_publication(&recipient), wrapped_vault_key: wrap, authority_receipt: receipt,
                    });
                }
                delivery.to_cbor().map_err(|_| Error::StorageUnavailable)?;
                Self::persist_shared_vault_admission(&mut tx, &delivery).await?;
                let response = SyncAddVaultMemberResponse { account_id: request.account_id, membership_id: request.membership_id };
                response.to_cbor().map_err(|_| Error::StorageUnavailable)?;
                $actor(&mut tx, expected, expires_at).await?;
                tx.commit().await.map_err(|_| Error::CommitOutcomeUnknown)?;
                Ok(response)
            }

            async fn check_shared_vault_admission_capacity(
                &self, tx: &mut Transaction<'_, $db>, vault: Uuid, account: Uuid,
            ) -> Result<(), SharedVaultAdmissionError> {
                let exists = sqlx::query_scalar::<$db, i64>("SELECT COUNT(*) FROM sync_vault_members WHERE vault_id=$1 AND account_id=$2")
                    .bind(vault.as_bytes().as_slice()).bind(account.as_bytes().as_slice()).fetch_one(&mut **tx).await?;
                if exists != 0 { return Err(Error::Conflict.into()); }
                let members = sqlx::query_scalar::<$db, i64>("SELECT COUNT(*) FROM sync_vault_members WHERE vault_id=$1")
                    .bind(vault.as_bytes().as_slice()).fetch_one(&mut **tx).await?;
                if u64::try_from(members).map_err(|_| Error::StorageUnavailable)? >= self.sync_cardinality_limits().max_members_per_shared_vault {
                    return Err(SharedVaultAdmissionError::QuotaExceeded("members per shared vault"));
                }
                let shared = sqlx::query_scalar::<$db, i64>(
                    "SELECT COUNT(*) FROM sync_vault_members m JOIN sync_vaults v ON v.vault_id=m.vault_id
                     WHERE m.account_id=$1 AND v.kind='shared'",
                ).bind(account.as_bytes().as_slice()).fetch_one(&mut **tx).await?;
                if u64::try_from(shared).map_err(|_| Error::StorageUnavailable)? >= self.sync_cardinality_limits().max_shared_vaults_per_account {
                    return Err(SharedVaultAdmissionError::QuotaExceeded("shared vaults per account"));
                }
                Ok(())
            }

            /// Publish an authenticated next-epoch wrap for every current vault recipient.
            ///
            /// # Errors
            /// Rejects stale epochs, changed recipient authority and incomplete key history.
            pub async fn publish_organization_shared_vault_epoch(
                &self, expected: &CurrentPrincipal, expires_at: u64, vault: Uuid,
                request: &SyncPublishVaultEpochRequest, signer: &LocalAuditSigner,
            ) -> Result<SyncPublishVaultEpochResponse, SharedVaultEpochError> {
                request.validate().map_err(|_| Error::InvalidRequest)?;
                let next = u32::try_from(request.epoch).map_err(|_| Error::InvalidRequest)?;
                let mut tx = self.pool.begin_with($begin).await?;
                let mut key_locks = request.wrapped_keys.iter().map(|entry| entry.account_id.into_bytes()).collect::<Vec<_>>();
                key_locks.push(expected.account_id);
                key_locks.sort_unstable();
                key_locks.dedup();
                for id in &key_locks {
                    $lock(&mut tx, id, false).await?;
                }
                $actor(&mut tx, expected, expires_at).await?;
                let (organization, author_member, current, _) =
                    Self::authorize_shared_vault_admin(&mut tx, &expected.account_id, vault).await?;
                if current.checked_add(1) != Some(request.epoch) {
                    return Err(SharedVaultEpochError::EpochConflict(current));
                }
                let roster = Self::shared_vault_current_recipients(&mut tx, organization, vault).await?;
                let member_count = sqlx::query_scalar::<$db, i64>("SELECT COUNT(*) FROM sync_vault_members WHERE vault_id=$1")
                    .bind(vault.as_bytes().as_slice()).fetch_one(&mut *tx).await?;
                if usize::try_from(member_count).map_err(|_| Error::StorageUnavailable)? != roster.len() || roster.len() > MAX_SYNC_VAULT_RECIPIENTS {
                    return Err(Error::StorageUnavailable.into());
                }
                if !roster.iter().map(|entry| {
                    let party = &entry.publication;
                    (party.account_id, party.membership_id, party.recipient_key_revision)
                }).eq(request.wrapped_keys.iter().map(|entry| (entry.account_id, entry.membership_id, entry.recipient_key_revision))) {
                    return Err(Error::Conflict.into());
                }
                let author = roster.iter().find(|entry| entry.publication.membership_id == author_member)
                    .ok_or(Error::StorageUnavailable)?;
                let served = Self::shared_vault_served_epochs(&mut tx, vault, &expected.account_id).await?;
                if served.last().copied() != Some(current) { return Err(Error::StorageUnavailable.into()); }
                if served.len() >= MAX_SYNC_VAULT_KEY_EPOCHS { return Err(SharedVaultEpochError::KeyResponseLimit); }
                let now = now_ms()?;
                let event = actor_audit(expected, serde_json::json!({
                    "action": "organization.shared_vault_epoch_published", "organization_id": organization,
                    "account_id": author.publication.account_id, "membership_id": author_member,
                    "vault_id": vault, "epoch": next, "recipient_count": roster.len(), "at_ms": now,
                }))?;
                let audit = $audit(&mut tx, organization.into_bytes(), &event, now).await.map_err(|_| Error::StorageUnavailable)?;
                for (entry, wrapped) in roster.iter().zip(&request.wrapped_keys) {
                    let party = &entry.publication;
                    let mut delivery = Self::load_shared_vault_key_history(&mut tx, SyncSharedVaultKeyDelivery {
                        organization, vault_id: vault, account_id: party.account_id, membership_id: party.membership_id,
                        admission_id: entry.admission_id, keys: Vec::new(),
                    }).await.map_err(|_| Error::StorageUnavailable)?;
                    if !delivery.keys.iter().map(|key| u64::from(key.epoch)).eq(served.iter().copied()) {
                        return Err(Error::StorageUnavailable.into());
                    }
                    let wrap_context = SharedVaultWrapContext {
                        operation: SharedVaultWrapOperation::PublishEpoch, organization, vault, epoch: next,
                        author: wrap_party(&author.publication), recipient: wrap_party(party), recipient_kem_key: party.kem_public_key,
                    };
                    let wrap = SharedVaultKeyWrap::decode(&wrapped.wrapped_vault_key).map_err(|_| Error::InvalidRequest)?;
                    wrap.verify(&wrap_context).map_err(|_| Error::InvalidRequest)?;
                    let authority = SharedVaultAuthorityContext {
                        wrap: wrap_context, recipient_admission: entry.admission_id, author_kem_key: author.publication.kem_public_key,
                    };
                    let receipt = signer.issue_shared_vault_authority(&authority, &wrap, audit.sequence).map_err(|_| Error::StorageUnavailable)?;
                    delivery.keys.push(SyncSharedVaultKey {
                        epoch: next, operation: wrap_context.operation, author: key_publication(&author.publication),
                        recipient: key_publication(party), wrapped_vault_key: wrap, authority_receipt: receipt,
                    });
                    delivery.to_cbor().map_err(|_| Error::StorageUnavailable)?;
                    let key = delivery.keys.last().ok_or(Error::StorageUnavailable)?;
                    Self::persist_shared_vault_key(&mut tx, &delivery, key).await?;
                    sqlx::query::<$db>("UPDATE sync_vault_members SET key_epoch=$1,wrapped_vault_key=$2 WHERE vault_id=$3 AND account_id=$4")
                        .bind(i64::from(next)).bind(key.wrapped_vault_key.encode().as_slice()).bind(vault.as_bytes().as_slice())
                        .bind(party.account_id.as_bytes().as_slice()).execute(&mut *tx).await?;
                }
                sqlx::query::<$db>("UPDATE sync_vaults SET rotation_pending=FALSE WHERE vault_id=$1")
                    .bind(vault.as_bytes().as_slice()).execute(&mut *tx).await?;
                let response = SyncPublishVaultEpochResponse { epoch: request.epoch };
                response.to_cbor().map_err(|_| Error::StorageUnavailable)?;
                $actor(&mut tx, expected, expires_at).await?;
                tx.commit().await.map_err(|_| Error::CommitOutcomeUnknown)?;
                Ok(response)
            }

            async fn persist_shared_vault_admission(
                tx: &mut Transaction<'_, $db>, delivery: &SyncSharedVaultKeyDelivery,
            ) -> Result<(), Error> {
                let vault = delivery.vault_id.as_bytes().as_slice();
                let account = delivery.account_id.as_bytes().as_slice();
                let membership = delivery.membership_id.as_bytes().as_slice();
                let admission = delivery.admission_id.as_bytes().as_slice();
                let latest = delivery.keys.last().ok_or(Error::StorageUnavailable)?;
                sqlx::query::<$db>("INSERT INTO sync_vault_members(vault_id,account_id,role,key_epoch,wrapped_vault_key)
                    VALUES ($1,$2,'member',$3,$4)")
                    .bind(vault).bind(account).bind(i64::from(latest.epoch)).bind(latest.wrapped_vault_key.encode().as_slice())
                    .execute(&mut **tx).await?;
                sqlx::query::<$db>("INSERT INTO organization_shared_vault_recipients(vault_id,organization_id,membership_id,account_id)
                    VALUES ($1,$2,$3,$4)")
                    .bind(vault).bind(delivery.organization.as_bytes().as_slice()).bind(membership).bind(account).execute(&mut **tx).await?;
                sqlx::query::<$db>("INSERT INTO organization_shared_vault_admissions(vault_id,account_id,membership_id,admission_id)
                    VALUES ($1,$2,$3,$4)").bind(vault).bind(account).bind(membership).bind(admission).execute(&mut **tx).await?;
                for key in &delivery.keys {
                    Self::persist_shared_vault_key(tx, delivery, key).await?;
                }
                Ok(())
            }

            async fn persist_shared_vault_key(
                tx: &mut Transaction<'_, $db>, delivery: &SyncSharedVaultKeyDelivery, key: &SyncSharedVaultKey,
            ) -> Result<(), Error> {
                let vault = delivery.vault_id.as_bytes().as_slice();
                let account = delivery.account_id.as_bytes().as_slice();
                sqlx::query::<$db>("INSERT INTO sync_vault_member_keys(vault_id,account_id,epoch,wrapped_vault_key)
                    VALUES ($1,$2,$3,$4)")
                    .bind(vault).bind(account).bind(i64::from(key.epoch)).bind(key.wrapped_vault_key.encode().as_slice()).execute(&mut **tx).await?;
                sqlx::query::<$db>("INSERT INTO organization_shared_vault_key_evidence(
                         vault_id,account_id,epoch,admission_id,operation,author_account_id,author_membership_id,
                         author_key_revision,author_signing_key,author_kem_key,recipient_key_revision,
                         recipient_signing_key,recipient_kem_key,authority_receipt
                     ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)")
                        .bind(vault).bind(account).bind(i64::from(key.epoch)).bind(delivery.admission_id.as_bytes().as_slice())
                        .bind(i64::from(key.operation as u8))
                        .bind(key.author.account_id.as_bytes().as_slice()).bind(key.author.membership_id.as_bytes().as_slice())
                        .bind(key.author.revision.to_be_bytes().as_slice()).bind(key.author.signing_public_key.as_slice())
                        .bind(key.author.kem_public_key.as_slice()).bind(key.recipient.revision.to_be_bytes().as_slice())
                        .bind(key.recipient.signing_public_key.as_slice()).bind(key.recipient.kem_public_key.as_slice())
                        .bind(key.authority_receipt.encode().as_slice()).execute(&mut **tx).await?;
                Ok(())
            }

            /// Read the complete eligible key history for the current Device and admission.
            ///
            /// # Errors
            /// Foreign or withdrawn Memberships and missing eligible keys use `NotFound`.
            /// Missing or inconsistent committed evidence fails the entire read.
            pub async fn read_organization_shared_vault_keys(
                &self, expected: &CurrentPrincipal, expires_at: u64, vault: Uuid,
            ) -> Result<SyncSharedVaultKeyDelivery, Error> {
                let mut tx = self.pool.begin_with($begin).await?;
                let account_id = expected.account_id;
                $lock(&mut tx, &account_id, false).await?;
                $actor(&mut tx, expected, expires_at).await?;
                let vault_bytes = vault.as_bytes().as_slice();
                let organization_id = sqlx::query_scalar::<$db, Vec<u8>>(
                    "SELECT organization_id FROM organization_shared_vaults WHERE vault_id=$1",
                ).bind(vault_bytes).fetch_optional(&mut *tx).await?.ok_or(Error::NotFound)?;
                let organization = Uuid::from_slice(&organization_id).map_err(|_| Error::StorageUnavailable)?;
                Self::lock_team(&mut tx, organization).await?;
                let admission = sqlx::query::<$db>(
                    "SELECT a.admission_id,a.membership_id FROM organization_shared_vault_admissions a
                       JOIN organization_shared_vault_recipients r ON r.vault_id=a.vault_id AND r.account_id=a.account_id
                       JOIN organization_memberships m ON m.id=a.membership_id AND m.organization_id=r.organization_id
                     WHERE a.vault_id=$1 AND a.account_id=$2 AND r.organization_id=$3 AND m.status='active'",
                ).bind(vault_bytes).bind(account_id.as_slice()).bind(organization.as_bytes().as_slice())
                 .fetch_optional(&mut *tx).await?.ok_or(Error::NotFound)?;
                let id = |row: &<$db as sqlx::Database>::Row, column| {
                    Uuid::from_slice(&row.try_get::<Vec<u8>,_>(column)?).map_err(|_| Error::StorageUnavailable)
                };
                let admission_id = id(&admission, "admission_id")?;
                let membership_id = id(&admission, "membership_id")?;
                let delivery = Self::load_shared_vault_key_history(&mut tx, SyncSharedVaultKeyDelivery {
                    organization, vault_id: vault, account_id: Uuid::from_bytes(account_id), membership_id,
                    admission_id, keys: Vec::new(),
                }).await?;
                delivery.to_cbor().map_err(|_| Error::StorageUnavailable)?;
                $actor(&mut tx, expected, expires_at).await?;
                tx.commit().await?;
                Ok(delivery)
            }

            async fn load_shared_vault_key_history(
                tx: &mut Transaction<'_, $db>, mut delivery: SyncSharedVaultKeyDelivery,
            ) -> Result<SyncSharedVaultKeyDelivery, Error> {
                let rows = sqlx::query::<$db>(
                    "SELECT k.epoch,k.wrapped_vault_key,e.operation,e.author_account_id,e.author_membership_id,
                            e.author_key_revision,e.author_signing_key,e.author_kem_key,e.recipient_key_revision,
                            e.recipient_signing_key,e.recipient_kem_key,e.authority_receipt
                     FROM sync_vault_member_keys k LEFT JOIN organization_shared_vault_key_evidence e
                       ON k.vault_id=e.vault_id AND k.account_id=e.account_id AND k.epoch=e.epoch AND e.admission_id=$3
                     WHERE k.vault_id=$1 AND k.account_id=$2 AND NOT EXISTS (
                        SELECT 1 FROM sync_vault_retired_epochs r WHERE r.vault_id=k.vault_id AND r.epoch=k.epoch
                     ) ORDER BY k.epoch LIMIT $4",
                ).bind(delivery.vault_id.as_bytes().as_slice()).bind(delivery.account_id.as_bytes().as_slice()).bind(delivery.admission_id.as_bytes().as_slice())
                 .bind(i64::try_from(scoplen_api::sync::MAX_SYNC_VAULT_KEY_EPOCHS + 1)
                       .map_err(|_| Error::StorageUnavailable)?).fetch_all(&mut **tx).await?;
                if rows.is_empty() { return Err(Error::NotFound); }
                let id = |row: &<$db as sqlx::Database>::Row, column| {
                    Uuid::from_slice(&row.try_get::<Vec<u8>,_>(column)?).map_err(|_| Error::StorageUnavailable)
                };
                delivery.keys.reserve(rows.len());
                for row in rows {
                    let revision = |column| {
                        row.try_get::<Vec<u8>,_>(column)?.try_into()
                            .map(u64::from_be_bytes).map_err(|_| Error::StorageUnavailable)
                    };
                    let public_key = |column| {
                        row.try_get::<Vec<u8>,_>(column)?.try_into().map_err(|_| Error::StorageUnavailable)
                    };
                    delivery.keys.push(SyncSharedVaultKey {
                        epoch: u32::try_from(row.try_get::<i64,_>("epoch")?).map_err(|_| Error::StorageUnavailable)?,
                        operation: match row.try_get::<i64,_>("operation")? {
                            1 => SharedVaultWrapOperation::Create,
                            2 => SharedVaultWrapOperation::Admit,
                            3 => SharedVaultWrapOperation::PublishEpoch,
                            _ => return Err(Error::StorageUnavailable),
                        },
                        author: SyncSharedVaultKeyPublication {
                            account_id: id(&row,"author_account_id")?, membership_id: id(&row,"author_membership_id")?,
                            revision: revision("author_key_revision")?, signing_public_key: public_key("author_signing_key")?,
                            kem_public_key: public_key("author_kem_key")?,
                        },
                        recipient: SyncSharedVaultKeyPublication {
                            account_id: delivery.account_id, membership_id: delivery.membership_id,
                            revision: revision("recipient_key_revision")?, signing_public_key: public_key("recipient_signing_key")?,
                            kem_public_key: public_key("recipient_kem_key")?,
                        },
                        wrapped_vault_key: SharedVaultKeyWrap::decode(&row.try_get::<Vec<u8>,_>("wrapped_vault_key")?)
                            .map_err(|_| Error::StorageUnavailable)?,
                        authority_receipt: SharedVaultAuthorityReceipt::decode(&row.try_get::<Vec<u8>,_>("authority_receipt")?)
                            .map_err(|_| Error::StorageUnavailable)?,
                    });
                }
                Ok(delivery)
            }
        }
    };
}

shared_vaults!(
    SqliteStore,
    Sqlite,
    "BEGIN IMMEDIATE",
    lock_sqlite,
    sqlite_actor,
    sqlite_principal,
    append_audit_event_in_transaction,
    sqlite_shared_quota,
    sqlite_page_in_transaction,
    sqlite_versions_in_transaction,
    lock_vault
);
shared_vaults!(
    PostgresStore,
    Postgres,
    "BEGIN",
    lock_postgres,
    postgres_actor,
    postgres_principal,
    append_audit_event_in_postgres_transaction,
    postgres_shared_quota,
    postgres_page_in_transaction,
    postgres_versions_in_transaction,
    lock_vault_postgres
);
