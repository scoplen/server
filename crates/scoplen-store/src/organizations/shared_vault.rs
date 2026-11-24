// SPDX-License-Identifier: AGPL-3.0-only
//! Transaction-current creation and key delivery for Organization-owned Shared vaults.

use scoplen_api::sync::{
    MAX_SYNC_VAULT_KEY_EPOCHS, MAX_SYNC_VAULT_RECIPIENTS, SessionVault, SyncCreateVaultRequest,
    SyncCreateVaultResponse, SyncSharedVaultKey, SyncSharedVaultKeyDelivery,
    SyncSharedVaultKeyPublication, SyncVaultRecipient, SyncVaultRecipientsResponse, VaultKind,
};
use scoplen_crypto::{
    SharedVaultAuthorityContext, SharedVaultAuthorityReceipt, SharedVaultKeyWrap,
    SharedVaultWrapContext, SharedVaultWrapOperation, SharedVaultWrapParty,
};
use sqlx::{Postgres, Row, Sqlite, Transaction};

use super::{
    CurrentPrincipal, OrganizationStoreError as Error, PostgresStore, SqliteStore, Uuid,
    actor_audit, append_audit_event_in_postgres_transaction, append_audit_event_in_transaction,
    lock_postgres, lock_sqlite, now_ms, postgres_actor, sqlite_actor,
};
use crate::kms::LocalAuditSigner;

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

macro_rules! shared_vaults {
    ($store:ty, $db:ty, $begin:literal, $lock:ident, $actor:ident, $audit:ident) => {
        impl $store {
            /// Create a Shared vault and its creator admission with audited authority evidence.
            ///
            /// The caller supplies its original verified sync-write Device principal and
            /// token expiry. The transaction checks current identity, the Owner Membership,
            /// Cedar, the reviewed Account publication and the exact K-2 wrap before commit.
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
                let (organization, key_epoch, rotation_pending) =
                    Self::authorize_shared_vault_admin(&mut tx, &expected.account_id, vault).await?;
                let epochs = sqlx::query_scalar::<$db, i64>(
                    "SELECT k.epoch FROM sync_vault_member_keys k
                     WHERE k.vault_id=$1 AND k.account_id=$2 AND NOT EXISTS (
                         SELECT 1 FROM sync_vault_retired_epochs e WHERE e.vault_id=k.vault_id AND e.epoch=k.epoch
                     ) ORDER BY k.epoch LIMIT $3",
                ).bind(vault.as_bytes().as_slice()).bind(expected.account_id.as_slice())
                 .bind(i64::try_from(MAX_SYNC_VAULT_KEY_EPOCHS + 1).map_err(|_| Error::StorageUnavailable)?)
                 .fetch_all(&mut *tx).await?;
                let served_epochs = epochs.into_iter().map(|epoch| u64::try_from(epoch)
                    .map_err(|_| Error::StorageUnavailable)).collect::<Result<_,_>>()?;
                let rows = sqlx::query::<$db>(
                    "SELECT m.id,m.account_id,b.revision,i.account_signing_public_key,i.account_kem_public_key
                     FROM organization_shared_vault_admissions a
                     JOIN organization_shared_vault_recipients r ON r.vault_id=a.vault_id AND r.account_id=a.account_id
                     JOIN organization_memberships m ON m.id=a.membership_id AND m.id=r.membership_id AND m.account_id=a.account_id
                     LEFT JOIN sync_account_key_bundles b ON b.account_id=m.account_id
                     LEFT JOIN identity_accounts i ON i.account_id=m.account_id
                     WHERE a.vault_id=$1 AND m.organization_id=$2 AND m.status='active'
                     ORDER BY m.account_id LIMIT $3",
                ).bind(vault.as_bytes().as_slice()).bind(organization.as_bytes().as_slice())
                 .bind(i64::try_from(MAX_SYNC_VAULT_RECIPIENTS + 1).map_err(|_| Error::StorageUnavailable)?)
                 .fetch_all(&mut *tx).await?;
                let recipients = rows.iter().map(Self::shared_vault_recipient_from_row)
                    .collect::<Result<_,_>>()?;
                let roster = SyncVaultRecipientsResponse { key_epoch, rotation_pending, served_epochs, recipients };
                roster.to_cbor().map_err(|_| Error::StorageUnavailable)?;
                $actor(&mut tx, expected, expires_at).await?;
                tx.commit().await?;
                Ok(roster)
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
                let (organization, _, _) =
                    Self::authorize_shared_vault_admin(&mut tx, &expected.account_id, vault).await?;
                let row = sqlx::query::<$db>(
                    "SELECT m.id,m.account_id,b.revision,i.account_signing_public_key,i.account_kem_public_key
                     FROM organization_memberships m
                     LEFT JOIN sync_account_key_bundles b ON b.account_id=m.account_id
                     LEFT JOIN identity_accounts i ON i.account_id=m.account_id
                     WHERE m.id=$1 AND m.organization_id=$2 AND m.status='active'",
                ).bind(membership.as_bytes().as_slice()).bind(organization.as_bytes().as_slice())
                 .fetch_optional(&mut *tx).await?.ok_or(Error::NotFound)?;
                let recipient = Self::shared_vault_recipient_from_row(&row)?;
                recipient.validate_for_membership(membership).map_err(|_| Error::StorageUnavailable)?;
                $actor(&mut tx, expected, expires_at).await?;
                tx.commit().await?;
                Ok(recipient)
            }

            async fn authorize_shared_vault_admin(
                tx: &mut Transaction<'_, $db>, account: &[u8; 16], vault: Uuid,
            ) -> Result<(Uuid, u64, bool), Error> {
                let vault = vault.as_bytes().as_slice();
                let org = sqlx::query_scalar::<$db, Vec<u8>>(
                    "SELECT organization_id FROM organization_shared_vaults WHERE vault_id=$1",
                ).bind(vault).fetch_optional(&mut **tx).await?.ok_or(Error::NotFound)?;
                let organization = Uuid::from_slice(&org).map_err(|_| Error::StorageUnavailable)?;
                Self::lock_team(tx, organization).await?;
                let row = sqlx::query::<$db>(
                    "SELECT member.role,member.key_epoch,v.rotation_pending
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
                Ok((organization, epoch, row.try_get("rotation_pending")?))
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
                let rows = sqlx::query::<$db>(
                    "SELECT k.epoch,k.wrapped_vault_key,e.operation,e.author_account_id,e.author_membership_id,
                            e.author_key_revision,e.author_signing_key,e.author_kem_key,e.recipient_key_revision,
                            e.recipient_signing_key,e.recipient_kem_key,e.authority_receipt
                     FROM sync_vault_member_keys k LEFT JOIN organization_shared_vault_key_evidence e
                       ON k.vault_id=e.vault_id AND k.account_id=e.account_id AND k.epoch=e.epoch AND e.admission_id=$3
                     WHERE k.vault_id=$1 AND k.account_id=$2 AND NOT EXISTS (
                        SELECT 1 FROM sync_vault_retired_epochs r WHERE r.vault_id=k.vault_id AND r.epoch=k.epoch
                     ) ORDER BY k.epoch LIMIT $4",
                ).bind(vault_bytes).bind(account_id.as_slice()).bind(admission_id.as_bytes().as_slice())
                 .bind(i64::try_from(scoplen_api::sync::MAX_SYNC_VAULT_KEY_EPOCHS + 1)
                       .map_err(|_| Error::StorageUnavailable)?).fetch_all(&mut *tx).await?;
                if rows.is_empty() { return Err(Error::NotFound); }
                let mut delivery = SyncSharedVaultKeyDelivery {
                    organization, vault_id: vault, account_id: Uuid::from_bytes(account_id), membership_id,
                    admission_id, keys: Vec::with_capacity(rows.len()),
                };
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
                            account_id: delivery.account_id, membership_id,
                            revision: revision("recipient_key_revision")?, signing_public_key: public_key("recipient_signing_key")?,
                            kem_public_key: public_key("recipient_kem_key")?,
                        },
                        wrapped_vault_key: SharedVaultKeyWrap::decode(&row.try_get::<Vec<u8>,_>("wrapped_vault_key")?)
                            .map_err(|_| Error::StorageUnavailable)?,
                        authority_receipt: SharedVaultAuthorityReceipt::decode(&row.try_get::<Vec<u8>,_>("authority_receipt")?)
                            .map_err(|_| Error::StorageUnavailable)?,
                    });
                }
                delivery.to_cbor().map_err(|_| Error::StorageUnavailable)?;
                $actor(&mut tx, expected, expires_at).await?;
                tx.commit().await?;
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
    append_audit_event_in_transaction
);
shared_vaults!(
    PostgresStore,
    Postgres,
    "BEGIN",
    lock_postgres,
    postgres_actor,
    append_audit_event_in_postgres_transaction
);
