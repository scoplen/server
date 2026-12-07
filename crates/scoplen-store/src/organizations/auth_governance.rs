// SPDX-License-Identifier: AGPL-3.0-only
//! Durable external decision requirements and restricted credential custody.

use scoplen_api::{
    account_browser::AccountBrowserAccessScope,
    auth_connection::{ConnectionStatus, ConnectionTarget, ExpectedRevision},
    auth_governance::{
        GovernanceCandidate, GovernanceSetting, GovernanceStatus, ReviewedGovernanceBinding,
    },
};
use scoplen_crypto::SecretVec;
use sqlx::{Postgres, Row, Sqlite, Transaction};
use uuid::Uuid;

use super::{
    OrganizationStoreError as Error, PostgresStore, SqliteStore, actor_audit,
    append_audit_event_in_postgres_transaction, append_audit_event_in_transaction,
    auth_connection::require_fresh, auth_envelope, inventory::row_uuid, lock_postgres, lock_sqlite,
    now_ms, postgres_actor, sqlite_actor,
};
use crate::{
    account_browser_sessions::CurrentAccountBrowserSession as Session, kms::KeyManagementService,
};

type Fingerprint = [u8; 32];

/// Current deployment admission for each of the two separate provider surfaces.
pub trait ProviderTrust: Send + Sync {
    fn login(&self, issuer: &str) -> Option<Fingerprint>;
    fn decision(&self, issuer: &str) -> Option<Fingerprint>;
}

#[derive(Debug, PartialEq, Eq)]
struct LoginConnection {
    id: Uuid,
    target: ConnectionTarget,
    fingerprint: Fingerprint,
}

/// Exact conditions observed before starting the read-only provider preflight.
pub struct GovernancePreflight {
    connection: LoginConnection,
    expected: ExpectedRevision,
    organization: Uuid,
    family: [u8; 16],
    decision: Fingerprint,
}

impl GovernancePreflight {
    #[must_use]
    pub const fn target(&self) -> &ConnectionTarget {
        &self.connection.target
    }

    #[must_use]
    pub const fn decision_trust(&self) -> Fingerprint {
        self.decision
    }
}

pub(super) struct Record {
    pub(super) setting: GovernanceSetting,
    pub(super) fingerprint: Option<Fingerprint>,
    credential: Option<Vec<u8>>,
}

impl Record {
    pub(super) fn open(&self, kms: &dyn KeyManagementService) -> Result<SecretVec, Error> {
        auth_envelope::open(
            self.credential.as_ref().ok_or(Error::StorageUnavailable)?,
            1..=1024,
            |usage| key_aad(self.setting.organization_id, self.setting.revision, usage),
            kms,
        )
    }
}

fn key_aad(org: Uuid, revision: Uuid, usage: u8) -> Vec<u8> {
    let mut aad = b"spl-organization-auth-governance-key\0v1\0".to_vec();
    aad.push(usage);
    aad.extend_from_slice(org.as_bytes());
    aad.extend_from_slice(revision.as_bytes());
    aad
}

fn check_condition(slot: Option<&Record>, expected: ExpectedRevision) -> Result<(), Error> {
    let current =
        slot.map_or(ExpectedRevision::Empty, |row| ExpectedRevision::Current(row.setting.revision));
    if current == expected { Ok(()) } else { Err(Error::PreconditionFailed) }
}

macro_rules! governance_store {
    ($store:ty, $db:ty, $begin:literal, $lock:ident, $actor:ident, $audit:ident) => {
        impl $store {
            async fn governance_actor(tx: &mut Transaction<'_, $db>, session: &Session, org: Uuid, write: bool) -> Result<Option<i64>, Error> {
                scoplen_model::validate_uuid_v7(org).map_err(|_| Error::InvalidRequest)?;
                $lock(tx, &session.account_id, write).await?;
                $actor(tx, session, 0).await?;
                if !AccountBrowserAccessScope::AuthGovernanceManage.is_present_in(&session.scope) {
                    return Err(Error::PermissionDenied);
                }
                Self::authorize_auth_settings(tx, &session.account_id, org, &["owner"]).await?;
                if !write { return Ok(None); }
                let authenticated = sqlx::query_scalar::<_, i64>("SELECT created_at_ms FROM account_browser_families WHERE family_id=$1 AND account_id=$2")
                    .bind(session.family_id.as_slice()).bind(session.account_id.as_slice())
                    .fetch_one(&mut **tx).await?;
                require_fresh(authenticated, now_ms()?)?;
                Ok(Some(authenticated))
            }

            async fn governance_login(tx: &mut Transaction<'_, $db>, org: Uuid) -> Result<Option<LoginConnection>, Error> {
                let Some(head) = Self::auth_connection_head(tx, org).await?.filter(|head| head.status == ConnectionStatus::Active) else {
                    return Ok(None);
                };
                let fingerprint: Vec<u8> = sqlx::query_scalar("SELECT trust_fingerprint FROM organization_auth_connections WHERE organization_id=$1 AND revision=$2 AND status='active'")
                    .bind(org.as_bytes().as_slice()).bind(head.id.as_bytes().as_slice()).fetch_one(&mut **tx).await?;
                Ok(Some(LoginConnection { id: head.id, target: head.target, fingerprint: fingerprint.try_into().map_err(|_| Error::StorageUnavailable)? }))
            }

            pub(super) async fn governance_record(tx: &mut Transaction<'_, $db>, org: Uuid) -> Result<Option<Record>, Error> {
                let row = sqlx::query("SELECT revision,status,connection_revision,application_id,installation_id,trust_fingerprint,credential FROM organization_auth_governance WHERE organization_id=$1")
                    .bind(org.as_bytes().as_slice()).fetch_optional(&mut **tx).await?;
                row.map(|row| {
                    let status: String = row.try_get("status")?;
                    let status = match status.as_str() {
                        "disabled" => GovernanceStatus::Disabled,
                        "enabled" | "needs_review" => {
                            let binding = ReviewedGovernanceBinding {
                                connection_revision: row_uuid(&row, "connection_revision")?,
                                application_id: row.try_get("application_id")?,
                                installation_id: row.try_get("installation_id")?,
                            };
                            if status == "enabled" { GovernanceStatus::Enabled(binding) } else { GovernanceStatus::NeedsReview(binding) }
                        }
                        _ => return Err(Error::StorageUnavailable),
                    };
                    Ok(Record {
                        setting: GovernanceSetting { organization_id: org, revision: row_uuid(&row,"revision")?, status },
                        fingerprint: row.try_get::<Option<Vec<u8>>,_>("trust_fingerprint")?
                            .map(|value| value.try_into().map_err(|_| Error::StorageUnavailable)).transpose()?,
                        credential: row.try_get("credential")?,
                    })
                }).transpose()
            }

            /// Read only public status. Loss of either trust entry preserves the armed requirement.
            ///
            /// # Errors
            /// Rejects stale Owner authority, missing settings and storage failure.
            pub async fn read_organization_governance(&self, session: &Session, org: Uuid, trust: &impl ProviderTrust) -> Result<GovernanceSetting, Error> {
                let mut tx = self.pool.begin_with($begin).await?;
                Self::governance_actor(&mut tx, session, org, false).await?;
                let mut record = Self::governance_record(&mut tx, org).await?.ok_or(Error::NotFound)?;
                if let GovernanceStatus::Enabled(binding) = &record.setting.status
                    && !Self::governance_login(&mut tx, org).await?.is_some_and(|login|
                        login.id == binding.connection_revision &&
                        trust.login(&login.target.issuer) == Some(login.fingerprint) &&
                        trust.decision(&login.target.issuer).is_some_and(|value| Some(value) == record.fingerprint))
                {
                    record.setting.status = GovernanceStatus::NeedsReview(binding.clone());
                }
                $actor(&mut tx, session, 0).await?;
                tx.commit().await?;
                Ok(record.setting)
            }

            /// Capture the login and slot reviewed by this original Owner family.
            ///
            /// # Errors
            /// Rejects stale password authentication, slot version, login revision or trust.
            pub async fn prepare_organization_governance(&self, session: &Session, org: Uuid, expected: ExpectedRevision, revision: Uuid, trust: &impl ProviderTrust) -> Result<GovernancePreflight, Error> {
                let mut tx = self.pool.begin_with($begin).await?;
                Self::governance_actor(&mut tx, session, org, true).await?;
                check_condition(Self::governance_record(&mut tx, org).await?.as_ref(), expected)?;
                let connection = Self::governance_login(&mut tx, org).await?
                    .filter(|login| login.id == revision).ok_or(Error::PreconditionFailed)?;
                if trust.login(&connection.target.issuer) != Some(connection.fingerprint) {
                    return Err(Error::PermissionDenied);
                }
                let decision = trust.decision(&connection.target.issuer).ok_or(Error::PermissionDenied)?;
                tx.commit().await?;
                Ok(GovernancePreflight { connection, expected, organization: org, family: session.family_id, decision })
            }

            /// Commit the provider-reviewed exact binding, encrypted key and scoped audit.
            ///
            /// # Errors
            /// Rejects changed authority or original conditions, invalid inputs or a failed commit.
            pub async fn enable_organization_governance(&self, session: &Session, preflight: &GovernancePreflight,
                candidate: &GovernanceCandidate, binding: ReviewedGovernanceBinding, trust: &impl ProviderTrust, kms: &dyn KeyManagementService,
            ) -> Result<GovernanceSetting, Error> {
                let org = preflight.organization;
                if preflight.family != session.family_id || binding.connection_revision != candidate.connection_revision
                    || binding.connection_revision != preflight.connection.id { return Err(Error::PermissionDenied); }
                let mut tx = self.pool.begin_with($begin).await?;
                let authenticated = Self::governance_actor(&mut tx, session, org, true).await?.ok_or(Error::AuthenticationRequired)?;
                check_condition(Self::governance_record(&mut tx, org).await?.as_ref(), preflight.expected)?;
                if Self::governance_login(&mut tx, org).await?.as_ref() != Some(&preflight.connection) {
                    return Err(Error::PreconditionFailed);
                }
                let revision = Uuid::now_v7();
                let credential = auth_envelope::seal(candidate.api_key.as_bytes(), |usage| key_aad(org, revision, usage), kms)?;
                let setting = GovernanceSetting { organization_id: org, revision, status: GovernanceStatus::Enabled(binding.clone()) };
                setting.to_json().map_err(|_| Error::InvalidRequest)?;
                sqlx::query("INSERT INTO organization_auth_governance (organization_id,revision,status,connection_revision,application_id,installation_id,trust_fingerprint,credential)
                    VALUES($1,$2,'enabled',$3,$4,$5,$6,$7) ON CONFLICT(organization_id) DO UPDATE SET revision=excluded.revision,status=excluded.status,
                    connection_revision=excluded.connection_revision,application_id=excluded.application_id,installation_id=excluded.installation_id,
                    trust_fingerprint=excluded.trust_fingerprint,credential=excluded.credential")
                    .bind(org.as_bytes().as_slice()).bind(revision.as_bytes().as_slice()).bind(binding.connection_revision.as_bytes().as_slice())
                    .bind(&binding.application_id).bind(&binding.installation_id).bind(preflight.decision.as_slice()).bind(credential)
                    .execute(&mut *tx).await?;
                Self::governance_audit(&mut tx, session, org, revision, "organization.auth_governance_enabled").await?;
                $actor(&mut tx, session, 0).await?;
                require_fresh(authenticated, now_ms()?)?;
                if trust.login(&preflight.connection.target.issuer) != Some(preflight.connection.fingerprint)
                    || trust.decision(&preflight.connection.target.issuer) != Some(preflight.decision) { return Err(Error::PermissionDenied); }
                tx.commit().await.map_err(|_| Error::UpdateCommitOutcomeUnknown)?;
                Ok(setting)
            }

            /// Disable a currently armed revision without using provider credentials.
            ///
            /// # Errors
            /// Rejects stale authority, a stale revision, disabled state, or failed storage.
            pub async fn disable_organization_governance(&self, session: &Session, org: Uuid, expected: Uuid) -> Result<(), Error> {
                let mut tx = self.pool.begin_with($begin).await?;
                let authenticated = Self::governance_actor(&mut tx, session, org, true).await?.ok_or(Error::AuthenticationRequired)?;
                let row = Self::governance_record(&mut tx, org).await?;
                check_condition(row.as_ref(), ExpectedRevision::Current(expected))?;
                if row.is_some_and(|record| record.setting.status == GovernanceStatus::Disabled) { return Err(Error::Conflict); }
                let revision = Uuid::now_v7();
                sqlx::query("UPDATE organization_auth_governance SET revision=$2,status='disabled',connection_revision=NULL,application_id=NULL,
                    installation_id=NULL,trust_fingerprint=NULL,credential=NULL WHERE organization_id=$1")
                    .bind(org.as_bytes().as_slice()).bind(revision.as_bytes().as_slice()).execute(&mut *tx).await?;
                Self::governance_audit(&mut tx, session, org, revision, "organization.auth_governance_disabled").await?;
                $actor(&mut tx, session, 0).await?;
                require_fresh(authenticated, now_ms()?)?;
                tx.commit().await.map_err(|_| Error::UpdateCommitOutcomeUnknown)
            }

            async fn governance_audit(tx: &mut Transaction<'_, $db>, session: &Session, org: Uuid, revision: Uuid, action: &str) -> Result<(), Error> {
                let event = actor_audit(session, serde_json::json!({"action":action, "organization_id":org,
                    "account_id":Uuid::from_bytes(session.account_id), "revision":revision }))?;
                $audit(tx, org.into_bytes(), &event, now_ms()?).await.map_err(|_| Error::StorageUnavailable)?;
                Ok(())
            }

            pub(super) async fn retire_organization_governance(tx: &mut Transaction<'_, $db>, org: Uuid, session: &Session) -> Result<(), Error> {
                let revision = Uuid::now_v7();
                let updated = sqlx::query("UPDATE organization_auth_governance SET revision=$2,status='needs_review',trust_fingerprint=NULL,credential=NULL
                    WHERE organization_id=$1 AND status='enabled'")
                    .bind(org.as_bytes().as_slice()).bind(revision.as_bytes().as_slice()).execute(&mut **tx).await?;
                if updated.rows_affected() != 0 {
                    Self::governance_audit(tx, session, org, revision, "organization.auth_governance_needs_review").await?;
                }
                Ok(())
            }
        }
    };
}

governance_store!(
    SqliteStore,
    Sqlite,
    "BEGIN IMMEDIATE",
    lock_sqlite,
    sqlite_actor,
    append_audit_event_in_transaction
);
governance_store!(
    PostgresStore,
    Postgres,
    "BEGIN",
    lock_postgres,
    postgres_actor,
    append_audit_event_in_postgres_transaction
);
