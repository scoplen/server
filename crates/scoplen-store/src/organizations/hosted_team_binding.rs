// SPDX-License-Identifier: AGPL-3.0-only
//! D-181 binding receipts for one isolated hosted Team deployment.

use std::collections::HashSet;

use scoplen_api::{
    account_browser::AccountBrowserAccessScope,
    audit::format_audit_timestamp,
    hosted_team_binding::{
        HostedTeamBindingAttempt, HostedTeamBindingContext, HostedTeamBindingReceipt,
        HostedTeamBindingStart, HostedTeamBindingStatus,
    },
};
use scoplen_crypto::{SecretBytes, validate_server_origin};
use sha2::{Digest as _, Sha256};
use sqlx::{Postgres, Row as _, Sqlite, Transaction};
use uuid::Uuid;

use crate::{
    PostgresStore, SqliteStore,
    account_browser_sessions::CurrentAccountBrowserSession,
    account_entry_admission::{postgres_account_entry_now, sqlite_account_entry_now},
    deployment_audit::{
        append_deployment_audit_event_in_postgres_transaction,
        append_deployment_audit_event_in_transaction,
    },
};

use super::{
    OrganizationStoreError as Error, actor_audit, append_audit_event_in_postgres_transaction,
    append_audit_event_in_transaction, postgres_actor, sqlite_actor,
};

const PASSWORD_MAX_AGE_MS: i64 = 300_000;

/// Explicit opt-in for an isolated Team runtime dedicated to the named allocation.
#[derive(Clone, Debug)]
pub struct HostedTeamBindingProfile {
    /// Opaque allocation identifier registered at this isolated deployment.
    pub allocation_id: String,
    /// Registered services with independently rotated credentials.
    pub services: Vec<HostedTeamBindingService>,
}

/// Configuration of one admitted hosting service generation.
#[derive(Clone, Debug)]
pub struct HostedTeamBindingService {
    /// Exact registered HTTPS service origin.
    pub hosting_origin: String,
    /// Positive generation that advances with every change of authority.
    pub generation: i64,
    /// Digest of the raw credential, or None when that generation is disabled.
    pub credential_digest: Option<SecretBytes<32>>,
}

/// One scoped redemption response.
#[derive(Debug)]
pub enum HostedTeamBindingRedemption {
    /// A current attempt still awaits native approval.
    Pending(HostedTeamBindingAttempt),
    /// The immutable original receipt.
    Receipt(HostedTeamBindingReceipt),
}

impl HostedTeamBindingProfile {
    /// Validate the declared scope and reject conflicting credential digests.
    ///
    /// # Errors
    /// Rejects malformed origins, allocation IDs, generations or registry entries.
    pub fn validate(&self, origin: &str) -> Result<(), Error> {
        let bytes = self.allocation_id.as_bytes();
        let alphanumeric = |value: u8| value.is_ascii_lowercase() || value.is_ascii_digit();
        let mut origins = HashSet::new();
        let mut digests = HashSet::new();
        if !valid_origin(origin)
            || bytes.len() > 96
            || !bytes.first().copied().is_some_and(alphanumeric)
            || !bytes.iter().all(|&byte| alphanumeric(byte) || b"_-".contains(&byte))
            || self.services.is_empty()
            || self.services.iter().any(|service| {
                !valid_origin(&service.hosting_origin)
                    || service.generation <= 0
                    || !origins.insert(service.hosting_origin.as_str())
                    || service
                        .credential_digest
                        .as_ref()
                        .is_some_and(|digest| !digests.insert(digest.as_bytes()))
            })
        {
            return Err(Error::InvalidRequest);
        }
        Ok(())
    }
}

fn valid_origin(origin: &str) -> bool {
    origin.len() <= 253 && validate_server_origin(origin).is_ok()
}

#[derive(Eq, PartialEq)]
struct ApprovedOwner {
    organization: Uuid,
    membership: Uuid,
    account: Uuid,
    family: Uuid,
    generation: [u8; 8],
    jkt: String,
}

struct StoredAttempt {
    context: HostedTeamBindingContext,
    generation: i64,
    expires_at: i64,
    owner: Option<ApprovedOwner>,
    redeemed_at: Option<i64>,
}

impl StoredAttempt {
    fn response(&self) -> Result<HostedTeamBindingAttempt, Error> {
        let attempt = HostedTeamBindingAttempt {
            context: self.context.clone(),
            status: if self.redeemed_at.is_some() {
                HostedTeamBindingStatus::Redeemed
            } else if self.owner.is_some() {
                HostedTeamBindingStatus::Approved
            } else {
                HostedTeamBindingStatus::Pending
            },
            expires_at: binding_timestamp(self.expires_at)?,
        };
        attempt.to_json().map_err(|_| Error::StorageUnavailable)?;
        Ok(attempt)
    }

    fn receipt(&self) -> Result<HostedTeamBindingReceipt, Error> {
        let owner = self.owner.as_ref().ok_or(Error::StorageUnavailable)?;
        let receipt = HostedTeamBindingReceipt {
            context: self.context.clone(),
            organization_id: owner.organization,
            redeemed_at: binding_timestamp(self.redeemed_at.ok_or(Error::StorageUnavailable)?)?,
        };
        receipt.to_json().map_err(|_| Error::StorageUnavailable)?;
        Ok(receipt)
    }
}

struct ServiceScope {
    hosting_origin: String,
    allocation_id: String,
    generation: i64,
}

impl ServiceScope {
    fn owns(&self, attempt: &StoredAttempt) -> bool {
        self.hosting_origin == attempt.context.hosting_origin
            && self.allocation_id == attempt.context.allocation_id
            && self.generation == attempt.generation
    }
}

fn stored_uuid(bytes: &[u8]) -> Result<Uuid, Error> {
    let id = Uuid::from_slice(bytes).map_err(|_| Error::StorageUnavailable)?;
    scoplen_model::validate_uuid_v7(id).map_err(|_| Error::StorageUnavailable)?;
    Ok(id)
}

fn binding_timestamp(milliseconds: i64) -> Result<String, Error> {
    format_audit_timestamp(milliseconds).map_err(|_| Error::StorageUnavailable)
}

fn deployment_event(action: &str, attempt: &StoredAttempt, request: Uuid) -> Vec<u8> {
    serde_json::json!({
        "action": action,
        "attempt_id": attempt.context.id,
        "hosting_origin": attempt.context.hosting_origin,
        "allocation_id": attempt.context.allocation_id,
        "request_id": request,
        "outcome": "accepted",
    })
    .to_string()
    .into_bytes()
}

macro_rules! hosted_team_bindings {
    ($store:ty, $db:ty, $begin:literal, $clock:path, $actor:path, $org_audit:path, $deploy_audit:path, $family_lock:literal) => {
        impl $store {
            async fn hosted_team_now(tx: &mut Transaction<'_, $db>) -> Result<i64, Error> {
                $clock(tx).await.map_err(|_| Error::StorageUnavailable)
            }

            /// Admit a complete registered-service profile and its current generations.
            ///
            /// # Errors
            /// Rejects incomplete, stale or inconsistent configuration and storage failures.
            pub async fn configure_hosted_team_binding(
                &self,
                origin: &str,
                profile: Option<&HostedTeamBindingProfile>,
            ) -> Result<(), Error> {
                let mut tx = self.pool.begin_with($begin).await?;
                Self::hosted_team_now(&mut tx).await?;
                let current: Option<(String, String)> = sqlx::query_as(
                    "SELECT deployment_origin,allocation_id FROM hosted_team_binding_profile WHERE singleton=1",
                ).fetch_optional(&mut *tx).await?;
                let Some(profile) = profile else {
                    return if current.is_some() { Err(Error::Conflict) } else { Ok(()) };
                };
                profile.validate(origin)?;
                if let Some((deployment, allocation)) = current {
                    if deployment != origin || allocation != profile.allocation_id {
                        return Err(Error::Conflict);
                    }
                } else {
                    sqlx::query("INSERT INTO hosted_team_binding_profile (singleton,deployment_origin,allocation_id) VALUES (1,$1,$2)")
                        .bind(origin).bind(&profile.allocation_id).execute(&mut *tx).await?;
                }
                for service in &profile.services {
                    let digest = service.credential_digest.as_ref().map(|value| value.as_bytes().as_slice());
                    let previous: Option<(i64, Option<Vec<u8>>)> = sqlx::query_as(
                        "SELECT generation,credential_digest FROM hosted_team_binding_services WHERE hosting_origin=$1",
                    ).bind(&service.hosting_origin).fetch_optional(&mut *tx).await?;
                    if let Some((generation, existing)) = previous {
                        if generation > service.generation
                            || (generation == service.generation && existing.as_deref() != digest)
                        {
                            return Err(Error::Conflict);
                        }
                        if generation == service.generation {
                            continue;
                        }
                        sqlx::query("UPDATE hosted_team_binding_services SET generation=$2,credential_digest=$3 WHERE hosting_origin=$1")
                            .bind(&service.hosting_origin).bind(service.generation).bind(digest)
                            .execute(&mut *tx).await?;
                    } else {
                        sqlx::query("INSERT INTO hosted_team_binding_services (hosting_origin,generation,credential_digest) VALUES ($1,$2,$3)")
                            .bind(&service.hosting_origin).bind(service.generation).bind(digest)
                            .execute(&mut *tx).await?;
                    }
                }
                let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM hosted_team_binding_services")
                    .fetch_one(&mut *tx).await?;
                if usize::try_from(count).ok() != Some(profile.services.len()) {
                    return Err(Error::Conflict);
                }
                tx.commit().await?;
                Ok(())
            }

            async fn hosted_team_service(
                tx: &mut Transaction<'_, $db>,
                origin: &str,
                secret: &[u8],
            ) -> Result<ServiceScope, Error> {
                if secret.len() != 32 {
                    return Err(Error::AuthenticationRequired);
                }
                let digest = SecretBytes::<32>::new(Sha256::digest(secret).into());
                let rows: Vec<(String, String, i64, Vec<u8>)> = sqlx::query_as(
                    "SELECT s.hosting_origin,p.allocation_id,s.generation,s.credential_digest
                     FROM hosted_team_binding_services s CROSS JOIN hosted_team_binding_profile p
                     WHERE p.singleton=1 AND p.deployment_origin=$1 AND s.credential_digest IS NOT NULL",
                ).bind(origin).fetch_all(&mut **tx).await?;
                // Only deployment configuration can add services. Scan all enabled digests
                // with the secret-byte comparison, independent of which service matches.
                let mut scope = None;
                for (hosting_origin, allocation_id, generation, retained) in rows {
                    let retained = SecretBytes::<32>::from_slice(&retained).ok_or(Error::StorageUnavailable)?;
                    if retained == digest {
                        scope = Some(ServiceScope { hosting_origin, allocation_id, generation });
                    }
                }
                scope.ok_or(Error::AuthenticationRequired)
            }

            async fn stored_hosted_team_attempt(
                tx: &mut Transaction<'_, $db>,
                origin: &str,
                id: Uuid,
                now: i64,
            ) -> Result<Option<StoredAttempt>, Error> {
                let row = sqlx::query(
                    "SELECT a.* FROM hosted_team_binding_attempts a
                     JOIN hosted_team_binding_services s ON s.hosting_origin=a.hosting_origin
                     JOIN hosted_team_binding_profile p ON p.deployment_origin=a.deployment_origin AND p.allocation_id=a.allocation_id
                     WHERE a.id=$1 AND a.deployment_origin=$2 AND a.expires_at_ms>$3
                       AND s.generation=a.generation AND s.credential_digest IS NOT NULL",
                ).bind(id.as_bytes().as_slice()).bind(origin).bind(now).fetch_optional(&mut **tx).await?;
                let Some(row) = row else { return Ok(None) };
                let owner = if let Some(organization) = row.try_get::<Option<Vec<u8>>, _>("organization_id")? {
                    Some(ApprovedOwner {
                        organization: stored_uuid(&organization)?,
                        membership: stored_uuid(&row.try_get::<Vec<u8>, _>("membership_id")?)?,
                        account: stored_uuid(&row.try_get::<Vec<u8>, _>("account_id")?)?,
                        family: stored_uuid(&row.try_get::<Vec<u8>, _>("browser_family_id")?)?,
                        generation: row.try_get::<Vec<u8>, _>("credential_generation")?
                            .try_into().map_err(|_| Error::StorageUnavailable)?,
                        jkt: row.try_get("dpop_jkt")?,
                    })
                } else {
                    None
                };
                Ok(Some(StoredAttempt {
                    context: HostedTeamBindingContext {
                        id,
                        hosting_origin: row.try_get("hosting_origin")?,
                        deployment_origin: row.try_get("deployment_origin")?,
                        hosting_tenant_id: row.try_get("hosting_tenant_id")?,
                        allocation_id: row.try_get("allocation_id")?,
                    },
                    expires_at: row.try_get("expires_at_ms")?,
                    generation: row.try_get("generation")?,
                    redeemed_at: row.try_get("redeemed_at_ms")?,
                    owner,
                }))
            }

            async fn hosted_team_owner(
                tx: &mut Transaction<'_, $db>,
                account: &[u8; 16],
                organization: Uuid,
            ) -> Result<Uuid, Error> {
                Self::authorize_auth_settings(tx, account, organization, &["owner"]).await?;
                Ok(Self::read_organization_in_transaction(tx, account, organization.as_bytes()).await?.membership.id)
            }

            async fn recheck_hosted_team_owner(
                tx: &mut Transaction<'_, $db>,
                origin: &str,
                owner: &ApprovedOwner,
                now: i64,
            ) -> Result<(), Error> {
                let scope: Option<String> = sqlx::query_scalar(concat!(
                    "SELECT f.scope FROM account_browser_families f
                     JOIN account_password_bootstrap b ON b.account_id=f.account_id
                     JOIN identity_accounts a ON a.account_id=f.account_id
                     WHERE f.family_id=$1 AND f.account_id=$2 AND f.trusted_origin=$3
                       AND b.origin=$3 AND f.credential_generation=$4 AND b.credential_generation=$4
                       AND f.dpop_jkt=$5 AND f.created_at_ms<=$6 AND f.expires_at_ms>$6
                       AND f.revoked_at_ms IS NULL AND b.password_profile=1 AND a.password_owned",
                    $family_lock
                )).bind(owner.family.as_bytes().as_slice()).bind(owner.account.as_bytes().as_slice())
                    .bind(origin).bind(owner.generation.as_slice()).bind(&owner.jkt).bind(now)
                    .fetch_optional(&mut **tx).await?;
                if !scope.as_deref().is_some_and(|scope| AccountBrowserAccessScope::HostingBind.is_present_in(scope)) {
                    return Err(Error::NotFound);
                }
                let current = Self::hosted_team_owner(tx, owner.account.as_bytes(), owner.organization)
                    .await.map_err(|error| match error {
                        Error::PermissionDenied | Error::AuthenticationRequired => Error::NotFound,
                        other => other,
                    })?;
                if current != owner.membership {
                    return Err(Error::NotFound);
                }
                Ok(())
            }

            /// Start or recover one exact attempt scoped to the admitted service credential.
            ///
            /// # Errors
            /// Rejects invalid input, stale authority, foreign scope and unavailable storage.
            pub async fn start_hosted_team_binding(
                &self,
                origin: &str,
                secret: &[u8],
                start: &HostedTeamBindingStart,
                request_id: Uuid,
            ) -> Result<HostedTeamBindingAttempt, Error> {
                start.to_json().map_err(|_| Error::InvalidRequest)?;
                let mut tx = self.pool.begin_with($begin).await?;
                let now = Self::hosted_team_now(&mut tx).await?;
                let scope = Self::hosted_team_service(&mut tx, origin, secret).await?;
                let expiry = start.expires_at_start(now).map_err(|_| Error::NotFound)?;
                if let Some(attempt) = Self::stored_hosted_team_attempt(&mut tx, origin, start.id, now).await? {
                    if !scope.owns(&attempt) {
                        return Err(Error::NotFound);
                    }
                    if let Some(owner) = &attempt.owner {
                        Self::recheck_hosted_team_owner(&mut tx, origin, owner, now).await?;
                    }
                    if attempt.context.hosting_tenant_id != start.hosting_tenant_id {
                        return Err(Error::Conflict);
                    }
                    start.expires_at_start(Self::hosted_team_now(&mut tx).await?).map_err(|_| Error::NotFound)?;
                    return attempt.response();
                }
                let attempt = StoredAttempt {
                    context: HostedTeamBindingContext {
                        id: start.id,
                        hosting_origin: scope.hosting_origin,
                        deployment_origin: origin.into(),
                        allocation_id: scope.allocation_id,
                        hosting_tenant_id: start.hosting_tenant_id.clone(),
                    },
                    generation: scope.generation,
                    expires_at: expiry,
                    owner: None,
                    redeemed_at: None,
                };
                let response = attempt.response()?;
                let inserted = sqlx::query(
                    "INSERT INTO hosted_team_binding_attempts
                        (id,hosting_origin,deployment_origin,allocation_id,hosting_tenant_id,generation,expires_at_ms)
                     VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(id) DO NOTHING",
                ).bind(start.id.as_bytes().as_slice()).bind(&attempt.context.hosting_origin)
                    .bind(origin).bind(&attempt.context.allocation_id).bind(&start.hosting_tenant_id)
                    .bind(scope.generation).bind(expiry).execute(&mut *tx).await?;
                if inserted.rows_affected() != 1 {
                    return Err(Error::NotFound);
                }
                let audit = deployment_event("hosting.team_binding_started", &attempt, request_id);
                $deploy_audit(&mut tx, &audit, now).await.map_err(|_| Error::StorageUnavailable)?;
                start.expires_at_start(Self::hosted_team_now(&mut tx).await?).map_err(|_| Error::NotFound)?;
                tx.commit().await.map_err(|_| Error::CommitOutcomeUnknown)?;
                Ok(response)
            }

            /// Resolve a selected Organization for review or record its explicit Owner approval.
            ///
            /// # Errors
            /// Requires a live scoped browser session, current Owner/Cedar and exact attempt.
            pub async fn review_hosted_team_binding(
                &self,
                browser: &CurrentAccountBrowserSession,
                organization: Uuid,
                id: Uuid,
                approve: bool,
                request_id: Uuid,
            ) -> Result<HostedTeamBindingAttempt, Error> {
                let mut tx = self.pool.begin_with($begin).await?;
                let now = Self::hosted_team_now(&mut tx).await?;
                $actor(&mut tx, browser, 0).await?;
                if !AccountBrowserAccessScope::HostingBind.is_present_in(&browser.scope) {
                    return Err(Error::PermissionDenied);
                }
                let mut attempt = Self::stored_hosted_team_attempt(&mut tx, browser.trusted_origin(), id, now)
                    .await?.ok_or(Error::NotFound)?;
                let family = Uuid::from_bytes(browser.family_id);
                if attempt.owner.as_ref().is_some_and(|owner| {
                    owner.organization != organization || owner.family != family
                }) {
                    return Err(Error::NotFound);
                }
                let membership = Self::hosted_team_owner(&mut tx, &browser.account_id, organization).await?;
                let owner = ApprovedOwner {
                    organization, membership, account: Uuid::from_bytes(browser.account_id), family,
                    generation: browser.credential_generation().to_be_bytes(),
                    jkt: browser.jkt.clone(),
                };
                if attempt.owner.as_ref().is_some_and(|approved| approved != &owner) {
                    return Err(Error::NotFound);
                }
                let changed = approve && attempt.owner.is_none();
                let password_at = if changed {
                    let created: i64 = sqlx::query_scalar(
                        "SELECT created_at_ms FROM account_browser_families WHERE family_id=$1",
                    ).bind(browser.family_id.as_slice()).fetch_one(&mut *tx).await?;
                    Some(created)
                } else {
                    None
                };
                let now = Self::hosted_team_now(&mut tx).await?;
                check_review_time(now, attempt.expires_at, password_at)?;
                if changed {
                    let updated = sqlx::query(
                        "UPDATE hosted_team_binding_attempts SET organization_id=$2,membership_id=$3,account_id=$4,
                            browser_family_id=$5,credential_generation=$6,dpop_jkt=$7
                         WHERE id=$1 AND organization_id IS NULL",
                    ).bind(id.as_bytes().as_slice()).bind(organization.as_bytes().as_slice())
                        .bind(membership.as_bytes().as_slice()).bind(browser.account_id.as_slice())
                        .bind(browser.family_id.as_slice()).bind(owner.generation.as_slice()).bind(&owner.jkt)
                        .execute(&mut *tx).await?;
                    if updated.rows_affected() != 1 {
                        return Err(Error::NotFound);
                    }
                    let audit = actor_audit(browser, serde_json::json!({
                        "action": "organization.hosting_binding_approved",
                        "organization_id": organization,
                        "account_id": owner.account,
                        "membership_id": owner.membership,
                        "attempt_id": id,
                        "hosting_origin": attempt.context.hosting_origin,
                        "allocation_id": attempt.context.allocation_id,
                        "request_id": request_id,
                    }))?;
                    $org_audit(&mut tx, organization.into_bytes(), &audit, now)
                        .await.map_err(|_| Error::StorageUnavailable)?;
                    attempt.owner = Some(owner);
                }
                let response = attempt.response()?;
                $actor(&mut tx, browser, 0).await?;
                check_review_time(Self::hosted_team_now(&mut tx).await?, attempt.expires_at, password_at)?;
                if changed {
                    tx.commit().await.map_err(|_| Error::CommitOutcomeUnknown)?;
                }
                Ok(response)
            }

            /// Redeem or recover the original immutable receipt after rechecking native authority.
            ///
            /// # Errors
            /// Rejects foreign or stale scope, expiry, lost original native authority and storage errors.
            pub async fn redeem_hosted_team_binding(
                &self,
                origin: &str,
                secret: &[u8],
                id: Uuid,
                request_id: Uuid,
            ) -> Result<HostedTeamBindingRedemption, Error> {
                let mut tx = self.pool.begin_with($begin).await?;
                let now = Self::hosted_team_now(&mut tx).await?;
                let scope = Self::hosted_team_service(&mut tx, origin, secret).await?;
                let mut attempt = Self::stored_hosted_team_attempt(&mut tx, origin, id, now)
                    .await?.filter(|attempt| scope.owns(attempt)).ok_or(Error::NotFound)?;
                let Some(owner) = &attempt.owner else {
                    check_review_time(Self::hosted_team_now(&mut tx).await?, attempt.expires_at, None)?;
                    return Ok(HostedTeamBindingRedemption::Pending(attempt.response()?));
                };
                Self::recheck_hosted_team_owner(&mut tx, origin, owner, now).await?;
                let now = Self::hosted_team_now(&mut tx).await?;
                check_review_time(now, attempt.expires_at, None)?;
                if attempt.redeemed_at.is_some() {
                    return Ok(HostedTeamBindingRedemption::Receipt(attempt.receipt()?));
                }
                attempt.redeemed_at = Some(now);
                let receipt = attempt.receipt()?;
                let updated = sqlx::query(
                    "UPDATE hosted_team_binding_attempts SET redeemed_at_ms=$2
                     WHERE id=$1 AND organization_id IS NOT NULL AND redeemed_at_ms IS NULL",
                ).bind(id.as_bytes().as_slice()).bind(now).execute(&mut *tx).await?;
                if updated.rows_affected() != 1 {
                    return Err(Error::NotFound);
                }
                let audit = deployment_event("hosting.team_binding_redeemed", &attempt, request_id);
                $deploy_audit(&mut tx, &audit, now).await.map_err(|_| Error::StorageUnavailable)?;
                let now = Self::hosted_team_now(&mut tx).await?;
                check_review_time(now, attempt.expires_at, None)?;
                Self::recheck_hosted_team_owner(&mut tx, origin, owner, now).await?;
                tx.commit().await.map_err(|_| Error::CommitOutcomeUnknown)?;
                Ok(HostedTeamBindingRedemption::Receipt(receipt))
            }
        }
    };
}

fn check_review_time(now: i64, expires_at: i64, password_at: Option<i64>) -> Result<(), Error> {
    if now >= expires_at {
        return Err(Error::NotFound);
    }
    if password_at.is_some_and(|created| now < created || now - created > PASSWORD_MAX_AGE_MS) {
        return Err(Error::PermissionDenied);
    }
    Ok(())
}

hosted_team_bindings!(
    SqliteStore,
    Sqlite,
    "BEGIN IMMEDIATE",
    sqlite_account_entry_now,
    sqlite_actor,
    append_audit_event_in_transaction,
    append_deployment_audit_event_in_transaction,
    ""
);
hosted_team_bindings!(
    PostgresStore,
    Postgres,
    "BEGIN",
    postgres_account_entry_now,
    postgres_actor,
    append_audit_event_in_postgres_transaction,
    append_deployment_audit_event_in_postgres_transaction,
    " FOR SHARE OF f,b,a"
);
