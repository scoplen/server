// SPDX-License-Identifier: AGPL-3.0-only
//! Durable D-182 hosting authority and one-use Personal registration grants.

use std::{fmt, time::Duration};

use scoplen_api::hosted_personal_registration::{
    HostedPersonalGrant, HostedPersonalGrantContext, HostedPersonalGrantStart,
    HostedPersonalReceipt, HostedRegistrationChallengeRequest, MAX_HOSTED_PERSONAL_PENDING_GRANTS,
};
use scoplen_crypto::SecretBytes;
use sha2::{Digest as _, Sha256};
use sqlx::{Postgres, Row, Sqlite, Transaction};
use thiserror::Error;
use tokio::time::{Instant, timeout_at};
use uuid::Uuid;

use crate::{
    PostgresStore, RelationalStore, SqliteStore,
    account_entry_admission::{
        AccountEntryStateError, postgres_account_entry_now, sqlite_account_entry_now, valid_id,
    },
};

const GRANT_WRITE_BUDGET: Duration = Duration::from_secs(10);

/// Deployment configuration for one registered hosting service.
#[derive(Clone)]
pub struct HostedPersonalService {
    /// Exact registered HTTPS origin.
    pub hosting_origin: String,
    /// Positive monotonic configuration generation.
    pub generation: i64,
    /// Digest of the raw service credential, or absence for a disabled generation.
    pub credential_digest: Option<SecretBytes<32>>,
}

impl fmt::Debug for HostedPersonalService {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HostedPersonalService")
            .field("hosting_origin", &self.hosting_origin)
            .field("generation", &self.generation)
            .field("enabled", &self.credential_digest.is_some())
            .finish()
    }
}

/// The service's scoped read result.
#[derive(Debug)]
pub enum HostedPersonalGrantRead {
    /// Live grant awaiting registration.
    Pending(HostedPersonalGrant),
    /// Immutable successful registration.
    Registered(HostedPersonalReceipt),
}

/// Fixed failures with no credential or database details.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum HostedPersonalRegistrationError {
    /// Invalid syntax or initial configuration.
    #[error("invalid hosted Personal registration input")]
    Invalid,
    /// Service credential or native grant is unusable.
    #[error("hosted Personal authentication is required")]
    AuthenticationRequired,
    /// Scoped resource is unavailable.
    #[error("hosted Personal grant is unavailable")]
    NotFound,
    /// Registration is closed or a grant is required.
    #[error("hosted Personal registration is denied")]
    PolicyDenied,
    /// The request conflicts with existing registration state.
    #[error("hosted Personal registration conflicts with retained state")]
    Conflict,
    /// All outstanding grant slots are in use.
    #[error("hosted Personal grant capacity is exhausted")]
    QuotaExceeded,
    /// A database operation failed before known completion.
    #[error("hosted Personal registration storage is unavailable")]
    Storage,
    /// A service write's final commit could not be confirmed.
    #[error("hosted Personal registration commit outcome is unknown")]
    CommitOutcomeUnknown,
}

use HostedPersonalRegistrationError as Error;

impl From<sqlx::Error> for Error {
    fn from(_: sqlx::Error) -> Self {
        Self::Storage
    }
}

impl From<AccountEntryStateError> for Error {
    fn from(_: AccountEntryStateError) -> Self {
        Self::Storage
    }
}

struct StoredGrant {
    grant: HostedPersonalGrant,
    generation: i64,
    digest: SecretBytes<32>,
    canceled: bool,
    registered: Option<(Uuid, i64)>,
}

fn hash(secret: &[u8]) -> Result<SecretBytes<32>, Error> {
    if secret.len() != 32 {
        return Err(Error::AuthenticationRequired);
    }
    Ok(SecretBytes::new(Sha256::digest(secret).into()))
}

fn stored_uuid(bytes: &[u8]) -> Result<Uuid, Error> {
    let id = Uuid::from_slice(bytes).map_err(|_| Error::Storage)?;
    valid_id(id)?;
    Ok(id)
}

fn validate_origin(origin: &str) -> Result<(), Error> {
    if origin.len() <= 253
        && url::Url::parse(origin).is_ok_and(|value| {
            value.scheme() == "https" && value.origin().ascii_serialization() == origin
        })
    {
        Ok(())
    } else {
        Err(Error::Invalid)
    }
}

async fn sqlite_begin(store: &SqliteStore) -> Result<Transaction<'_, Sqlite>, sqlx::Error> {
    store.pool().begin_with("BEGIN IMMEDIATE").await
}

async fn postgres_begin(store: &PostgresStore) -> Result<Transaction<'_, Postgres>, sqlx::Error> {
    store.pool().begin().await
}

macro_rules! hosted_personal_store {
    ($store:ty,$db:ty,$begin:ident,$now:path,$get:ident,$auth:ident,$profile:ident,$native:ident,$consume:ident,$append:path) => {
        impl $store {
            /// Admit the configured profile and monotonic credential generations at startup.
            ///
            /// # Errors
            /// An incomplete, stale or inconsistent registry, or a storage failure, rejects startup.
            pub async fn configure_hosted_personal(
                &self,
                origin: &str,
                services: Option<&[HostedPersonalService]>,
            ) -> Result<(), Error> {
                let mut tx = $begin(self).await?;
                $now(&mut tx).await?;
                let retained = $profile(&mut tx).await?;
                let Some(services) = services else {
                    return if retained.is_some() {
                        Err(Error::Conflict)
                    } else {
                        tx.commit().await.map_err(Into::into)
                    };
                };
                validate_origin(origin)?;
                if services.is_empty() || retained.as_deref().is_some_and(|known| known != origin) {
                    return Err(Error::Invalid);
                }
                if retained.is_none() {
                    sqlx::query("INSERT INTO hosted_personal_registration_profile (singleton,deployment_origin) VALUES (1,$1)")
                        .bind(origin).execute(&mut *tx).await?;
                }
                let mut origins = std::collections::HashSet::new();
                for service in services {
                    validate_origin(&service.hosting_origin)?;
                    if service.generation <= 0 || !origins.insert(service.hosting_origin.as_str()) {
                        return Err(Error::Invalid);
                    }
                    let digest = service.credential_digest.as_ref().map(|value| value.as_bytes().as_slice());
                    let current: Option<(i64, Option<Vec<u8>>)> = sqlx::query_as(
                        "SELECT generation,credential_digest FROM hosted_personal_services WHERE hosting_origin=$1",
                    ).bind(&service.hosting_origin).fetch_optional(&mut *tx).await?;
                    if let Some((generation, existing)) = current {
                        if generation > service.generation || (generation == service.generation && existing.as_deref() != digest) {
                            return Err(Error::Conflict);
                        }
                        if generation == service.generation {
                            continue;
                        }
                        sqlx::query("UPDATE hosted_personal_services SET generation=$2,credential_digest=$3 WHERE hosting_origin=$1")
                            .bind(&service.hosting_origin).bind(service.generation).bind(digest)
                            .execute(&mut *tx).await?;
                    } else {
                        sqlx::query("INSERT INTO hosted_personal_services (hosting_origin,generation,credential_digest) VALUES ($1,$2,$3)")
                            .bind(&service.hosting_origin).bind(service.generation).bind(digest)
                            .execute(&mut *tx).await?;
                    }
                }
                let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM hosted_personal_services")
                    .fetch_one(&mut *tx).await?;
                if usize::try_from(count).ok() != Some(services.len()) {
                    return Err(Error::Conflict);
                }
                tx.commit().await?;
                Ok(())
            }

            /// Issue a scoped grant or recover its exact live issuance.
            ///
            /// # Errors
            /// Registration policy, credential, time, capacity, ownership or storage can deny issuance.
            pub async fn start_hosted_personal_grant(
                &self,
                origin: &str,
                service_secret: &[u8],
                request: &HostedPersonalGrantStart,
                registration_enabled: bool,
            ) -> Result<HostedPersonalGrant, Error> {
                request.to_json().map_err(|_| Error::Invalid)?;
                let deadline = Instant::now() + GRANT_WRITE_BUDGET;
                let mut tx = timeout_at(deadline, $begin(self)).await.map_err(|_| Error::Storage)??;
                let staged = timeout_at(deadline, async {
                    let now = $now(&mut tx).await?;
                    let (hosting_origin, generation) = $auth(&mut tx, origin, service_secret).await?;
                    if !registration_enabled {
                        return Err(Error::PolicyDenied);
                    }
                    let expires_at = request.expires_at_start(now).map_err(|_| Error::Invalid)?;
                    if let Some(retained) = $get(&mut tx, origin, request.id).await? {
                        if retained.grant.context.hosting_origin != hosting_origin
                            || retained.canceled || retained.registered.is_some() || retained.generation != generation
                            || retained.grant.context.hosting_tenant_id != request.hosting_tenant_id
                            || retained.grant.context.allocation_id != request.allocation_id
                            || retained.digest != SecretBytes::new(request.grant_digest)
                        {
                            return Err(Error::Conflict);
                        }
                        return Ok((retained.grant, false));
                    }
                    let blocked: bool = sqlx::query_scalar(
                        "SELECT EXISTS(SELECT 1 FROM hosted_personal_grants
                          WHERE hosting_origin=$1 AND allocation_id=$2 AND
                           (account_id IS NOT NULL OR (NOT canceled AND generation=$3 AND expires_at_ms>$4)))",
                    ).bind(&hosting_origin).bind(&request.allocation_id).bind(generation).bind(now)
                        .fetch_one(&mut *tx).await?;
                    if blocked {
                        return Err(Error::Conflict);
                    }
                    let duplicate_digest: bool = sqlx::query_scalar(
                        "SELECT EXISTS(SELECT 1 FROM hosted_personal_grants g
                          JOIN hosted_personal_services s ON s.hosting_origin=g.hosting_origin AND s.generation=g.generation
                          WHERE g.grant_digest=$1 AND g.account_id IS NULL AND NOT g.canceled
                            AND g.expires_at_ms>$2 AND s.credential_digest IS NOT NULL)",
                    ).bind(request.grant_digest.as_slice()).bind(now).fetch_one(&mut *tx).await?;
                    if duplicate_digest {
                        return Err(Error::Conflict);
                    }
                    let pending: i64 = sqlx::query_scalar(
                        "SELECT COUNT(*) FROM hosted_personal_grants g
                          JOIN hosted_personal_services s ON s.hosting_origin=g.hosting_origin AND s.generation=g.generation
                          WHERE g.account_id IS NULL AND NOT g.canceled AND g.expires_at_ms>$1
                            AND s.credential_digest IS NOT NULL",
                    ).bind(now).fetch_one(&mut *tx).await?;
                    if usize::try_from(pending).map_err(|_| Error::Storage)? >= MAX_HOSTED_PERSONAL_PENDING_GRANTS {
                        return Err(Error::QuotaExceeded);
                    }
                    let grant = HostedPersonalGrant {
                        context: HostedPersonalGrantContext {
                            id: request.id,
                            hosting_origin,
                            deployment_origin: origin.to_owned(),
                            hosting_tenant_id: request.hosting_tenant_id.clone(),
                            allocation_id: request.allocation_id.clone(),
                        },
                        expires_at,
                    };
                    let event = audit(b"spl-hosted-personal-grant-issued-v1", &grant)?;
                    sqlx::query("INSERT INTO hosted_personal_grants
                        (id,hosting_origin,hosting_tenant_id,allocation_id,generation,grant_digest,expires_at_ms)
                        VALUES ($1,$2,$3,$4,$5,$6,$7)")
                        .bind(request.id.as_bytes().as_slice()).bind(&grant.context.hosting_origin)
                        .bind(&grant.context.hosting_tenant_id).bind(&grant.context.allocation_id)
                        .bind(generation).bind(request.grant_digest.as_slice()).bind(expires_at)
                        .execute(&mut *tx).await?;
                    $append(&mut tx, &event, now).await.map_err(|_| Error::Storage)?;
                    request.expires_at_start($now(&mut tx).await?).map_err(|_| Error::Invalid)?;
                    Ok((grant, true))
                }).await.unwrap_or(Err(Error::Storage));
                let (grant, changed) = match staged {
                    Ok(value) => value,
                    Err(error) => {
                        tx.rollback().await?;
                        return Err(error);
                    }
                };
                // A deadline may abort preparation, while COMMIT must report its own outcome.
                tx.commit().await.map_err(|_| if changed { Error::CommitOutcomeUnknown } else { Error::Storage })?;
                Ok(grant)
            }

            /// Read one exact grant or its original receipt using current service authority.
            ///
            /// # Errors
            /// Noncurrent credentials, absent or foreign grants and storage failures are refused.
            pub async fn read_hosted_personal_grant(
                &self,
                origin: &str,
                service_secret: &[u8],
                id: Uuid,
            ) -> Result<HostedPersonalGrantRead, Error> {
                let mut tx = $begin(self).await?;
                let now = $now(&mut tx).await?;
                let (hosting_origin, generation) = $auth(&mut tx, origin, service_secret).await?;
                let grant = $get(&mut tx, origin, id).await?
                    .filter(|grant| grant.grant.context.hosting_origin == hosting_origin)
                    .ok_or(Error::NotFound)?;
                let result = if let Some((account_id, registered_at)) = grant.registered {
                    let receipt = HostedPersonalReceipt { grant: grant.grant, account_id, registered_at };
                    receipt.to_json().map_err(|_| Error::Storage)?;
                    HostedPersonalGrantRead::Registered(receipt)
                } else {
                    if grant.canceled || grant.generation != generation || grant.grant.expires_at <= now {
                        return Err(Error::NotFound);
                    }
                    HostedPersonalGrantRead::Pending(grant.grant)
                };
                tx.commit().await?;
                Ok(result)
            }

            /// Cancel a pending grant without mutating native Account state.
            ///
            /// # Errors
            /// Only current hosting authority for the live grant can cancel it.
            pub async fn cancel_hosted_personal_grant(
                &self,
                origin: &str,
                service_secret: &[u8],
                id: Uuid,
            ) -> Result<(), Error> {
                let deadline = Instant::now() + GRANT_WRITE_BUDGET;
                let mut tx = timeout_at(deadline, $begin(self)).await.map_err(|_| Error::Storage)??;
                let staged = timeout_at(deadline, async {
                    let now = $now(&mut tx).await?;
                    let (hosting_origin, generation) = $auth(&mut tx, origin, service_secret).await?;
                    let grant = $get(&mut tx, origin, id).await?
                        .filter(|grant| grant.grant.context.hosting_origin == hosting_origin)
                        .ok_or(Error::NotFound)?;
                    if grant.registered.is_some() {
                        return Err(Error::Conflict);
                    }
                    if grant.generation != generation || grant.grant.expires_at <= now {
                        return Err(Error::NotFound);
                    }
                    if grant.canceled {
                        return Ok(false);
                    }
                    sqlx::query("UPDATE hosted_personal_grants SET canceled=TRUE WHERE id=$1")
                        .bind(id.as_bytes().as_slice()).execute(&mut *tx).await?;
                    let event = audit(b"spl-hosted-personal-grant-canceled-v1", &grant.grant)?;
                    $append(&mut tx, &event, now).await.map_err(|_| Error::Storage)?;
                    if $now(&mut tx).await? >= grant.grant.expires_at {
                        return Err(Error::NotFound);
                    }
                    Ok(true)
                }).await.unwrap_or(Err(Error::Storage));
                let changed = match staged {
                    Ok(value) => value,
                    Err(error) => {
                        tx.rollback().await?;
                        return Err(error);
                    }
                };
                tx.commit().await.map_err(|_| if changed { Error::CommitOutcomeUnknown } else { Error::Storage })
            }
        }

        async fn $profile(tx: &mut Transaction<'_, $db>) -> Result<Option<String>, Error> {
            sqlx::query_scalar("SELECT deployment_origin FROM hosted_personal_registration_profile WHERE singleton=1")
                .fetch_optional(&mut **tx).await.map_err(Into::into)
        }

        async fn $auth(
            tx: &mut Transaction<'_, $db>,
            origin: &str,
            secret: &[u8],
        ) -> Result<(String, i64), Error> {
            let digest = hash(secret)?;
            if $profile(tx).await?.as_deref() != Some(origin) {
                return Err(Error::AuthenticationRequired);
            }
            let retained: Option<(String, i64, Vec<u8>)> = sqlx::query_as(
                "SELECT hosting_origin,generation,credential_digest FROM hosted_personal_services WHERE credential_digest=$1",
            ).bind(digest.as_bytes().as_slice()).fetch_optional(&mut **tx).await?;
            let (hosting_origin, generation, retained) = retained.ok_or(Error::AuthenticationRequired)?;
            let retained = SecretBytes::<32>::from_slice(&retained).ok_or(Error::Storage)?;
            if retained != digest {
                return Err(Error::AuthenticationRequired);
            }
            Ok((hosting_origin, generation))
        }

        async fn $get(
            tx: &mut Transaction<'_, $db>,
            origin: &str,
            id: Uuid,
        ) -> Result<Option<StoredGrant>, Error> {
            let row = sqlx::query("SELECT hosting_origin,hosting_tenant_id,allocation_id,generation,
                grant_digest,expires_at_ms,canceled,account_id,registered_at_ms FROM hosted_personal_grants WHERE id=$1")
                .bind(id.as_bytes().as_slice()).fetch_optional(&mut **tx).await?;
            let Some(row) = row else { return Ok(None); };
            let stored_account: Option<Vec<u8>> = row.try_get("account_id")?;
            let registered = match (stored_account, row.try_get::<Option<i64>, _>("registered_at_ms")?) {
                (Some(account_id), Some(at)) => Some((stored_uuid(&account_id)?, at)),
                (None, None) => None,
                _ => return Err(Error::Storage),
            };
            let digest: Vec<u8> = row.try_get("grant_digest")?;
            Ok(Some(StoredGrant {
                grant: HostedPersonalGrant {
                    context: HostedPersonalGrantContext {
                        id, hosting_origin: row.try_get("hosting_origin")?, deployment_origin: origin.to_owned(),
                        hosting_tenant_id: row.try_get("hosting_tenant_id")?, allocation_id: row.try_get("allocation_id")?,
                    },
                    expires_at: row.try_get("expires_at_ms")?,
                },
                generation: row.try_get("generation")?,
                digest: SecretBytes::from_slice(&digest).ok_or(Error::Storage)?,
                canceled: row.try_get("canceled")?,
                registered,
            }))
        }

        pub(crate) async fn $native(
            tx: &mut Transaction<'_, $db>,
            origin: &str,
            request: &HostedRegistrationChallengeRequest,
            now: i64,
        ) -> Result<i64, Error> {
            if $profile(tx).await?.as_deref() != Some(origin) {
                return Err(Error::AuthenticationRequired);
            }
            let grant = $get(tx, origin, request.grant_id).await?.ok_or(Error::AuthenticationRequired)?;
            if grant.digest != hash(request.grant_secret.as_bytes())?
                || grant.canceled || grant.registered.is_some() || grant.grant.expires_at <= now
            {
                return Err(Error::AuthenticationRequired);
            }
            let current: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM hosted_personal_services WHERE hosting_origin=$1 AND generation=$2 AND credential_digest IS NOT NULL)",
            ).bind(&grant.grant.context.hosting_origin).bind(grant.generation).fetch_one(&mut **tx).await?;
            if !current {
                return Err(Error::AuthenticationRequired);
            }
            Ok(grant.grant.expires_at)
        }

        pub(crate) async fn $consume(
            tx: &mut Transaction<'_, $db>,
            origin: &str,
            grant_id: Option<Uuid>,
            account_id: Uuid,
            now: i64,
        ) -> Result<Option<i64>, Error> {
            let profile = $profile(tx).await?;
            let Some(grant_id) = grant_id else {
                return if profile.is_none() { Ok(None) } else { Err(Error::PolicyDenied) };
            };
            if profile.as_deref() != Some(origin) {
                return Err(Error::AuthenticationRequired);
            }
            let grant = $get(tx, origin, grant_id).await?.ok_or(Error::AuthenticationRequired)?;
            let current: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM hosted_personal_services WHERE hosting_origin=$1 AND generation=$2 AND credential_digest IS NOT NULL)",
            ).bind(&grant.grant.context.hosting_origin).bind(grant.generation).fetch_one(&mut **tx).await?;
            if !current || grant.canceled || grant.registered.is_some() || grant.grant.expires_at <= now {
                return Err(Error::AuthenticationRequired);
            }
            let event = audit(b"spl-hosted-personal-grant-consumed-v1", &grant.grant)?;
            let affected = sqlx::query("UPDATE hosted_personal_grants SET account_id=$2,registered_at_ms=$3 WHERE id=$1 AND account_id IS NULL")
                .bind(grant_id.as_bytes().as_slice()).bind(account_id.as_bytes().as_slice()).bind(now)
                .execute(&mut **tx).await?.rows_affected();
            if affected != 1 {
                return Err(Error::Storage);
            }
            $append(tx, &event, now).await.map_err(|_| Error::Storage)?;
            Ok(Some(grant.grant.expires_at))
        }
    };
}

fn audit(label: &[u8], grant: &HostedPersonalGrant) -> Result<Vec<u8>, Error> {
    let mut event = label.to_vec();
    event.extend_from_slice(&grant.to_json().map_err(|_| Error::Storage)?);
    Ok(event)
}

hosted_personal_store!(
    SqliteStore,
    Sqlite,
    sqlite_begin,
    sqlite_account_entry_now,
    get_sqlite_grant,
    authenticate_sqlite_service,
    sqlite_hosted_personal_origin,
    check_sqlite_hosted_native_grant,
    consume_sqlite_hosted_native_grant,
    crate::append_deployment_audit_event_in_transaction
);
hosted_personal_store!(
    PostgresStore,
    Postgres,
    postgres_begin,
    postgres_account_entry_now,
    get_postgres_grant,
    authenticate_postgres_service,
    postgres_hosted_personal_origin,
    check_postgres_hosted_native_grant,
    consume_postgres_hosted_native_grant,
    crate::append_deployment_audit_event_in_postgres_transaction
);
