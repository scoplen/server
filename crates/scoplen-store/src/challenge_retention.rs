// SPDX-License-Identifier: AGPL-3.0-only
//! Retire expired authentication challenges even when nobody signs in.

use crate::{PostgresStore, SqliteStore, operator_sessions, operator_setup};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Counts from a confirmed maintenance transaction.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ChallengeCleanupReport {
    /// Expired device challenges, including consumed nonces.
    pub device_challenges: u64,
    /// Expired Operator setup and login ceremonies.
    pub operator_ceremonies: u64,
}

/// Content-free errors for background maintenance.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum ChallengeCleanupError {
    #[error("authentication challenge storage unavailable")]
    Database,
    #[error("authentication challenge clock unavailable")]
    Clock,
    #[error("authentication challenge cleanup commit outcome is unknown")]
    CommitOutcomeUnknown,
}

impl From<sqlx::Error> for ChallengeCleanupError {
    fn from(_: sqlx::Error) -> Self {
        Self::Database
    }
}

fn now_ms() -> Result<i64, ChallengeCleanupError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|value| i64::try_from(value.as_millis()).ok())
        .filter(|value| *value > 0)
        .ok_or(ChallengeCleanupError::Clock)
}

macro_rules! challenge_store {
    ($store:ty, $db:ty, $begin:ident, $lock:ident, $suffix:literal) => {
        impl $store {
            /// Remove at most 128 expired rows per table, independently of session retirement.
            ///
            /// # Errors
            /// Returns a fixed error without counts when the clock, storage or commit fails.
            pub async fn cleanup_auth_challenges(
                &self,
            ) -> Result<ChallengeCleanupReport, ChallengeCleanupError> {
                self.retire_auth_challenges(now_ms).await
            }

            async fn retire_auth_challenges(
                &self,
                clock: impl FnOnce() -> Result<i64, ChallengeCleanupError>,
            ) -> Result<ChallengeCleanupReport, ChallengeCleanupError> {
                let mut tx = operator_sessions::$begin(self).await?;
                // Setup and login verify the same table under separate locks. Take both
                // before sampling expiry so a ceremony in verification stays intact.
                operator_setup::$lock(&mut tx).await?;
                operator_sessions::$lock(&mut tx).await?;
                let now = clock()?;
                let device_challenges = sqlx::query::<$db>(concat!(
                    "DELETE FROM device_auth_challenges WHERE expires_at_ms <= $1 AND nonce_digest IN (",
                    "SELECT nonce_digest FROM device_auth_challenges WHERE expires_at_ms <= $1 ",
                    "ORDER BY expires_at_ms LIMIT 128", $suffix, ")"
                ))
                .bind(now)
                .execute(&mut *tx)
                .await?
                .rows_affected();
                let operator_ceremonies = sqlx::query::<$db>(concat!(
                    "DELETE FROM operator_ceremonies WHERE expires_at_s <= $1 AND ceremony_id IN (",
                    "SELECT ceremony_id FROM operator_ceremonies WHERE expires_at_s <= $1 ",
                    "ORDER BY expires_at_s LIMIT 128", $suffix, ")"
                ))
                .bind(now / 1_000)
                .execute(&mut *tx)
                .await?
                .rows_affected();
                let report = ChallengeCleanupReport { device_challenges, operator_ceremonies };
                if report == ChallengeCleanupReport::default() {
                    tx.rollback().await?;
                } else {
                    tx.commit().await.map_err(|_| ChallengeCleanupError::CommitOutcomeUnknown)?;
                }
                Ok(report)
            }
        }
    };
}

challenge_store!(SqliteStore, sqlx::Sqlite, sqlite_begin, sqlite_lock, "");
challenge_store!(
    PostgresStore,
    sqlx::Postgres,
    postgres_begin,
    postgres_lock,
    " FOR UPDATE SKIP LOCKED"
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RelationalStore;

    #[tokio::test]
    async fn challenges_wait_for_exact_expiry_and_retry_in_bounded_atomic_batches() {
        let directory =
            std::env::temp_dir().join(format!("scoplen-challenge-clock-{}", uuid::Uuid::now_v7()));
        let store = SqliteStore::open(&directory.join("store.sqlite")).await.expect("store");
        let mut tx = store.pool().begin().await.expect("fixtures");
        for index in 0..130_u8 {
            let expires = if index == 129 { 1_001_i64 } else { 1_000 };
            let consumed = index % 2 == 0 || index == 129;
            sqlx::query(
                "INSERT INTO device_auth_challenges (nonce_digest,device_id,issued_at_ms,expires_at_ms,consumed_at_ms)
                 VALUES ($1,$2,$3,$4,$5)",
            )
            .bind([index; 32].as_slice())
            .bind([index; 16].as_slice())
            .bind((expires - 120) * 1_000)
            .bind(expires * 1_000)
            .bind(consumed.then_some(950_000_i64))
            .execute(&mut *tx)
            .await
            .expect("device challenge");
            let setup = index % 2 == 0;
            sqlx::query(
                "INSERT INTO operator_ceremonies (ceremony_id,purpose,operator_id,setup_digest,browser_jkt,
                 trusted_origin,rp_id,issued_at_s,expires_at_s,state_version,library_state,consumed_at_s)
                 VALUES ($1,$2,$3,$4,$5,'https://example.test','example.test',$6,$7,1,$8,$9)",
            )
            .bind([index; 16].as_slice())
            .bind(if setup { 1_i64 } else { 2 })
            .bind(setup.then_some([index; 16].as_slice()))
            .bind(setup.then_some([index; 32].as_slice()))
            .bind("a".repeat(43))
            .bind(expires - 300)
            .bind(expires)
            .bind([1_u8].as_slice())
            .bind(consumed.then_some(950_i64))
            .execute(&mut *tx)
            .await
            .expect("Operator ceremony");
        }
        tx.commit().await.expect("commit fixtures");
        assert_eq!(
            store.retire_auth_challenges(|| Ok(999_999)).await.unwrap(),
            ChallengeCleanupReport::default()
        );
        sqlx::raw_sql(
            "CREATE TABLE challenge_fault (enabled INTEGER);
             INSERT INTO challenge_fault VALUES (1);
             CREATE TRIGGER block_cleanup BEFORE DELETE ON operator_ceremonies
             WHEN (SELECT enabled FROM challenge_fault)=1 BEGIN SELECT RAISE(ABORT,'fixture'); END;",
        )
        .execute(store.pool())
        .await
        .expect("install late failure");
        assert_eq!(
            store.retire_auth_challenges(|| Ok(1_000_000)).await,
            Err(ChallengeCleanupError::Database)
        );
        sqlx::query("UPDATE challenge_fault SET enabled=0")
            .execute(store.pool())
            .await
            .expect("allow retry");
        for (now, expected) in [(1_000_000, 128), (1_000_000, 1), (1_000_999, 0), (1_001_000, 1)] {
            assert_eq!(
                store.retire_auth_challenges(|| Ok(now)).await.expect("bounded retry"),
                ChallengeCleanupReport {
                    device_challenges: expected,
                    operator_ceremonies: expected
                }
            );
        }
        store.pool().close().await;
        crate::test_support::remove_test_directory(directory).await;
    }
}
