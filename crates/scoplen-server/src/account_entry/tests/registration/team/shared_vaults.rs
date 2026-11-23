// SPDX-License-Identifier: AGPL-3.0-only
//! Storage fixtures for native withdrawal through the public team API.

use super::{AuthBackend, Fixture, Uuid};
use scoplen_store::RelationalStore as _;

macro_rules! on_store {
    ($fixture:expr, $pool:ident, $body:block) => {
        match &$fixture.backend {
            AuthBackend::Sqlite(store) => {
                let $pool = store.pool();
                $body
            }
            AuthBackend::Postgres(store) => {
                let $pool = store.pool();
                $body
            }
        }
    };
}

pub(super) struct ScopedVault {
    id: Uuid,
    author: Uuid,
}

impl ScopedVault {
    // The native team request performs all transitions. The stored wraps and
    // evidence are structural fixtures for the relational lifetime of each row.
    pub(super) async fn seed(
        fixture: &Fixture,
        organization: Uuid,
        recipients: &[(Uuid, Uuid, &str)],
    ) -> Self {
        let vault = Uuid::now_v7();
        let (author, author_membership, _) = *recipients.last().expect("at least one recipient");
        on_store!(fixture, pool, {
            sqlx::query("INSERT INTO sync_vaults(vault_id,kind) VALUES ($1,'shared')")
                .bind(vault.as_bytes().as_slice())
                .execute(pool)
                .await
                .expect("Shared vault fixture");
            sqlx::query(
                "INSERT INTO organization_shared_vaults(vault_id,organization_id) VALUES ($1,$2)",
            )
            .bind(vault.as_bytes().as_slice())
            .bind(organization.as_bytes().as_slice())
            .execute(pool)
            .await
            .expect("Organization ownership fixture");
            for (account, membership, role) in recipients {
                let wrap = &[42_u8][..];
                let admission = Uuid::now_v7();
                sqlx::query("INSERT INTO sync_vault_members(vault_id,account_id,role,key_epoch,wrapped_vault_key) VALUES ($1,$2,$3,1,$4)")
                    .bind(vault.as_bytes().as_slice())
                    .bind(account.as_bytes().as_slice())
                    .bind(*role)
                    .bind(wrap)
                    .execute(pool)
                    .await
                    .expect("Shared recipient fixture");
                sqlx::query("INSERT INTO organization_shared_vault_recipients(vault_id,organization_id,membership_id,account_id) VALUES ($1,$2,$3,$4)")
                    .bind(vault.as_bytes().as_slice())
                    .bind(organization.as_bytes().as_slice())
                    .bind(membership.as_bytes().as_slice())
                    .bind(account.as_bytes().as_slice())
                    .execute(pool)
                    .await
                    .expect("exact Membership fixture");
                sqlx::query("INSERT INTO sync_vault_member_keys(vault_id,account_id,epoch,wrapped_vault_key) VALUES ($1,$2,1,$3)")
                    .bind(vault.as_bytes().as_slice())
                    .bind(account.as_bytes().as_slice())
                    .bind(wrap)
                    .execute(pool)
                    .await
                    .expect("served epoch fixture");
                sqlx::query("INSERT INTO organization_shared_vault_admissions(vault_id,account_id,membership_id,admission_id) VALUES ($1,$2,$3,$4)")
                    .bind(vault.as_bytes().as_slice())
                    .bind(account.as_bytes().as_slice())
                    .bind(membership.as_bytes().as_slice())
                    .bind(admission.as_bytes().as_slice())
                    .execute(pool)
                    .await
                    .expect("current admission fixture");
                let revision = u64::MAX.to_be_bytes();
                let signing_key = [7_u8; 32];
                let kem_key = [8_u8; 32];
                let receipt = [1_u8; 73];
                let operation = if *account == author { 1_i64 } else { 2_i64 };
                sqlx::query("INSERT INTO organization_shared_vault_key_evidence (
                    vault_id,account_id,epoch,admission_id,operation,author_account_id,author_membership_id,
                    author_key_revision,author_signing_key,author_kem_key,recipient_key_revision,recipient_signing_key,recipient_kem_key,authority_receipt
                ) VALUES ($1,$2,1,$3,$4,$5,$6,$7,$8,$9,$7,$8,$9,$10)")
                    .bind(vault.as_bytes().as_slice())
                    .bind(account.as_bytes().as_slice())
                    .bind(admission.as_bytes().as_slice())
                    .bind(operation)
                    .bind(author.as_bytes().as_slice())
                    .bind(author_membership.as_bytes().as_slice())
                    .bind(revision.as_slice())
                    .bind(signing_key.as_slice())
                    .bind(kem_key.as_slice())
                    .bind(receipt.as_slice())
                    .execute(pool)
                    .await
                    .expect("served epoch evidence fixture");
            }
        });
        Self { id: vault, author }
    }

    pub(super) async fn reject_foreign_membership(
        &self,
        fixture: &Fixture,
        account: Uuid,
        foreign: Uuid,
    ) {
        let rejected = on_store!(fixture, pool, {
            sqlx::query(
                "UPDATE organization_shared_vault_recipients SET membership_id=$1
                 WHERE vault_id=$2 AND account_id=$3",
            )
            .bind(foreign.as_bytes().as_slice())
            .bind(self.id.as_bytes().as_slice())
            .bind(account.as_bytes().as_slice())
            .execute(pool)
            .await
            .map(|_| ())
        });
        assert!(
            rejected
                .expect_err("another Organization's Membership must be refused")
                .as_database_error()
                .is_some_and(sqlx::error::DatabaseError::is_foreign_key_violation)
        );
    }

    pub(super) async fn reject_foreign_admission(
        &self,
        fixture: &Fixture,
        account: Uuid,
        foreign: &Self,
    ) {
        let result = on_store!(fixture, pool, {
            sqlx::query(
                "UPDATE organization_shared_vault_key_evidence SET admission_id=(
                    SELECT admission_id FROM organization_shared_vault_admissions WHERE vault_id=$3 AND account_id=$2
                 ) WHERE vault_id=$1 AND account_id=$2",
            )
            .bind(self.id.as_bytes().as_slice())
            .bind(account.as_bytes().as_slice())
            .bind(foreign.id.as_bytes().as_slice())
            .execute(pool)
            .await
            .map(|_| ())
        });
        assert!(
            result
                .expect_err("foreign Shared vault admission must be refused")
                .as_database_error()
                .is_some_and(sqlx::error::DatabaseError::is_foreign_key_violation)
        );
    }

    pub(super) async fn assert_state(
        &self,
        fixture: &Fixture,
        rotation_pending: bool,
        remaining: Option<Uuid>,
    ) {
        let account = remaining.as_ref().map(|id| id.as_bytes().as_slice());
        let recipients = i64::from(remaining.is_some());
        let state = on_store!(fixture, pool, {
            sqlx::query_as::<_, (bool, i64, i64, i64, i64, i64, i64, i64)>(
                "SELECT v.rotation_pending,
                    (SELECT COUNT(*) FROM organization_shared_vault_recipients WHERE vault_id=v.vault_id),
                    (SELECT COUNT(*) FROM sync_vault_members WHERE vault_id=v.vault_id),
                    (SELECT COUNT(*) FROM sync_vault_member_keys WHERE vault_id=v.vault_id),
                    (SELECT COUNT(*) FROM sync_vault_member_keys WHERE vault_id=v.vault_id AND account_id=$2),
                    (SELECT COUNT(*) FROM organization_shared_vault_admissions WHERE vault_id=v.vault_id),
                    (SELECT COUNT(*) FROM organization_shared_vault_key_evidence WHERE vault_id=v.vault_id),
                    (SELECT COUNT(*) FROM organization_shared_vault_key_evidence WHERE vault_id=v.vault_id AND account_id=$2 AND author_account_id=$3)
                 FROM sync_vaults v WHERE v.vault_id=$1",
            )
            .bind(self.id.as_bytes().as_slice())
            .bind(account)
            .bind(self.author.as_bytes().as_slice())
            .fetch_one(pool)
            .await
            .expect("stored Shared vault state")
        });
        assert_eq!(
            state,
            (
                rotation_pending,
                recipients,
                recipients,
                recipients,
                recipients,
                recipients,
                recipients,
                recipients
            )
        );
    }
}
