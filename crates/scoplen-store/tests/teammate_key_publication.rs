// SPDX-License-Identifier: AGPL-3.0-only

#[path = "support/legacy_identity.rs"]
mod legacy_identity;
mod support;

use std::time::{SystemTime, UNIX_EPOCH};

use scoplen_api::organization::OrganizationCreateRequest;
use scoplen_crypto::{Ed25519SigningKey, P256SigningKey};
#[cfg(feature = "postgres-integration")]
use scoplen_store::PostgresStore;
use scoplen_store::{RelationalStore as _, SqliteStore, organizations::OrganizationStoreError};
use uuid::Uuid;

fn identity(seed: u8) -> legacy_identity::LegacyIdentity {
    let account = Ed25519SigningKey::from_bytes(&[seed; 32]).expect("fixture Account signer");
    let mut scalar = [0; 32];
    scalar[31] = seed;
    let device = P256SigningKey::from_bytes(&scalar).expect("fixture Device signer");
    legacy_identity::LegacyIdentity::new(&account, &device)
}

macro_rules! teammate_publication {
    ($store:expr, $seed:ident) => {{
        let store = $store;
        let owner = identity(1);
        let peer = identity(2);
        let unpublished = identity(3);
        legacy_identity::$seed(store.pool(), &owner, true).await;
        legacy_identity::$seed(store.pool(), &peer, true).await;
        legacy_identity::$seed(store.pool(), &unpublished, false).await;
        sqlx::query("DELETE FROM sync_account_key_bundles WHERE account_id=$1")
            .bind(unpublished.account_id.as_bytes().as_slice())
            .execute(store.pool())
            .await
            .expect("remove only the unpublished fixture bundle");
        let principal = |id: &legacy_identity::LegacyIdentity| {
            store.current_device_principal(id.device_certificate.device_id.into_bytes())
        };
        let issuer = principal(&owner).await.expect("owner Device lookup").expect("owner Device");
        let member = principal(&peer).await.expect("peer Device lookup").expect("peer Device");
        let expires = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_secs() + 600;
        let request = OrganizationCreateRequest::new("Native team").expect("team name");
        let create =
            |actor| store.create_organization(actor, expires, true, Uuid::now_v7(), &request);
        let team = create(&issuer).await.expect("selected team");
        let unrelated = create(&member).await.expect("unrelated team");
        let read = |actor, target| store.teammate_key_publication(actor, expires, team.id, target);
        assert_eq!(read(&member, team.membership.id).await, Err(OrganizationStoreError::NotFound));
        let peer_id = Uuid::now_v7();
        let unpublished_id = Uuid::now_v7();
        for (membership, account) in
            [(peer_id, peer.account_id), (unpublished_id, unpublished.account_id)]
        {
            sqlx::query(
                "INSERT INTO organization_memberships
                (id, organization_id, account_id, status, roles_json, created_at_ms, updated_at_ms)
                VALUES ($1,$2,$3,'active','[\"member\"]',1,1)",
            )
            .bind(membership.as_bytes().as_slice())
            .bind(team.id.as_bytes().as_slice())
            .bind(account.as_bytes().as_slice())
            .execute(store.pool())
            .await
            .expect("fixture Membership");
        }
        let published = read(&member, team.membership.id)
            .await
            .expect("member can verify the owner before admission");
        assert_eq!(published.membership_id, team.membership.id);
        assert_eq!(published.account_id, owner.account_id);
        assert_eq!(published.recipient_key_revision, 1);
        assert_eq!(published.signing_public_key, owner.account_signing_public_key);
        assert_eq!(published.kem_public_key, owner.account_kem_public_key);
        assert_eq!(
            read(&issuer, peer_id).await.expect("reciprocal verification").account_id,
            peer.account_id
        );
        for target in [peer_id, unpublished_id, unrelated.membership.id, Uuid::now_v7()] {
            assert_eq!(read(&member, target).await, Err(OrganizationStoreError::NotFound));
        }
        assert_eq!(
            store.teammate_key_publication(&member, 1, team.id, team.membership.id).await,
            Err(OrganizationStoreError::AuthenticationRequired)
        );
        assert_eq!(
            read(&member, Uuid::new_v4()).await,
            Err(OrganizationStoreError::InvalidRequest)
        );
        sqlx::query("UPDATE sync_account_key_bundles SET revision=2 WHERE account_id=$1")
            .bind(owner.account_id.as_bytes().as_slice())
            .execute(store.pool())
            .await
            .expect("fixture publication update");
        assert_eq!(
            read(&member, team.membership.id)
                .await
                .expect("current publication")
                .recipient_key_revision,
            2
        );
        sqlx::query("UPDATE organization_memberships SET status='suspended' WHERE id=$1")
            .bind(peer_id.as_bytes().as_slice())
            .execute(store.pool())
            .await
            .expect("suspend the fixture Membership");
        assert_eq!(read(&member, team.membership.id).await, Err(OrganizationStoreError::NotFound));
        assert_eq!(read(&issuer, peer_id).await, Err(OrganizationStoreError::NotFound));
    }};
}

#[tokio::test]
async fn sqlite_teammate_key_publication_requires_current_same_team_memberships() {
    let directory = std::env::temp_dir().join(format!("scoplen-teammate-{}", Uuid::new_v4()));
    std::fs::create_dir(&directory).expect("owned directory");
    let store = SqliteStore::open(&directory.join("store.sqlite")).await.expect("SQLite");
    teammate_publication!(&store, seed_sqlite);
    store.pool().close().await;
    support::remove_test_directory(directory).await;
}

#[cfg(feature = "postgres-integration")]
#[tokio::test]
async fn postgres_teammate_key_publication_requires_current_same_team_memberships() {
    let database = std::env::var("SCOPLEN_TEST_DATABASE_URL").expect("owned PostgreSQL database");
    let admin = sqlx::PgPool::connect(&database).await.expect("admin");
    let schema = format!("scoplen_teammate_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA {schema}")).execute(&admin).await.expect("fixture schema");
    let mut url = url::Url::parse(&database).expect("database URL");
    url.query_pairs_mut().append_pair("options", &format!("-csearch_path={schema}"));
    let store = PostgresStore::connect(url.as_str()).await.expect("PostgreSQL");
    teammate_publication!(&store, seed_postgres);
    store.pool().close().await;
    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(&admin)
        .await
        .expect("remove owned schema");
    admin.close().await;
}
