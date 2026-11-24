// SPDX-License-Identifier: AGPL-3.0-only

#[path = "support/legacy_identity.rs"]
mod legacy_identity;
mod support;

use std::time::{SystemTime, UNIX_EPOCH};

use scoplen_api::{
    organization::OrganizationCreateRequest,
    sync::{SyncCreateVaultRequest, SyncSharedVaultKeyDelivery, VaultKind},
};
use scoplen_crypto::{
    AccountKemKeyPair, Ed25519SigningKey, P256SigningKey, SharedVaultAuthorityContext,
    SharedVaultKeyWrap, SharedVaultWrapContext, SharedVaultWrapOperation, SharedVaultWrapParty,
    VaultKey, dpop_jwk_thumbprint,
};
#[cfg(feature = "postgres-integration")]
use scoplen_store::PostgresStore;
use scoplen_store::{
    RelationalStore as _, SqliteStore,
    device_authentication::CurrentPrincipal,
    kms::{AuditCheckpointSigner as _, LocalAuditSigner},
    organizations::{OrganizationStoreError as Error, shared_vault::SharedVaultCreateError},
};
use uuid::Uuid;

macro_rules! checks {
    ($store:expr, $seed:ident, $signer:expr, $postgres:literal) => {{
        let store = $store;
        let audit = $signer;
        let account_signer = Ed25519SigningKey::from_bytes(&[1; 32]).expect("test Account key");
        let mut scalar = [0; 32];
        scalar[31] = 1;
        let device_signer = P256SigningKey::from_bytes(&scalar).expect("test Device key");
        let identity = legacy_identity::LegacyIdentity::new(&account_signer, &device_signer);
        let account_kem = AccountKemKeyPair::from_private_bytes(&[4; 32]).expect("test Account KEM");
        legacy_identity::$seed(store.pool(), &identity, true).await;
        let device = CurrentPrincipal {
            account_id: identity.account_id.into_bytes(),
            device_id: identity.device_certificate.device_id.into_bytes(),
            signing_public_key: device_signer.public_key_sec1(),
            jkt: dpop_jwk_thumbprint(&device_signer.public_key_sec1()).expect("Device thumbprint"),
            certificate: identity.device_certificate.encode().expect("signed Device"),
        };
        let expires = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_secs() + 600;
        let organization = store
            .create_organization(
                &device, expires, true, Uuid::now_v7(),
                &OrganizationCreateRequest::new("Sharing team").expect("team name"),
            ).await.expect("native Owner membership");
        let org = organization.id;
        let membership = organization.membership.id;
        let party = SharedVaultWrapParty {
            account: identity.account_id, membership, revision: 1,
            signing_key: account_signer.public_key(),
        };
        let key = VaultKey::from_slice(&[8;32]).expect("fixture epoch key");
        let wrap_context = SharedVaultWrapContext {
            operation: SharedVaultWrapOperation::Create, organization: org, vault: Uuid::now_v7(),
            epoch: 1, author: party, recipient: party, recipient_kem_key: identity.account_kem_public_key,
        };
        let wrap = SharedVaultKeyWrap::seal(&wrap_context, &account_signer, &key).expect("authenticated wrap");
        let request = SyncCreateVaultRequest {
            organization: org, vault_id: wrap_context.vault, creator_key_revision: 1,
            wrapped_vault_key: wrap.encode().to_vec(),
        };
        let role = |value| sqlx::query("UPDATE organization_memberships SET roles_json=$1 WHERE id=$2")
            .bind(value).bind(membership.as_bytes().as_slice()).execute(store.pool());
        let pending = |request| store.create_organization_shared_vault(&device, expires, request, audit);
        let organization_error = SharedVaultCreateError::Organization;
        assert_eq!(store.create_organization_shared_vault(&device, 1, &request, audit).await,
            Err(organization_error(Error::AuthenticationRequired)));
        let foreign = SyncCreateVaultRequest { organization: Uuid::now_v7(), ..request.clone() };
        assert_eq!(pending(&foreign).await, Err(organization_error(Error::NotFound)));
        role(r#"["admin"]"#).await.expect("test Account is no longer an Owner");
        assert_eq!(pending(&request).await, Err(organization_error(Error::PermissionDenied)));
        role(r#"["owner"]"#).await.expect("restore Owner");
        let policy = Uuid::now_v7();
        sqlx::query("INSERT INTO organization_policies(organization_id,id,name,source,enabled,response_json,created_at_ms,updated_at_ms)
            VALUES ($1,$2,'Owner restriction',$3,1,$4,1,1)")
            .bind(org.as_bytes().as_slice()).bind(policy.as_bytes().as_slice())
            .bind("forbid(principal, action == Action::\"manage_organization\", resource);")
            .bind(b"{}".as_slice()).execute(store.pool()).await.expect("test policy");
        assert_eq!(pending(&request).await, Err(organization_error(Error::PermissionDenied)));
        sqlx::query("DELETE FROM organization_policies WHERE id=$1").bind(policy.as_bytes().as_slice())
            .execute(store.pool()).await.expect("retire test policy");
        let stale = SyncCreateVaultRequest {creator_key_revision: 2,..request.clone()};
        assert_eq!(pending(&stale).await, Err(organization_error(Error::Conflict)));
        let forged = SyncCreateVaultRequest {vault_id: Uuid::now_v7(), ..request.clone()};
        assert_eq!(pending(&forged).await, Err(organization_error(Error::InvalidRequest)));
        if $postgres {
            sqlx::query("CREATE FUNCTION refuse_vault_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture audit unavailable'; END $$")
                .execute(store.pool()).await.expect("fixture function");
            sqlx::query("CREATE TRIGGER refuse_vault_audit BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION refuse_vault_audit()")
                .execute(store.pool()).await.expect("fixture PostgreSQL trigger");
        } else {
            sqlx::query("CREATE TRIGGER refuse_vault_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'fixture audit unavailable'); END")
                .execute(store.pool()).await.expect("fixture SQLite trigger");
        }
        assert_eq!(pending(&request).await, Err(organization_error(Error::StorageUnavailable)));
        let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sync_vaults WHERE kind='shared'")
            .fetch_one(store.pool()).await.expect("only uncommitted Shared vaults");
        assert_eq!(remaining, 0);
        let drop_trigger = if $postgres { "DROP TRIGGER refuse_vault_audit ON audit_events" }
            else { "DROP TRIGGER refuse_vault_audit" };
        sqlx::query(drop_trigger).execute(store.pool()).await.expect("restore audit");
        let response = pending(&request).await.expect("commit Organization Shared vault");
        assert_eq!(response.vault.kind, VaultKind::Shared { organization: org });
        assert_eq!(response.vault.id, request.vault_id);
        assert_eq!(pending(&request).await, Err(organization_error(Error::Conflict)));
        let deliver = || store.read_organization_shared_vault_keys(&device, expires, request.vault_id);
        let delivery = deliver().await.expect("current admission receives initial evidence");
        let delivery = SyncSharedVaultKeyDelivery::from_cbor(&delivery.to_cbor().expect("canonical delivery"))
            .expect("native consumer decodes complete key set");
        assert_eq!(delivery.organization, org);
        assert_eq!(delivery.vault_id, request.vault_id);
        assert_eq!(delivery.account_id, identity.account_id);
        assert_eq!(delivery.membership_id, membership);
        assert_eq!(delivery.keys.len(), 1);
        assert!(delivery.keys[0].wrapped_vault_key.encode() == wrap.encode());
        let recipient_admission = delivery.admission_id;
        let authority = SharedVaultAuthorityContext {
            wrap: wrap_context, recipient_admission, author_kem_key: identity.account_kem_public_key,
        };
        let (opened, pin) = delivery.keys[0].authority_receipt
            .open(&authority, &delivery.keys[0].wrapped_vault_key, &audit.verification_key(), None, &account_kem)
            .expect("open authorized epoch-one wrap");
        assert!(opened.as_bytes() == key.as_bytes());
        let (sequence, event): (i64, Vec<u8>) = sqlx::query_as(
            "SELECT sequence,event_bytes FROM audit_events WHERE organization_id=$1 ORDER BY sequence DESC LIMIT 1")
            .bind(org.as_bytes().as_slice()).fetch_one(store.pool()).await.expect("committed audit");
        assert_eq!(pin.sequence, u64::try_from(sequence).expect("audit sequence"));
        let event: serde_json::Value = serde_json::from_slice(&event).expect("audit payload");
        assert_eq!(event["action"], "organization.shared_vault_created");
        assert_eq!(event["admission_id"], recipient_admission.to_string());
        assert_eq!(event["device_id"], identity.device_certificate.device_id.to_string());
        sqlx::query("DELETE FROM organization_shared_vault_key_evidence WHERE vault_id=$1")
            .bind(request.vault_id.as_bytes().as_slice()).execute(store.pool()).await.expect("remove test evidence");
        assert_eq!(deliver().await, Err(Error::StorageUnavailable));
        sqlx::query("UPDATE organization_memberships SET status='suspended' WHERE id=$1")
            .bind(membership.as_bytes().as_slice()).execute(store.pool()).await.expect("suspend test Membership");
        assert_eq!(deliver().await, Err(Error::NotFound));
    }};
}

fn audit_signer(directory: &std::path::Path) -> LocalAuditSigner {
    std::fs::create_dir_all(directory).expect("owned directory");
    let path = directory.join("test-audit.key");
    std::fs::write(&path, "2f".repeat(32)).expect("fixture audit key");
    LocalAuditSigner::load(path).expect("load test signer")
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "Exercise the complete native creation transaction")]
async fn sqlite_shared_vault_creation_requires_owner_policy_and_signed_wrap() {
    let directory = std::env::temp_dir().join(format!("scoplen-shared-vault-{}", Uuid::new_v4()));
    let audit = audit_signer(&directory);
    let store = SqliteStore::open(&directory.join("store.sqlite")).await.expect("SQLite");
    checks!(&store, seed_sqlite, &audit, false);
    store.pool().close().await;
    support::remove_test_directory(directory).await;
}

#[cfg(feature = "postgres-integration")]
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "Exercise the complete native creation transaction")]
async fn postgres_shared_vault_creation_requires_owner_policy_and_signed_wrap() {
    let database = std::env::var("SCOPLEN_TEST_DATABASE_URL").expect("owned PostgreSQL database");
    let directory = std::env::temp_dir().join(format!("scoplen-shared-vault-{}", Uuid::new_v4()));
    let audit = audit_signer(&directory);
    let admin = sqlx::PgPool::connect(&database).await.expect("admin");
    let schema = format!("scoplen_shared_vault_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA {schema}")).execute(&admin).await.expect("owned schema");
    let mut url = url::Url::parse(&database).expect("database URL");
    url.query_pairs_mut().append_pair("options", &format!("-csearch_path={schema}"));
    let store = PostgresStore::connect(url.as_str()).await.expect("PostgreSQL");
    checks!(&store, seed_postgres, &audit, true);
    store.pool().close().await;
    admin.close().await;
    support::remove_test_directory(directory).await;
}
