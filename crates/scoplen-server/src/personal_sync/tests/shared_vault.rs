// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use scoplen_api::{
    organization::OrganizationCreateRequest,
    sync::{
        SyncAddVaultMemberRequest, SyncAddVaultMemberResponse, SyncCreateVaultRequest,
        SyncCreateVaultResponse, SyncSharedVaultKeyDelivery, SyncVaultKey, SyncVaultRecipient,
        SyncVaultRecipientsResponse, VaultKind,
    },
};
use scoplen_crypto::{
    AccountKemKeyPair, SharedVaultAuthorityContext, SharedVaultKeyWrap, SharedVaultWrapContext,
    SharedVaultWrapOperation, SharedVaultWrapParty, VaultKey,
};
use scoplen_store::kms::{AuditCheckpointSigner as _, LocalAuditSigner};
use scoplen_sync::http::shared_vault_candidate_router;

const CREATE: &str = "/sync/v1/vaults";

async fn device_request(
    address: SocketAddr,
    token: &str,
    method: &str,
    path: &str,
    body: &[u8],
) -> Reply {
    let authorization = format!("DPoP {token}");
    let proof = proof(method, path.split('?').next().expect("path"), token);
    http(
        address,
        method,
        path,
        body,
        &[
            ("Authorization", &authorization),
            ("DPoP", &proof),
            ("Content-Type", "application/cbor"),
        ],
    )
    .await
}

fn signer(directory: &std::path::Path) -> LocalAuditSigner {
    let path = directory.join("fixture-audit.key");
    std::fs::write(&path, "2a".repeat(32)).expect("test audit key");
    LocalAuditSigner::load(path).expect("audit signer")
}

macro_rules! candidate {
    ($store:expr, $directory:expr, $seed:ident, $backend:ident) => {{
        let store = $store;
        let directory = $directory;
        let (account, device, personal) = $seed(store).await;
        let (foreign_account, foreign_device, _) = $seed(store).await;
        let recipient = AccountKemKeyPair::from_private_bytes(&[4; 32]).expect("Account KEM");
        let kem_key: [u8; 32] = recipient.public_key().try_into().expect("X25519 public key");
        let second_recipient =
            AccountKemKeyPair::from_private_bytes(&[6; 32]).expect("Second Account KEM");
        for (id, key) in
            [(account, recipient.public_key()), (foreign_account, second_recipient.public_key())]
        {
            sqlx::query(
                "UPDATE identity_accounts SET account_kem_public_key=$1 WHERE account_id=$2",
            )
            .bind(key)
            .bind(id.as_bytes().as_slice())
            .execute(store.pool())
            .await
            .expect("fixture public Account KEM");
        }
        let principal = store
            .current_device_principal(device.into_bytes())
            .await
            .expect("current Device")
            .expect("active Device");
        let expires =
            u64::try_from(OffsetDateTime::now_utc().unix_timestamp()).expect("clock") + 600;
        let organization = store
            .create_organization(
                &principal,
                expires,
                true,
                Uuid::now_v7(),
                &OrganizationCreateRequest::new("Native credential team").expect("team request"),
            )
            .await
            .expect("native team");
        let vault = Uuid::now_v7();
        let author = SharedVaultWrapParty {
            account,
            membership: organization.membership.id,
            revision: 1,
            signing_key: account_key().public_key(),
        };
        let context = SharedVaultWrapContext {
            operation: SharedVaultWrapOperation::Create,
            organization: organization.id,
            vault,
            epoch: 1,
            author,
            recipient: author,
            recipient_kem_key: kem_key,
        };
        let key = VaultKey::from_slice(&[8; 32]).expect("fixture key");
        let wrap = SharedVaultKeyWrap::seal(&context, &account_key(), &key).expect("signed wrap");
        let request = SyncCreateVaultRequest {
            organization: organization.id,
            vault_id: vault,
            creator_key_revision: 1,
            wrapped_vault_key: wrap.encode().to_vec(),
        };
        let wire = request.to_cbor().expect("canonical request");
        let kms = kms(directory);
        let read_only = read_only_token(
            &store.ensure_device_token_keyring(&*kms).await.expect("keyring"),
            account,
            device,
        );
        let audit = signer(directory);
        let trusted_audit = audit.verification_key();
        let backend = AuthBackend::$backend(Arc::new((*store).clone()));
        let native = PersonalSyncAuthenticator::new(backend.clone(), kms.clone(), ORIGIN.into());
        let app = shared_vault_candidate_router(Arc::new((*store).clone()), native, audit)
            .merge(crate::device_auth::router(ORIGIN.into(), backend, kms));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("candidate listener");
        let address = listener.local_addr().expect("candidate address");
        let server = tokio::spawn(async move {
            axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
                .await
                .expect("serve candidate");
        });

        let token = issue_token(address, device).await;
        let foreign = issue_token(address, foreign_device).await;
        let denied = device_request(address, &read_only, "POST", CREATE, &wire).await;
        problem(&denied, 403, "policy.denied");
        let denied = device_request(address, &foreign, "POST", CREATE, &wire).await;
        problem(&denied, 404, "sync.object_not_found");
        let query =
            device_request(address, &token, "POST", "/sync/v1/vaults?legacy=1", &wire).await;
        problem(&query, 400, "sync.invalid_request");
        let big_body = vec![0; scoplen_api::sync::MAX_SYNC_VAULT_CREATE_BODY_BYTES + 1];
        let rejected = device_request(address, &token, "POST", CREATE, &big_body).await;
        problem(&rejected, 413, "sync.invalid_request");
        let invalid = device_request(address, &token, "POST", CREATE, &[0xa0]).await;
        problem(&invalid, 400, "sync.invalid_request");
        let binding = format!("DPoP {token}");
        let one_proof = proof("POST", CREATE, &token);
        let headers = [
            ("Authorization", binding.as_str()),
            ("DPoP", one_proof.as_str()),
            ("Content-Type", "application/cbor"),
        ];
        let created = http(address, "POST", CREATE, &wire, &headers).await;
        assert_eq!(created.status, 200);
        assert!(created.headers.contains("cache-control: no-store"));
        let created = SyncCreateVaultResponse::from_cbor(&created.body).expect("Shared descriptor");
        created.validate_for_request(&request).expect("bound response");
        let replay = http(address, "POST", CREATE, &wire, &headers).await;
        problem(&replay, 401, "auth.authentication_required");
        let duplicate = device_request(address, &token, "POST", CREATE, &wire).await;
        problem(&duplicate, 409, "sync.conflict");
        assert!(!ProblemDetails::from_cbor(&duplicate.body).expect("conflict").retryable);

        let roster_path = format!("/sync/v1/vaults/{vault}/recipients");
        let denied = device_request(address, &read_only, "GET", &roster_path, &[]).await;
        problem(&denied, 403, "policy.denied");
        let denied = device_request(address, &foreign, "GET", &roster_path, &[]).await;
        problem(&denied, 404, "sync.object_not_found");
        let with_query =
            device_request(address, &token, "GET", &format!("{roster_path}?page=1"), &[]).await;
        problem(&with_query, 400, "sync.invalid_request");
        let with_body = device_request(address, &token, "GET", &roster_path, b"not empty").await;
        problem(&with_body, 400, "sync.invalid_request");
        let member_id = Uuid::now_v7();
        let prospective_path = format!("{roster_path}/{member_id}");
        let unavailable = device_request(address, &token, "GET", &prospective_path, &[]).await;
        problem(&unavailable, 404, "sync.object_not_found");
        sqlx::query(
            "INSERT INTO organization_memberships
            (id,organization_id,account_id,status,roles_json,created_at_ms,updated_at_ms)
            VALUES ($1,$2,$3,'active','[\"member\"]',1,1)",
        )
        .bind(member_id.as_bytes().as_slice())
        .bind(organization.id.as_bytes().as_slice())
        .bind(foreign_account.as_bytes().as_slice())
        .execute(store.pool())
        .await
        .expect("prospective Membership");
        let denied = device_request(address, &foreign, "GET", &roster_path, &[]).await;
        problem(&denied, 403, "policy.denied");
        let prospective = device_request(address, &token, "GET", &prospective_path, &[]).await;
        assert_eq!(prospective.status, 200);
        let prospective =
            SyncVaultRecipient::from_cbor(&prospective.body).expect("reviewed publication");
        prospective.validate_for_membership(member_id).expect("bound Membership");
        assert_eq!(prospective.account_id, foreign_account);
        assert_eq!(prospective.recipient_key_revision, 1);
        let roster = device_request(address, &token, "GET", &roster_path, &[]).await;
        assert_eq!(roster.status, 200);
        assert!(roster.headers.contains("cache-control: no-store"));
        let roster = SyncVaultRecipientsResponse::from_cbor(&roster.body).expect("reviewed roster");
        assert_eq!(roster.served_epochs, [1]);
        assert_eq!(roster.key_epoch, 1);
        assert!(!roster.rotation_pending);
        assert_eq!(roster.recipients.len(), 1);
        assert_eq!(roster.recipients[0].membership_id, organization.membership.id);
        assert_eq!(roster.recipients[0].signing_public_key, author.signing_key);
        assert_eq!(roster.recipients[0].kem_public_key, kem_key);

        let session = SyncSessionRequest {
            client_version: "0.1.0".into(),
            model_version: 1,
            device_id: device,
        }
        .to_cbor()
        .expect("session");
        let discovery = device_request(address, &token, "POST", "/sync/v1/session", &session).await;
        assert_eq!(discovery.status, 200);
        let discovery = SyncSessionResponse::from_cbor(&discovery.body).expect("visible vaults");
        assert!(discovery.vaults.iter().any(|value| value == &created.vault));
        assert!(
            discovery
                .vaults
                .iter()
                .any(|value| value.id == personal && value.kind == VaultKind::Personal)
        );
        let keys_path = format!("/sync/v1/vaults/{vault}/keys");
        let unseen = device_request(address, &foreign, "GET", &keys_path, &[]).await;
        problem(&unseen, 404, "sync.object_not_found");
        let members_path = format!("/sync/v1/vaults/{vault}/members");
        let context_for_admission = SharedVaultWrapContext {
            operation: SharedVaultWrapOperation::Admit,
            organization: organization.id,
            vault,
            epoch: 1,
            author,
            recipient: SharedVaultWrapParty {
                account: prospective.account_id,
                membership: prospective.membership_id,
                revision: prospective.recipient_key_revision,
                signing_key: prospective.signing_public_key,
            },
            recipient_kem_key: prospective.kem_public_key,
        };
        let admitted_wrap = SharedVaultKeyWrap::seal(&context_for_admission, &account_key(), &key)
            .expect("signed recipient wrap");
        let admission = SyncAddVaultMemberRequest {
            account_id: prospective.account_id,
            membership_id: prospective.membership_id,
            recipient_key_revision: prospective.recipient_key_revision,
            wrapped_keys: vec![SyncVaultKey {
                epoch: 1,
                wrapped_vault_key: admitted_wrap.encode().to_vec(),
            }],
        };
        let wire = admission.to_cbor().expect("member request");
        let denied = device_request(address, &foreign, "POST", &members_path, &wire).await;
        problem(&denied, 403, "policy.denied");
        let mut stale = admission.clone();
        stale.recipient_key_revision += 1;
        let stale = device_request(
            address,
            &token,
            "POST",
            &members_path,
            &stale.to_cbor().expect("stale request"),
        )
        .await;
        problem(&stale, 409, "sync.conflict");
        assert!(!ProblemDetails::from_cbor(&stale.body).expect("stale conflict").retryable);
        let mut substituted = admission.clone();
        substituted.wrapped_keys[0].wrapped_vault_key[80] ^= 1;
        let substituted = device_request(
            address,
            &token,
            "POST",
            &members_path,
            &substituted.to_cbor().expect("substitution request"),
        )
        .await;
        problem(&substituted, 400, "sync.invalid_request");
        sqlx::query("UPDATE sync_vaults SET rotation_pending=TRUE WHERE vault_id=$1")
            .bind(vault.as_bytes().as_slice())
            .execute(store.pool())
            .await
            .expect("rotation fixture");
        let fenced = device_request(address, &token, "POST", &members_path, &wire).await;
        problem(&fenced, 409, "sync.rotation_required");
        sqlx::query("UPDATE sync_vaults SET rotation_pending=FALSE WHERE vault_id=$1")
            .bind(vault.as_bytes().as_slice())
            .execute(store.pool())
            .await
            .expect("restore fixture");
        let (reject_audit, restore_audit) = if stringify!($backend) == "Postgres" {
            ("CREATE FUNCTION reject_shared_admission_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'owned fixture failure'; END $$;
              CREATE TRIGGER reject_shared_admission_audit BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION reject_shared_admission_audit();",
             "DROP TRIGGER reject_shared_admission_audit ON audit_events;")
        } else {
            ("CREATE TRIGGER reject_shared_admission_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'owned fixture failure'); END;",
             "DROP TRIGGER reject_shared_admission_audit;")
        };
        sqlx::raw_sql(reject_audit).execute(store.pool()).await.expect("install fault fixture");
        let failed_admission = device_request(address, &token, "POST", &members_path, &wire).await;
        problem(&failed_admission, 503, "sync.storage_unavailable");
        sqlx::raw_sql(restore_audit).execute(store.pool()).await.expect("remove fault fixture");
        let still_unadmitted = device_request(address, &foreign, "GET", &keys_path, &[]).await;
        problem(&still_unadmitted, 404, "sync.object_not_found");
        let granted = device_request(address, &token, "POST", &members_path, &wire).await;
        assert_eq!(granted.status, 200);
        SyncAddVaultMemberResponse::from_cbor(&granted.body)
            .expect("admission response")
            .validate_for_request(&admission)
            .expect("exact response");
        let duplicate = device_request(address, &token, "POST", &members_path, &wire).await;
        problem(&duplicate, 409, "sync.conflict");
        let delivered_to_member = device_request(address, &foreign, "GET", &keys_path, &[]).await;
        assert_eq!(delivered_to_member.status, 200);
        let delivered_to_member = SyncSharedVaultKeyDelivery::from_cbor(&delivered_to_member.body)
            .expect("member key evidence");
        let member_authority = SharedVaultAuthorityContext {
            wrap: context_for_admission,
            recipient_admission: delivered_to_member.admission_id,
            author_kem_key: kem_key,
        };
        let delivered_key = &delivered_to_member.keys[0];
        let (opened, pin) = delivered_key
            .authority_receipt
            .open(
                &member_authority,
                &delivered_key.wrapped_vault_key,
                &trusted_audit,
                None,
                &second_recipient,
            )
            .expect("new member opens admitted epoch");
        assert!(opened.as_bytes() == key.as_bytes());
        let (sequence, event): (i64, Vec<u8>) = sqlx::query_as(
            "SELECT sequence,event_bytes FROM audit_events WHERE organization_id=$1 ORDER BY sequence DESC LIMIT 1")
            .bind(organization.id.as_bytes().as_slice()).fetch_one(store.pool()).await.expect("admission audit");
        let event: serde_json::Value = serde_json::from_slice(&event).expect("audit payload");
        assert_eq!(pin.sequence, u64::try_from(sequence).expect("audit sequence"));
        assert_eq!(event["action"], "organization.shared_vault_member_admitted");
        assert_eq!(event["recipient_membership_id"], member_id.to_string());
        assert_eq!(event["admission_id"], delivered_to_member.admission_id.to_string());
        let with_body = device_request(address, &token, "GET", &keys_path, b"not empty").await;
        problem(&with_body, 400, "sync.invalid_request");
        let delivery = device_request(address, &read_only, "GET", &keys_path, &[]).await;
        assert_eq!(delivery.status, 200);
        assert!(delivery.headers.contains("cache-control: no-store"));
        let delivered =
            SyncSharedVaultKeyDelivery::from_cbor(&delivery.body).expect("K-4 evidence");
        assert_eq!(
            (
                delivered.organization,
                delivered.vault_id,
                delivered.account_id,
                delivered.membership_id
            ),
            (organization.id, vault, account, organization.membership.id)
        );
        let authority = SharedVaultAuthorityContext {
            wrap: context,
            recipient_admission: delivered.admission_id,
            author_kem_key: kem_key,
        };
        let (opened, _) = delivered.keys[0]
            .authority_receipt
            .open(
                &authority,
                &delivered.keys[0].wrapped_vault_key,
                &trusted_audit,
                None,
                &recipient,
            )
            .expect("authorized key opens");
        assert!(opened.as_bytes() == key.as_bytes());
        let personal_key = device_request(
            address,
            &token,
            "GET",
            &format!("/sync/v1/vaults/{personal}/keys"),
            &[],
        )
        .await;
        assert_eq!(personal_key.status, 200);
        assert!(SyncVaultKeysResponse::from_cbor(&personal_key.body).is_ok());
        sqlx::query("UPDATE organization_memberships SET status='suspended' WHERE id=$1")
            .bind(organization.membership.id.as_bytes().as_slice())
            .execute(store.pool())
            .await
            .expect("fixture suspension");
        let withdrawn = device_request(address, &token, "GET", &keys_path, &[]).await;
        problem(&withdrawn, 404, "sync.object_not_found");
        let withdrawn = device_request(address, &token, "GET", &prospective_path, &[]).await;
        problem(&withdrawn, 404, "sync.object_not_found");
        let after = device_request(address, &token, "POST", "/sync/v1/session", &session).await;
        assert_eq!(after.status, 200);
        let after = SyncSessionResponse::from_cbor(&after.body).expect("session after suspension");
        assert!(!after.vaults.iter().any(|value| value.id == vault));
        server.abort();
        let _ = server.await;
    }};
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "Cover the native Device HTTP lifecycle")]
async fn sqlite_shared_vault_candidate_uses_device_proof_and_delivers_initial_key() {
    let directory = directory();
    let store = SqliteStore::open(&directory.join("store.sqlite")).await.expect("SQLite");
    candidate!(&store, &directory, seed_sqlite, Sqlite);
    store.pool().close().await;
    crate::test_support::remove_test_directory(directory).await;
}

#[cfg(feature = "postgres-integration")]
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "Cover the native Device HTTP lifecycle")]
async fn postgres_shared_vault_candidate_uses_device_proof_and_delivers_initial_key() {
    let directory = directory();
    let database = std::env::var("SCOPLEN_TEST_DATABASE_URL").expect("owned database");
    let admin = sqlx::PgPool::connect(&database).await.expect("admin");
    let schema = format!("shared_vault_http_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA {schema}")).execute(&admin).await.expect("fixture schema");
    let mut url = url::Url::parse(&database).expect("database URL");
    url.query_pairs_mut().append_pair("options", &format!("-csearch_path={schema}"));
    let store = PostgresStore::connect(url.as_str()).await.expect("PostgreSQL");
    candidate!(&store, &directory, seed_postgres, Postgres);
    store.pool().close().await;
    admin.close().await;
    crate::test_support::remove_test_directory(directory).await;
}
