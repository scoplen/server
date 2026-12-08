// SPDX-License-Identifier: AGPL-3.0-only

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use scoplen_api::hosted_personal_registration::{
    HOSTED_PERSONAL_REGISTRATION_CHALLENGE_ROUTE, HostedPersonalGrant, HostedPersonalGrantStart,
    HostedPersonalReceipt, HostedPersonalServiceOperation, HostedRegistrationChallengeRequest,
};
use scoplen_store::hosted_personal_registration::HostedPersonalService;
use zeroize::Zeroizing;

use super::*;

const SERVICE: &str = "https://hosting.example";
const OTHER_SERVICE: &str = "https://other-hosting.example";
const GRANTS: &str = HostedPersonalServiceOperation::Start.route_template();

fn service(origin: &str, generation: i64, key: Option<&SecretBytes<32>>) -> HostedPersonalService {
    HostedPersonalService {
        hosting_origin: origin.into(),
        generation,
        credential_digest: key.map(|key| SecretBytes::new(Sha256::digest(key.as_bytes()).into())),
    }
}

fn grant(tenant: &str, allocation: &str, secret: &SecretBytes<32>) -> HostedPersonalGrantStart {
    HostedPersonalGrantStart {
        id: Uuid::now_v7(),
        hosting_tenant_id: tenant.into(),
        allocation_id: allocation.into(),
        grant_digest: Sha256::digest(secret.as_bytes()).into(),
    }
}

async fn service_call(
    address: SocketAddr,
    method: &str,
    path: &str,
    key: &SecretBytes<32>,
    body: &[u8],
) -> Reply {
    let mut authorization = Zeroizing::new("Bearer spr_".to_owned());
    URL_SAFE_NO_PAD.encode_string(key.as_bytes(), &mut authorization);
    let mut headers = vec![("Authorization", authorization.as_str())];
    if method == "POST" {
        headers.extend(JSON);
    }
    http(address, method, path, body, &headers).await
}

fn read_grant(reply: &Reply, expected: u16) -> HostedPersonalGrant {
    assert_eq!(reply.status, expected);
    reply.private();
    assert_eq!(reply.header("content-type"), Some("application/json"));
    HostedPersonalGrant::from_json(&reply.body).expect("published grant shape")
}

async fn native_challenge(
    address: SocketAddr,
    start: &HostedPersonalGrantStart,
    secret: &SecretBytes<32>,
    registration: &Registration,
) -> Reply {
    let request = HostedRegistrationChallengeRequest {
        grant_id: start.id,
        grant_secret: SecretVec::new(secret.as_bytes().to_vec()),
        operation_id: registration.payload.operation_id,
        device_id: registration.payload.device_id,
    };
    let body = request.to_json().expect("hosted challenge request");
    http(address, "POST", HOSTED_PERSONAL_REGISTRATION_CHALLENGE_ROUTE, body.as_bytes(), JSON).await
}

fn submission(registration: &Registration, reply: &Reply) -> AccountRegistrationRequest {
    assert_eq!(reply.status, 200);
    reply.private();
    assert!(reply.body.len() <= 1_024);
    let challenge =
        AccountRequestChallengeResponse::from_json(&reply.body).expect("native challenge");
    registration.sign_request(AccountRequestIntent::Submit, challenge)
}

async fn receipt(
    address: SocketAddr,
    key: &SecretBytes<32>,
    grant: &HostedPersonalGrant,
    account: Uuid,
) {
    let reply =
        service_call(address, "GET", &format!("{GRANTS}/{}", grant.context.id), key, &[]).await;
    assert_eq!(reply.status, 200);
    reply.private();
    let registered = HostedPersonalReceipt::from_json(&reply.body, &grant.context)
        .expect("published receipt shape and original scope");
    assert_eq!(&registered.grant, grant);
    assert_eq!(registered.account_id, account);
}

async fn verify_foreign_grant_denials(
    address: SocketAddr,
    path: &str,
    other_service: &SecretBytes<32>,
    live_secret: &SecretBytes<32>,
) {
    for method in ["GET", "DELETE"] {
        service_call(address, method, path, other_service, &[]).await.problem(
            404,
            "hosting.grant_not_found",
            false,
        );
    }
    let duplicate = grant("tenant-b", "allocation-b", live_secret);
    service_call(
        address,
        "POST",
        GRANTS,
        other_service,
        &duplicate.to_json().expect("duplicate digest"),
    )
    .await
    .problem(409, "auth.registration_denied", false);
}

async fn verify_hosted_registration(backend: AuthBackend, directory: &std::path::Path) {
    let key = scoplen_crypto::random_key().expect("service credential");
    let other = scoplen_crypto::random_key().expect("foreign service credential");
    let rotated = scoplen_crypto::random_key().expect("replacement service credential");
    let instance = service(SERVICE, 1, Some(&key));
    let foreign = service(OTHER_SERVICE, 1, Some(&other));
    prepare_hosted_personal(&backend, ORIGIN, Some(&[instance, foreign.clone()]))
        .await
        .expect("admit registered services");
    let (address, server) = admission::serve_api(backend.clone(), directory).await;

    let first = Registration::with_username("hosted-personal-first");
    let second = Registration::with_username("hosted-personal-second");
    let ordinary = first.request(address, AccountRequestIntent::Submit).await;
    http(address, "POST", REGISTER, &ordinary.to_json().expect("body"), JSON).await.problem(
        403,
        "policy.denied",
        false,
    );
    let first_secret = scoplen_crypto::random_key().expect("first registration secret");
    let second_secret = scoplen_crypto::random_key().expect("second registration secret");
    let first_start = grant("tenant-a", "allocation-a", &first_secret);
    let second_start = grant("tenant-b", "allocation-b", &second_secret);
    let first_body = first_start.to_json().expect("first grant input");
    let first_grant =
        read_grant(&service_call(address, "POST", GRANTS, &key, &first_body).await, 201);
    assert_eq!(first_grant.context.hosting_origin, SERVICE);
    assert_eq!(first_grant.context.deployment_origin, ORIGIN);
    assert_eq!(first_grant.context.hosting_tenant_id, first_start.hosting_tenant_id);
    assert_eq!(first_grant.context.allocation_id, first_start.allocation_id);
    assert_eq!(
        read_grant(&service_call(address, "POST", GRANTS, &key, &first_body).await, 201),
        first_grant
    );
    let first_path = format!("{GRANTS}/{}", first_start.id);
    assert_eq!(
        read_grant(&service_call(address, "GET", &first_path, &key, &[]).await, 202),
        first_grant
    );
    verify_foreign_grant_denials(address, &first_path, &other, &first_secret).await;
    let second_grant = read_grant(
        &service_call(
            address,
            "POST",
            GRANTS,
            &key,
            &second_start.to_json().expect("second grant input"),
        )
        .await,
        201,
    );
    assert_ne!(first_grant.context.allocation_id, second_grant.context.allocation_id);
    for (registration, start, secret, issued) in [
        (&first, &first_start, &first_secret, &first_grant),
        (&second, &second_start, &second_secret, &second_grant),
    ] {
        let request =
            submission(registration, &native_challenge(address, start, secret, registration).await);
        let created =
            http(address, "POST", REGISTER, &request.to_json().expect("registration"), JSON).await;
        committed(&created, &request, 201);
        receipt(address, &key, issued, registration.payload.account_id).await;
    }
    service_call(address, "POST", GRANTS, &key, &first_body).await.problem(
        409,
        "auth.registration_denied",
        false,
    );
    service_call(address, "DELETE", &first_path, &key, &[]).await.problem(
        409,
        "auth.registration_denied",
        false,
    );

    let active = service(SERVICE, 2, Some(&rotated));
    prepare_hosted_personal(&backend, ORIGIN, Some(&[active, foreign]))
        .await
        .expect("rotate registry while the API serves");
    service_call(address, "GET", &first_path, &key, &[]).await.problem(
        401,
        "auth.authentication_required",
        false,
    );
    receipt(address, &rotated, &first_grant, first.payload.account_id).await;
    prepare_hosted_personal(
        &backend,
        ORIGIN,
        Some(&[service(SERVICE, 3, None), service(OTHER_SERVICE, 2, None)]),
    )
    .await
    .expect("disable both registered services");
    verify_native_continuity(address, &first, &second).await;
    native_challenge(address, &first_start, &first_secret, &first).await.problem(
        401,
        "auth.authentication_required",
        false,
    );
    stop(server).await;
}

async fn verify_native_continuity(
    address: SocketAddr,
    first: &Registration,
    second: &Registration,
) {
    let unlinked = first.request(address, AccountRequestIntent::Submit).await;
    http(address, "POST", REGISTER, &unlinked.to_json().expect("unlinked registration"), JSON)
        .await
        .problem(403, "policy.denied", false);
    let confirm = first.request(address, AccountRequestIntent::Confirm).await;
    let reply =
        http(address, "POST", REGISTER, &confirm.to_json().expect("confirmation"), JSON).await;
    committed(&reply, &confirm, 200);
    let (_, signer, token) = Box::pin(admission::admit_test_device(address, first)).await;
    let own_keys = format!("/sync/v1/vaults/{}/keys", first.payload.personal_vault_id);
    let other_keys = format!("/sync/v1/vaults/{}/keys", second.payload.personal_vault_id);
    let own = admission::protected(address, "GET", &own_keys, &[], &token, &signer).await;
    let foreign = admission::protected(address, "GET", &other_keys, &[], &token, &signer).await;
    assert_eq!(own.status, 200);
    assert_eq!(foreign.status, 404);
    assert!(
        !foreign.body.windows(16).any(|bytes| bytes == second.payload.personal_vault_id.as_bytes())
    );
}

#[tokio::test]
async fn sqlite_hosted_personal_registration_uses_native_devices_and_isolates_allocations() {
    let directory = directory();
    let store = SqliteStore::open(&directory.join("store.sqlite")).await.expect("owned SQLite");
    Box::pin(verify_hosted_registration(AuthBackend::Sqlite(Arc::new(store.clone())), &directory))
        .await;
    crate::test_pool_close::close(store.pool()).await;
    crate::test_support::remove_test_directory(directory).await;
}

#[tokio::test]
async fn sqlite_hosted_personal_cancellation_invalidates_a_linked_challenge() {
    let directory = directory();
    let store = SqliteStore::open(&directory.join("store.sqlite")).await.expect("owned SQLite");
    let backend = AuthBackend::Sqlite(Arc::new(store.clone()));
    let key = scoplen_crypto::random_key().expect("service credential");
    prepare_hosted_personal(&backend, ORIGIN, Some(&[service(SERVICE, 1, Some(&key))]))
        .await
        .expect("registry");
    let (address, server) = admission::serve_api(backend, &directory).await;
    let fixture = Registration::with_username("hosted-personal-canceled");
    let secret = scoplen_crypto::random_key().expect("registration secret");
    let start = grant("tenant-a", "allocation-a", &secret);
    let body = start.to_json().expect("issue input");
    read_grant(&service_call(address, "POST", GRANTS, &key, &body).await, 201);
    let path = format!("{GRANTS}/{}", start.id);
    let linked = native_challenge(address, &start, &secret, &fixture).await;
    let request = submission(&fixture, &linked);
    for _ in 0..2 {
        let canceled = service_call(address, "DELETE", &path, &key, &[]).await;
        assert_eq!(canceled.status, 204);
        canceled.private();
        assert_eq!(canceled.body.as_slice(), b"");
        assert!(canceled.header("content-type").is_none());
    }
    let unsupported = service_call(address, "PATCH", &path, &key, &[]).await;
    unsupported.problem(405, "auth.invalid_request", false);
    assert_eq!(unsupported.header("allow"), Some("GET, DELETE"));
    service_call(address, "GET", &path, &key, b"unexpected").await.problem(
        400,
        "auth.invalid_request",
        false,
    );
    service_call(address, "GET", &path, &key, &[]).await.problem(
        404,
        "hosting.grant_not_found",
        false,
    );
    http(address, "POST", REGISTER, &request.to_json().expect("registration"), JSON).await.problem(
        401,
        "auth.authentication_required",
        false,
    );
    let expired = HostedPersonalGrantStart {
        id: Uuid::new_v7(uuid::Timestamp::from_unix(uuid::NoContext, 1_700_000_000, 0)),
        ..grant("tenant-a", "allocation-a", &secret)
    };
    service_call(address, "POST", GRANTS, &key, &expired.to_json().expect("expired input"))
        .await
        .problem(400, "auth.invalid_request", false);
    let fresh_secret = scoplen_crypto::random_key().expect("replacement secret");
    let fresh = grant("tenant-a", "allocation-a", &fresh_secret);
    read_grant(
        &service_call(address, "POST", GRANTS, &key, &fresh.to_json().expect("replacement")).await,
        201,
    );
    native_challenge(address, &fresh, &secret, &fixture).await.problem(
        401,
        "auth.authentication_required",
        false,
    );
    stop(server).await;
    crate::test_pool_close::close(store.pool()).await;
    crate::test_support::remove_test_directory(directory).await;
}

#[cfg(feature = "postgres-integration")]
#[tokio::test]
async fn postgres_hosted_personal_registration_uses_native_devices_and_isolates_allocations() {
    let directory = directory();
    let (store, admin, schema, _) = postgres_fixture().await;
    Box::pin(verify_hosted_registration(
        AuthBackend::Postgres(Arc::new(store.clone())),
        &directory,
    ))
    .await;
    store.pool().close().await;
    postgres_cleanup(admin, schema).await;
    crate::test_support::remove_test_directory(directory).await;
}

#[cfg(feature = "postgres-integration")]
#[tokio::test]
async fn postgres_hosted_personal_challenge_rechecks_expiry_before_commit() {
    use std::time::{SystemTime, UNIX_EPOCH};

    let (store, admin, schema, _) = postgres_fixture().await;
    let backend = AuthBackend::Postgres(Arc::new(store.clone()));
    let key = scoplen_crypto::random_key().expect("service credential");
    prepare_hosted_personal(&backend, ORIGIN, Some(&[service(SERVICE, 1, Some(&key))]))
        .await
        .expect("registry");
    // Simulate time crossing the grant expiry inside the challenge insertion.
    sqlx::raw_sql(
        "CREATE FUNCTION expire_hosted_grant_on_challenge() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.hosted_personal_grant_id IS NOT NULL THEN
                UPDATE account_entry_state SET time_high_water_ms = (
                    SELECT expires_at_ms FROM hosted_personal_grants WHERE id=NEW.hosted_personal_grant_id
                ) WHERE singleton=1;
            END IF;
            RETURN NEW;
        END $$;
        CREATE TRIGGER expire_hosted_grant_on_challenge BEFORE INSERT ON account_request_challenges
            FOR EACH ROW EXECUTE FUNCTION expire_hosted_grant_on_challenge()",
    ).execute(store.pool()).await.expect("owned clock fault fixture");
    let (address, server) = serve(backend).await;
    let fixture = Registration::with_username("hosted-personal-expiring");
    let secret = scoplen_crypto::random_key().expect("registration secret");
    let created = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("wall clock")
        .checked_sub(Duration::from_secs(510))
        .expect("fixture grant creation time");
    let start = HostedPersonalGrantStart {
        id: Uuid::new_v7(uuid::Timestamp::from_unix(
            uuid::NoContext,
            created.as_secs(),
            created.subsec_nanos(),
        )),
        ..grant("tenant-a", "allocation-a", &secret)
    };
    read_grant(
        &service_call(address, "POST", GRANTS, &key, &start.to_json().expect("issue input")).await,
        201,
    );
    native_challenge(address, &start, &secret, &fixture).await.problem(
        401,
        "auth.authentication_required",
        false,
    );
    service_call(address, "GET", &format!("{GRANTS}/{}", start.id), &key, &[]).await.problem(
        404,
        "hosting.grant_not_found",
        false,
    );
    let retained: i64 = sqlx::query_scalar("SELECT challenge_rows FROM account_entry_state")
        .fetch_one(store.pool())
        .await
        .expect("challenge capacity after denial");
    assert_eq!(retained, 0);
    stop(server).await;
    store.pool().close().await;
    postgres_cleanup(admin, schema).await;
}

#[cfg(feature = "postgres-integration")]
#[tokio::test]
async fn postgres_hosted_personal_grant_recovers_a_lost_issue_commit_without_reissuing() {
    use std::sync::atomic::Ordering;

    let (store, admin, schema, database) = postgres_fixture().await;
    let key = scoplen_crypto::random_key().expect("service credential");
    prepare_hosted_personal(
        &AuthBackend::Postgres(Arc::new(store.clone())),
        ORIGIN,
        Some(&[service(SERVICE, 1, Some(&key))]),
    )
    .await
    .expect("registry");
    let proxy = crate::test_lost_commit::LostCommitProxy::start(database.as_str()).await;
    let proxied =
        scoplen_store::PostgresStore::connect(&proxy.database_url).await.expect("proxy store");
    let (address, server) = serve(AuthBackend::Postgres(Arc::new(proxied.clone()))).await;
    let secret = scoplen_crypto::random_key().expect("registration secret");
    let start = grant("tenant-a", "allocation-a", &secret);
    let body = start.to_json().expect("issue input");
    proxy.armed.store(true, Ordering::SeqCst);
    let unknown = service_call(address, "POST", GRANTS, &key, &body).await;
    assert_eq!(unknown.status, 503);
    unknown.private();
    let problem: serde_json::Value = serde_json::from_slice(&unknown.body).expect("commit problem");
    assert_eq!(problem["code"], "auth.commit_outcome_unknown");
    assert_eq!(problem["changed"], true);
    assert_eq!(problem["retryable"], false);
    assert_eq!(proxy.dropped.load(Ordering::SeqCst), 1);
    stop(server).await;
    proxied.pool().close().await;
    drop(proxy);
    let (address, server) = serve(AuthBackend::Postgres(Arc::new(store.clone()))).await;
    let path = format!("{GRANTS}/{}", start.id);
    let issued = read_grant(&service_call(address, "GET", &path, &key, &[]).await, 202);
    assert_eq!(issued.context.id, start.id);
    assert_eq!(read_grant(&service_call(address, "POST", GRANTS, &key, &body).await, 201), issued);
    stop(server).await;
    store.pool().close().await;
    postgres_cleanup(admin, schema).await;
}
