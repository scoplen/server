// SPDX-License-Identifier: AGPL-3.0-only
//! Mounted native D-181 routes with real Account sessions and certificate-verified HTTPS.

use axum::{body::Body, http::Request};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use scoplen_api::hosted_team_binding::{
    HostedTeamBindingAttempt, HostedTeamBindingReceipt, HostedTeamBindingStart,
    HostedTeamBindingStatus, HostedTeamServiceOperation,
};
use scoplen_store::organizations::hosted_team_binding::{
    HostedTeamBindingProfile, HostedTeamBindingService,
};
use zeroize::Zeroizing;

use super::super::tls::TlsFixture;
use super::*;

const PRIMARY: &str = "https://hosting.example.test";
const OTHER: &str = "https://other-hosting.example.test";
const SERVICE_START: &str = HostedTeamServiceOperation::Start.route_template();

fn service(
    origin: &str,
    generation: i64,
    key: Option<&SecretBytes<32>>,
) -> HostedTeamBindingService {
    HostedTeamBindingService {
        hosting_origin: origin.into(),
        generation,
        credential_digest: key.map(|key| SecretBytes::new(Sha256::digest(key.as_bytes()).into())),
    }
}

async fn service_call(
    tls: &TlsFixture,
    path: &str,
    key: &SecretBytes<32>,
    body: &[u8],
    extra: &[(&str, &str)],
) -> Reply {
    let mut authorization = Zeroizing::new("Bearer sph_".to_owned());
    URL_SAFE_NO_PAD.encode_string(key.as_bytes(), &mut authorization);
    let mut request = Request::builder()
        .method("POST")
        .uri(path)
        .header("Host", "example.com")
        .header("Authorization", authorization.as_str());
    if path == SERVICE_START {
        request = request.header("Content-Type", "application/json");
    }
    for (name, value) in extra {
        request = request.header(*name, *value);
    }
    tls.send(request.body(Body::from(body.to_vec())).unwrap()).await
}

async fn browser_call(
    tls: &TlsFixture,
    browser: &Browser,
    method: &str,
    path: &str,
    origin: Option<&str>,
) -> Reply {
    let mut request = TlsFixture::signed(&browser.key, &browser.access, method, path);
    if let Some(origin) = origin {
        request = request.header("Origin", origin);
    }
    tls.send(request.body(Body::empty()).unwrap()).await
}

fn read_attempt(reply: &Reply, expected: u16) -> HostedTeamBindingAttempt {
    assert_eq!(reply.status, expected, "{}", String::from_utf8_lossy(&reply.body));
    reply.private();
    assert_eq!(reply.header("content-type"), Some("application/json"));
    assert!(reply.header("etag").is_none());
    Uuid::parse_str(reply.header("x-request-id").unwrap()).unwrap();
    HostedTeamBindingAttempt::from_json(&reply.body).expect("public attempt shape")
}

fn start_input() -> HostedTeamBindingStart {
    HostedTeamBindingStart { id: Uuid::now_v7(), hosting_tenant_id: "tenant-a".into() }
}

async fn accept_member(f: &Fixture, owner: &Actor, member: &Actor, org: Uuid) {
    let (invitation, password, _, _) = issue(f, owner, member, org, vec![TeamRole::Member]).await;
    let accept = format!("/api/v1/orgs/{org}/invitations/{}/accept", invitation.id);
    let body = TeamInvitationAcceptRequest { password }.to_json().unwrap();
    let response = call(
        f,
        member,
        "POST",
        &accept,
        body.as_bytes(),
        &[("Idempotency-Key", &Uuid::now_v7().to_string())],
    )
    .await;
    assert_eq!(response.status, 200);
}

async fn forbid_management(f: &Fixture, owner: &Actor, org: Uuid) {
    let source = format!(
        "forbid(principal == Account::\"{}\", action == Action::\"manage_organization\", resource == Organization::\"{org}\");",
        owner.registration.payload.account_id
    );
    let body = serde_json::to_vec(&serde_json::json!({
        "id": Uuid::now_v7(),
        "data": { "name": "Disable management", "source": source, "enabled": true }
    }))
    .unwrap();
    let response = call(
        f,
        owner,
        "POST",
        &format!("/api/v1/orgs/{org}/policies"),
        &body,
        &[("Idempotency-Key", &Uuid::now_v7().to_string())],
    )
    .await;
    assert_eq!(response.status, 201);
}

async fn verify_request_rejection(
    tls: &TlsFixture,
    key: &SecretBytes<32>,
    input: &HostedTeamBindingStart,
    redeem: &str,
) {
    let body = input.to_json().unwrap();
    for invalid in [
        serde_json::json!({"id": input.id, "tenant_id": "tenant-a"}),
        serde_json::json!({"id": input.id, "hosting_tenant_id": "tenant-a", "allocation_id": "test-allocation"}),
    ] {
        service_call(tls, SERVICE_START, key, &serde_json::to_vec(&invalid).unwrap(), &[])
            .await
            .problem(400, "organization.invalid_request", false);
    }
    service_call(tls, SERVICE_START, key, &vec![b' '; 1025], &[]).await.problem(
        413,
        "organization.invalid_request",
        false,
    );
    for header in [
        ("Cookie", "unrelated=value"),
        ("If-None-Match", "*"),
        ("Idempotency-Key", "unused"),
        ("Origin", ORIGIN),
        ("DPoP", "unsupported"),
    ] {
        service_call(tls, SERVICE_START, key, &body, &[header]).await.problem(
            400,
            "organization.invalid_request",
            false,
        );
    }
    service_call(tls, &format!("{redeem}?"), key, &[], &[]).await.problem(
        400,
        "organization.invalid_request",
        false,
    );
    service_call(tls, redeem, key, b"{}", &[("Content-Type", "application/json")]).await.problem(
        400,
        "organization.invalid_request",
        false,
    );
    service_call(
        tls,
        &format!("{SERVICE_START}/{}/redeem", input.id.to_string().to_ascii_uppercase()),
        key,
        &[],
        &[],
    )
    .await
    .problem(400, "organization.invalid_request", false);
}

#[allow(clippy::too_many_lines)]
async fn verify_binding(
    f: &Fixture,
    key: &SecretBytes<32>,
    other_key: &SecretBytes<32>,
    profile: &HostedTeamBindingProfile,
) {
    let owner = actor(f, "hosted-team-owner").await;
    let member = actor(f, "hosted-team-member").await;
    let organization = create_team(f, &owner).await.id;
    let other_organization = create_team(f, &owner).await.id;
    accept_member(f, &owner, &member, organization).await;
    let mut old_family = login(f, &owner.registration).await;
    let tls = TlsFixture::start(f).await;
    let input = start_input();
    let body = input.to_json().unwrap();
    let redeem = format!("{SERVICE_START}/{}/redeem", input.id);
    let review = format!("/api/v1/orgs/{organization}/hosting/team-bindings/{}", input.id);
    let approve = format!("{review}/approve");

    service_call(&tls, SERVICE_START, key, &body, &[]).await.problem(
        401,
        "auth.authentication_required",
        false,
    );
    crate::organizations::prepare_hosted_team(&f.backend, ORIGIN, Some(profile)).await.unwrap();
    verify_request_rejection(&tls, key, &input, &redeem).await;

    let start = service_call(&tls, SERVICE_START, key, &body, &[]).await;
    let pending = read_attempt(&start, 201);
    assert_eq!(pending.context.hosting_origin, PRIMARY);
    assert_eq!(pending.context.deployment_origin, ORIGIN);
    assert_eq!(pending.context.allocation_id, profile.allocation_id);
    assert_eq!(pending.context.hosting_tenant_id, input.hosting_tenant_id);
    assert_eq!(pending.status, HostedTeamBindingStatus::Pending);
    assert_eq!(
        read_attempt(&service_call(&tls, SERVICE_START, key, &body, &[]).await, 201),
        pending
    );
    assert_eq!(read_attempt(&service_call(&tls, &redeem, key, &[], &[]).await, 202), pending);
    service_call(&tls, "/api/v1/orgs", key, &[], &[]).await.problem(
        401,
        "auth.authentication_required",
        false,
    );
    service_call(&tls, &redeem, other_key, &[], &[]).await.problem(
        404,
        "organization.not_found",
        false,
    );
    service_call(&tls, SERVICE_START, other_key, &body, &[]).await.problem(
        404,
        "organization.not_found",
        false,
    );
    let conflicting = HostedTeamBindingStart { hosting_tenant_id: "tenant-b".into(), ..input };
    service_call(&tls, SERVICE_START, key, &conflicting.to_json().unwrap(), &[]).await.problem(
        409,
        "organization.conflict",
        false,
    );

    for _ in 0..2 {
        browser_call(&tls, &old_family, "GET", &review, None).await.problem(
            403,
            "policy.denied",
            false,
        );
        let reply =
            request(f, &old_family.key, REFRESH, b"{}", None, Some(&old_family.cookie)).await;
        (old_family.access, old_family.cookie) = session(&reply, false);
    }
    let browser = login(f, &owner.registration).await;
    let other_family = login(f, &owner.registration).await;
    let member_browser = login(f, &member.registration).await;
    browser_call(&tls, &member_browser, "GET", &review, None).await.problem(
        403,
        "policy.denied",
        false,
    );
    browser_call(&tls, &browser, "POST", &approve, Some("https://hosting.example.test"))
        .await
        .problem(403, "policy.denied", false);
    browser_call(&tls, &browser, "POST", &approve, None).await.problem(403, "policy.denied", false);
    assert_eq!(
        read_attempt(&browser_call(&tls, &browser, "GET", &review, None).await, 200),
        pending
    );

    f.audit_failure(true).await;
    browser_call(&tls, &browser, "POST", &approve, Some(ORIGIN)).await.problem(
        503,
        "organization.storage_unavailable",
        true,
    );
    f.audit_failure(false).await;
    assert_eq!(read_attempt(&service_call(&tls, &redeem, key, &[], &[]).await, 202), pending);

    let audit = f.count("SELECT COUNT(*) FROM audit_events").await;
    let (first, repeat) = tokio::join!(
        browser_call(&tls, &browser, "POST", &approve, Some(ORIGIN)),
        browser_call(&tls, &browser, "POST", &approve, Some(ORIGIN)),
    );
    let approved = read_attempt(&first, 200);
    assert_eq!(approved.status, HostedTeamBindingStatus::Approved);
    assert_eq!(read_attempt(&repeat, 200), approved);
    assert_eq!(f.count("SELECT COUNT(*) FROM audit_events").await, audit + 1);
    browser_call(&tls, &other_family, "POST", &approve, Some(ORIGIN)).await.problem(
        404,
        "organization.not_found",
        false,
    );
    let wrong_org = format!(
        "/api/v1/orgs/{other_organization}/hosting/team-bindings/{}/approve",
        pending.context.id
    );
    browser_call(&tls, &browser, "POST", &wrong_org, Some(ORIGIN)).await.problem(
        404,
        "organization.not_found",
        false,
    );

    let before_redeem = f.count("SELECT COUNT(*) FROM deployment_audit_events").await;
    let (first, repeat) = tokio::join!(
        service_call(&tls, &redeem, key, &[], &[]),
        service_call(&tls, &redeem, key, &[], &[]),
    );
    assert_eq!(first.status, 200);
    assert_eq!(repeat.status, 200);
    assert_eq!(first.body, repeat.body);
    first.private();
    let receipt = HostedTeamBindingReceipt::from_json(&first.body, &pending.context).unwrap();
    assert_eq!(receipt.organization_id, organization);
    assert_eq!(f.count("SELECT COUNT(*) FROM deployment_audit_events").await, before_redeem + 1);

    drop(tls);
    crate::organizations::prepare_hosted_team(&f.backend, ORIGIN, Some(profile)).await.unwrap();
    let tls = TlsFixture::start(f).await;
    let repeated = service_call(&tls, &redeem, key, &[], &[]).await;
    assert_eq!(repeated.status, 200);
    assert_eq!(repeated.body, first.body);
    assert_eq!(
        read_attempt(&browser_call(&tls, &browser, "POST", &approve, Some(ORIGIN)).await, 200)
            .status,
        HostedTeamBindingStatus::Redeemed
    );

    verify_family_logout(f, &tls, key, &other_family, organization).await;
    let revoked = start_input();
    let revoke_redeem = format!("{SERVICE_START}/{}/redeem", revoked.id);
    let revoke_approve =
        format!("/api/v1/orgs/{organization}/hosting/team-bindings/{}/approve", revoked.id);
    read_attempt(
        &service_call(&tls, SERVICE_START, key, &revoked.to_json().unwrap(), &[]).await,
        201,
    );
    read_attempt(&browser_call(&tls, &browser, "POST", &revoke_approve, Some(ORIGIN)).await, 200);
    forbid_management(f, &owner, organization).await;
    browser_call(&tls, &browser, "GET", &review, None).await.problem(403, "policy.denied", false);
    service_call(&tls, &revoke_redeem, key, &[], &[]).await.problem(
        404,
        "organization.not_found",
        false,
    );
    service_call(&tls, &redeem, key, &[], &[]).await.problem(404, "organization.not_found", false);
    assert_eq!(current_team(f, &owner, organization).await.id, organization);
}

async fn verify_family_logout(
    f: &Fixture,
    tls: &TlsFixture,
    key: &SecretBytes<32>,
    browser: &Browser,
    organization: Uuid,
) {
    let input = start_input();
    let redeem = format!("{SERVICE_START}/{}/redeem", input.id);
    let approve = format!("/api/v1/orgs/{organization}/hosting/team-bindings/{}/approve", input.id);
    read_attempt(&service_call(tls, SERVICE_START, key, &input.to_json().unwrap(), &[]).await, 201);
    read_attempt(&browser_call(tls, browser, "POST", &approve, Some(ORIGIN)).await, 200);
    let logged_out = request(f, &browser.key, LOGOUT, b"{}", Some(&browser.access), None).await;
    assert_eq!(logged_out.status, 200);
    service_call(tls, &redeem, key, &[], &[]).await.problem(404, "organization.not_found", false);
}

async fn verify_expiry(f: &Fixture, tls: &TlsFixture, key: &SecretBytes<32>) {
    let created = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .checked_sub(Duration::from_secs(294))
        .unwrap();
    let input = HostedTeamBindingStart {
        id: Uuid::new_v7(uuid::Timestamp::from_unix(
            uuid::NoContext,
            created.as_secs(),
            created.subsec_nanos(),
        )),
        hosting_tenant_id: "expiring-tenant".into(),
    };
    let body = input.to_json().unwrap();
    let redeem = format!("{SERVICE_START}/{}/redeem", input.id);
    read_attempt(&service_call(tls, SERVICE_START, key, &body, &[]).await, 201);
    tokio::time::sleep(Duration::from_secs(7)).await;
    service_call(tls, &redeem, key, &[], &[]).await.problem(404, "organization.not_found", false);
    let cleanup = match &f.backend {
        AuthBackend::Sqlite(store) => store.cleanup_account_entry_state().await,
        AuthBackend::Postgres(store) => store.cleanup_account_entry_state().await,
    }
    .unwrap();
    assert_eq!(cleanup.hosted_team_binding_attempt_rows, 1);
    service_call(tls, SERVICE_START, key, &body, &[]).await.problem(
        404,
        "organization.not_found",
        false,
    );
}

async fn verify_service_generations(
    f: &Fixture,
    key: &SecretBytes<32>,
    profile: HostedTeamBindingProfile,
) {
    let tls = TlsFixture::start(f).await;
    let input = start_input();
    let body = input.to_json().unwrap();
    let redeem = format!("{SERVICE_START}/{}/redeem", input.id);
    let attempts = f.count("SELECT COUNT(*) FROM hosted_team_binding_attempts").await;
    f.receipt_commit_failure(true, "hosted_team_binding_attempts").await;
    let failure = service_call(&tls, SERVICE_START, key, &body, &[]).await;
    changed_problem(&failure, 503, "organization.commit_outcome_unknown", true);
    assert_eq!(f.count("SELECT COUNT(*) FROM hosted_team_binding_attempts").await, attempts);
    f.receipt_commit_failure(false, "hosted_team_binding_attempts").await;
    read_attempt(&service_call(&tls, SERVICE_START, key, &body, &[]).await, 201);

    let expired = HostedTeamBindingStart {
        id: Uuid::new_v7(uuid::Timestamp::from_unix(uuid::NoContext, 1_700_000_000, 0)),
        hosting_tenant_id: input.hosting_tenant_id,
    };
    service_call(&tls, SERVICE_START, key, &expired.to_json().unwrap(), &[]).await.problem(
        404,
        "organization.not_found",
        false,
    );
    verify_expiry(f, &tls, key).await;
    let replacement = scoplen_crypto::random_key().unwrap();
    let mut rotated = profile.clone();
    rotated.services[0] = service(PRIMARY, 2, Some(&replacement));
    let mut foreign = rotated.clone();
    foreign.allocation_id = "other-allocation".into();
    assert!(
        crate::organizations::prepare_hosted_team(&f.backend, ORIGIN, Some(&foreign))
            .await
            .is_err()
    );
    crate::organizations::prepare_hosted_team(&f.backend, ORIGIN, Some(&rotated)).await.unwrap();
    assert!(
        crate::organizations::prepare_hosted_team(&f.backend, ORIGIN, Some(&profile))
            .await
            .is_err()
    );
    service_call(&tls, &redeem, key, &[], &[]).await.problem(
        401,
        "auth.authentication_required",
        false,
    );
    service_call(&tls, &redeem, &replacement, &[], &[]).await.problem(
        404,
        "organization.not_found",
        false,
    );
    service_call(&tls, SERVICE_START, &replacement, &body, &[]).await.problem(
        404,
        "organization.not_found",
        false,
    );
    rotated.services[0] = service(PRIMARY, 3, None);
    rotated.services[1] = service(OTHER, 2, None);
    crate::organizations::prepare_hosted_team(&f.backend, ORIGIN, Some(&rotated)).await.unwrap();
    service_call(&tls, &redeem, &replacement, &[], &[]).await.problem(
        401,
        "auth.authentication_required",
        false,
    );
}

async fn run(f: &Fixture) {
    let key = scoplen_crypto::random_key().unwrap();
    let other = scoplen_crypto::random_key().unwrap();
    let profile = HostedTeamBindingProfile {
        allocation_id: "test-allocation".into(),
        services: vec![service(PRIMARY, 1, Some(&key)), service(OTHER, 1, Some(&other))],
    };
    Box::pin(verify_binding(f, &key, &other, &profile)).await;
    verify_service_generations(f, &key, profile).await;
}

#[tokio::test]
async fn sqlite_hosted_team_binding_checks_both_authorities_and_recovers_the_original_receipt() {
    let directory = directory();
    let store = SqliteStore::open(&directory.join("store.sqlite")).await.unwrap();
    let fixture = Fixture::start(AuthBackend::Sqlite(Arc::new(store)), directory).await;
    Box::pin(run(&fixture)).await;
    fixture.close().await;
}

#[cfg(feature = "postgres-integration")]
#[tokio::test]
async fn postgres_hosted_team_binding_checks_both_authorities_and_recovers_the_original_receipt() {
    let (store, admin, schema, _) = crate::account_entry::tests::postgres_fixture().await;
    let fixture = Fixture::start(AuthBackend::Postgres(Arc::new(store)), directory()).await;
    Box::pin(run(&fixture)).await;
    fixture.close().await;
    crate::account_entry::tests::postgres_cleanup(admin, schema).await;
}
