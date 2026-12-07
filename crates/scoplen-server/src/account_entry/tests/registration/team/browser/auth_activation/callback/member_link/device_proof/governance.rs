// SPDX-License-Identifier: AGPL-3.0-only
//! Mounted Owner controls, real certificates and live decision fencing on both stores.

use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use axum::{
    Json, Router,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse as _, Response},
    routing::{get, post},
};
use scoplen_api::auth_governance::{GovernanceSetting, GovernanceStatus};
use serde_json::{Value, json};
use tokio::{sync::Notify, task::JoinHandle};

use super::*;
use crate::{
    TrustedServerPlaneSettings,
    oidc::provider_test::{CLIENT_ID, SUBJECT, https},
};

const KEY: &str = "ply_sk_fixture.governance";

#[derive(Default)]
struct DecisionState {
    requested: AtomicUsize,
    mode: AtomicUsize,
    pending: Notify,
    release: Notify,
}

struct DecisionPeer {
    state: Arc<DecisionState>,
    server: JoinHandle<()>,
    trust: TrustedServerPlaneSettings,
}

impl DecisionPeer {
    async fn start(f: &Fixture, issuer: String) -> Self {
        let dir = f.directory.join("decision-peer");
        std::fs::create_dir(&dir).unwrap();
        let state = Arc::new(DecisionState::default());
        let decisions = Arc::clone(&state);
        let (port, server) = https::start(&dir, false, move |_| {
            let key = Json(json!({"data":{
                "application_id":"app_Fixture","client_id":CLIENT_ID,
                "grants":["auth.authz:check"],"allow_subject_assertion":true,
                "restrict_to":[{"space_id":"spc_Review","include_descendants":false}]
            }}));
            let installed = Json(json!({"data":[{
                "id":"ins_Fixture","application_id":"app_Fixture","space_id":"spc_Review",
                "scope":"space","status":"active","approved_permissions":["auth.authz:check"]
            }]}));
            Router::new()
                .route(
                    "/server/v1/key",
                    get(move |headers: HeaderMap| {
                        check_headers(&headers);
                        std::future::ready(key.clone())
                    }),
                )
                .route(
                    "/server/v1/installations",
                    get(move |headers: HeaderMap| {
                        check_headers(&headers);
                        std::future::ready(installed.clone())
                    }),
                )
                .route(
                    "/server/v1/authz/check",
                    post(move |headers: HeaderMap, Json(input): Json<Value>| {
                        let decisions = Arc::clone(&decisions);
                        async move { decision(&decisions, &headers, &input).await }
                    }),
                )
        })
        .await;
        Self {
            state,
            server,
            trust: TrustedServerPlaneSettings {
                issuer,
                origin: format!("https://127.0.0.1:{port}"),
                addresses: vec!["127.0.0.1/32".into()],
                ca_certificate: Some(dir.join("ca.pem")),
            },
        }
    }
}

impl Drop for DecisionPeer {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn check_headers(headers: &HeaderMap) {
    assert!(
        headers
            .get(header::AUTHORIZATION)
            .is_some_and(|value| value == "Bearer ply_sk_fixture.governance")
    );
    assert!(!headers.contains_key(header::COOKIE) && !headers.contains_key(header::ORIGIN));
}

async fn decision(state: &DecisionState, headers: &HeaderMap, input: &Value) -> Response {
    check_headers(headers);
    assert_eq!(input["subject"]["user_id"], SUBJECT);
    assert_eq!(input["resource"]["type"], "scoplen_host");
    assert_eq!(input["resource"]["space_id"], "spc_Review");
    assert_eq!(input["action"], "scoplen.ssh:issue_certificate");
    assert!(Uuid::parse_str(input["resource"]["id"].as_str().unwrap()).is_ok());
    let sequence = state.requested.fetch_add(1, Ordering::SeqCst);
    let allow = match state.mode.load(Ordering::SeqCst) {
        0 => true,
        1 => false,
        2 => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        3 => {
            state.pending.notify_one();
            state.release.notified().await;
            true
        }
        _ => unreachable!(),
    };
    Json(json!({"data":{
        "decision": if allow {"allow"} else {"deny"},
        "decision_id":format!("dec_{sequence}"),
        "deny_code": if allow {None} else {Some("NO_GRANT")}
    }}))
    .into_response()
}

fn setting(reply: &Reply, org: Uuid) -> GovernanceSetting {
    assert_eq!(reply.status, 200);
    reply.private();
    assert!(!std::str::from_utf8(&reply.body).unwrap().contains(KEY));
    GovernanceSetting::from_http_json(
        &reply.body,
        org,
        reply.header("etag"),
        reply.header("cache-control"),
        reply.header("pragma"),
    )
    .unwrap()
}

#[allow(clippy::too_many_lines)]
async fn governed_certificate_lifecycle(f: &Fixture) {
    let provider = Provider::start(f.directory.join("governance-login"), ORIGIN).await;
    let peer = DecisionPeer::start(f, provider.issuer.clone()).await;
    let mut config = provider.settings.clone();
    config.trusted_server_planes.push(peer.trust.clone());
    let tls = TlsFixture::start_with_enterprise_identity(f, config).await;
    let owner = actor(f, "governance-owner").await;
    let stranger = actor(f, "governance-stranger").await;
    let org = create_team(f, &owner).await;
    let browser = login(f, &owner.registration).await;
    let other = login(f, &owner.registration).await;
    let foreign = login(f, &stranger.registration).await;
    let path = format!("/api/v1/orgs/{}/auth-governance", org.id);
    send(&tls, &browser, "GET", &path, &[], &[]).await.problem(
        404,
        "organization.not_found",
        false,
    );
    install_provider(&tls, &browser, &provider, org.id).await;
    let membership = LinkMembership { organization_id: org.id, membership_id: org.membership.id };
    let connection = {
        let reply =
            send(&tls, &browser, "GET", &format!("/api/v1/orgs/{}/auth-link", org.id), &[], &[])
                .await;
        SelfLinkStatus::from_http_json(&reply.body, membership, metadata(&reply))
            .unwrap()
            .connection
            .unwrap()
    };
    let body = json!({"connection_revision":connection.id, "api_key":KEY}).to_string();
    let create = [("Origin", ORIGIN), ("Content-Type", "application/json"), ("If-None-Match", "*")];
    send(&tls, &foreign, "PUT", &path, &create, body.as_bytes()).await.problem(
        404,
        "organization.not_found",
        false,
    );
    let (deny_audit, restore_audit) = match &f.backend {
        AuthBackend::Sqlite(_) => (
            "CREATE TRIGGER deny_governance_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'fixture failure'); END",
            "DROP TRIGGER deny_governance_audit",
        ),
        AuthBackend::Postgres(_) => (
            "CREATE FUNCTION deny_governance_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture failure'; END $$;
             CREATE TRIGGER deny_governance_audit BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION deny_governance_audit()",
            "DROP TRIGGER deny_governance_audit ON audit_events; DROP FUNCTION deny_governance_audit()",
        ),
    };
    f.execute(deny_audit).await;
    send(&tls, &browser, "PUT", &path, &create, body.as_bytes()).await.problem(
        503,
        "organization.storage_unavailable",
        true,
    );
    assert_eq!(f.count("SELECT count(*) FROM organization_auth_governance").await, 0);
    f.execute(restore_audit).await;
    let enabled =
        setting(&send(&tls, &browser, "PUT", &path, &create, body.as_bytes()).await, org.id);
    assert!(matches!(enabled.status, GovernanceStatus::Enabled(_)));
    assert_eq!(setting(&send(&tls, &browser, "GET", &path, &[], &[]).await, org.id), enabled);
    send(&tls, &browser, "PUT", &path, &create, body.as_bytes()).await.problem(
        412,
        "organization.precondition_failed",
        false,
    );
    let unadmitted = TlsFixture::start_with_enterprise_identity(f, provider.settings.clone()).await;
    assert!(matches!(
        setting(&send(&unadmitted, &browser, "GET", &path, &[], &[]).await, org.id).status,
        GovernanceStatus::NeedsReview(_)
    ));

    let certificate = CertificateCase::setup(f, &owner, org.id, false).await;
    certificate.issue(&tls, &owner).await.problem(403, "policy.denied", false);
    assert_eq!(peer.state.requested.load(Ordering::SeqCst), 0);
    let link = begin_link(&tls, &browser, &provider, membership).await;
    check_callback(
        &visit(&tls, &link.target, &link.cookie).await,
        link.cookie.split_once('=').map(|(name, _)| name),
    );
    let reply = confirm_link(&tls, &browser, &link.attempt, &Uuid::now_v7().to_string()).await;
    let link = MemberLink::from_http_json(&reply.body, membership, metadata(&reply)).unwrap();
    let proof = ProofRequest {
        membership,
        device: owner.registration.payload.device_id,
        link: link.id,
        connection: connection.clone(),
    };
    provider.include_auth_time();
    proof.complete(&tls, &browser, &other, &provider).await;

    let issued = user_ca::issued(&certificate.issue(&tls, &owner).await);
    user_ca::verify(&issued, &certificate.request, &certificate.ca, &owner, org.id, 1);
    let audit_query = "SELECT event_bytes FROM audit_events WHERE organization_id=$1 ORDER BY sequence DESC LIMIT 1";
    let bytes: Vec<u8> = match &f.backend {
        AuthBackend::Sqlite(store) => sqlx::query_scalar(audit_query)
            .bind(org.id.as_bytes().as_slice())
            .fetch_one(store.pool())
            .await
            .unwrap(),
        AuthBackend::Postgres(store) => sqlx::query_scalar(audit_query)
            .bind(org.id.as_bytes().as_slice())
            .fetch_one(store.pool())
            .await
            .unwrap(),
    };
    let audit = std::str::from_utf8(&bytes).unwrap();
    assert!(!audit.contains(KEY) && !audit.contains(SUBJECT));
    let audit: Value = serde_json::from_str(audit).unwrap();
    assert_eq!(audit["action"], "organization.certificate_issued");
    assert_eq!(audit["governance"]["revision"], enabled.revision.to_string());
    assert_eq!(audit["governance"]["decisions"][0]["decision_id"], "dec_0");
    assert_eq!(user_ca::issued(&certificate.issue(&tls, &owner).await), issued);
    assert_eq!(peer.state.requested.load(Ordering::SeqCst), 2);
    peer.state.mode.store(1, Ordering::SeqCst);
    certificate.issue(&tls, &owner).await.problem(403, "policy.denied", false);
    peer.state.mode.store(2, Ordering::SeqCst);
    certificate.issue(&tls, &owner).await.problem(503, "organization.storage_unavailable", true);

    peer.state.mode.store(3, Ordering::SeqCst);
    let suspend = format!("/api/v1/orgs/{}/auth-connection/suspend", org.id);
    let key = Uuid::now_v7().to_string();
    let tag = connection.etag();
    let invalidate = async {
        tokio::time::timeout(Duration::from_secs(3), peer.state.pending.notified()).await.unwrap();
        let response = tokio::time::timeout(
            Duration::from_secs(3),
            send(
                &tls,
                &browser,
                "POST",
                &suspend,
                &[("Origin", ORIGIN), ("If-Match", &tag), ("Idempotency-Key", &key)],
                &[],
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status, 200);
        peer.state.release.notify_one();
    };
    let (result, ()) = tokio::join!(certificate.issue(&tls, &owner), invalidate);
    result.problem(403, "policy.denied", false);
    assert_eq!(f.count("SELECT count(*) FROM organization_user_certificates").await, 1);
    assert_eq!(
        f.count("SELECT count(*) FROM organization_auth_governance WHERE credential IS NOT NULL")
            .await,
        0
    );
    let retired = setting(&send(&tls, &browser, "GET", &path, &[], &[]).await, org.id);
    assert!(matches!(retired.status, GovernanceStatus::NeedsReview(_)));
    assert_ne!(retired.revision, enabled.revision);
    drop(peer);
    let disabled = send(
        &tls,
        &browser,
        "DELETE",
        &path,
        &[("Origin", ORIGIN), ("If-Match", &retired.etag())],
        &[],
    )
    .await;
    assert_eq!(disabled.status, 204);
    assert_eq!(disabled.body.as_slice(), b"");
    assert_eq!(
        setting(&send(&tls, &browser, "GET", &path, &[], &[]).await, org.id).status,
        GovernanceStatus::Disabled
    );
    assert_eq!(user_ca::issued(&certificate.issue(&tls, &owner).await), issued);
    provider.close().await;
}

browser_tests!(
    sqlite_governed_certificate_https_checks_receipts_and_fences_changes,
    postgres_governed_certificate_https_checks_receipts_and_fences_changes,
    governed_certificate_lifecycle
);
