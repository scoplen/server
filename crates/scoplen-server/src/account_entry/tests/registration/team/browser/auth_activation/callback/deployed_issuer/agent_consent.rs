// SPDX-License-Identifier: AGPL-3.0-only
//! A real Auth Agent cannot approve the human login for a linked Device.

use super::*;

#[derive(Deserialize)]
struct AgentCredential {
    access_token: String,
    member_id: String,
}

#[derive(Deserialize)]
struct AgentConsentFixture {
    issuer: DeployedIssuer,
    credential: AgentCredential,
}

impl AgentConsentFixture {
    fn load() -> Self {
        let path = std::env::var_os("SCOPLEN_ACCEPTANCE_AGENT_FIXTURE")
            .expect("set the private disposable Agent fixture path");
        let bytes = Zeroizing::new(std::fs::read(path).expect("read the private Agent fixture"));
        let fixture: Self = serde_json::from_slice(&bytes).expect("decode the Agent fixture");
        assert!(fixture.credential.member_id.starts_with("mem_"));
        fixture
    }
}

impl Drop for AgentCredential {
    fn drop(&mut self) {
        self.access_token.zeroize();
    }
}

async fn reject_agent_approval(
    issuer: &DeployedIssuer,
    client: &Client,
    agent: &AgentCredential,
    request: &str,
) {
    let identity = client
        .get(format!("{}/oauth/userinfo", issuer.issuer))
        .bearer_auth(&agent.access_token)
        .send()
        .await
        .unwrap_or_else(|_| panic!("read the live Agent's identity"));
    assert_eq!(identity.status(), 200);
    let body = identity.bytes().await.expect("read the Agent identity");
    let identity: serde_json::Value =
        serde_json::from_slice(&body).expect("decode the Agent identity");
    assert_eq!(identity["principal_type"], "agent");
    assert_eq!(identity["member_id"].as_str(), Some(agent.member_id.as_str()));
    assert_eq!(identity["space_id"].as_str(), Some(issuer.space_id.as_str()));

    let denied = client
        .post(format!("{}/oauth/authorize", issuer.issuer))
        .bearer_auth(&agent.access_token)
        .header(header::CONTENT_TYPE, "application/json")
        .body(serde_json::to_vec(&json!({"request_id": request, "decision": "approve"})).unwrap())
        .send()
        .await
        .unwrap_or_else(|_| panic!("submit the Agent's OIDC consent request"));
    assert_eq!(denied.status(), 401);
    assert!(denied.headers().get(header::LOCATION).is_none());
    let body = denied.bytes().await.expect("read the Auth refusal");
    let denial: serde_json::Value = serde_json::from_slice(&body).expect("decode the Auth refusal");
    assert_eq!(denial["error"]["code"], "invalid_token");
    assert!(denial.get("redirect_to").is_none());
}

async fn exercise(f: &Fixture, fixture: &AgentConsentFixture, logins: &IssuerLogins) {
    let issuer = &fixture.issuer;
    let tls = TlsFixture::start_with_enterprise_identity(
        f,
        EnterpriseIdentitySettings { trusted_issuers: vec![issuer.trust()], ..Default::default() },
    )
    .await;
    let owner = deployed_actor(f, "agent-consent-owner").await;
    let org = create_team(f, &owner).await.id;
    let browser = login(f, &owner.registration).await;
    let draft = save_draft(&tls, &browser, org, &issuer.issuer).await;
    let _ =
        activate_connection(&tls, issuer, &logins.owner, &browser, &draft, &issuer.space_id).await;

    let member = invite_linked_member(f, &owner, org).await;
    let linked = link_member(f, &tls, issuer, &logins.member, &member, org).await;
    let (started, cookie) = start_device_proof(
        &tls,
        &linked.browser,
        &linked.link,
        member.registration.payload.device_id,
    )
    .await;
    let client = issuer.https_client();
    let request = issuer.request_authorization(&client, started.authorization_url.as_bytes()).await;
    reject_agent_approval(issuer, &client, &fixture.credential, &request).await;
    assert_eq!(read_device_proof(&tls, &linked.browser, &started.proof).await, started.proof);

    let redirect = issuer.authorize_request(&client, &logins.member, &request).await;
    let callback = visit_authorized_redirect(&tls, &redirect, &cookie).await;
    check_callback(&callback, Some(cookie.split_once('=').unwrap().0));
    let verified = read_device_proof(&tls, &linked.browser, &started.proof).await;
    assert_eq!(verified.attempt.status, DraftLoginStatus::Verified);
}

#[tokio::test]
#[ignore = "requires a disposable HTTPS Auth issuer, installed application, and public Agent credential"]
async fn sqlite_deployed_issuer_rejects_agent_consent() {
    let fixture = AgentConsentFixture::load();
    let directory = directory();
    let store = SqliteStore::open(&directory.join("store.sqlite")).await.expect("owned SQLite");
    let f = deployed_fixture(AuthBackend::Sqlite(Arc::new(store)), directory).await;
    exercise(&f, &fixture, &fixture.issuer.sqlite).await;
    f.close().await;
}

#[cfg(feature = "postgres-integration")]
#[tokio::test]
#[ignore = "requires a disposable HTTPS Auth issuer, installed application, and public Agent credential"]
async fn postgres_deployed_issuer_rejects_agent_consent() {
    let fixture = AgentConsentFixture::load();
    let (store, admin, schema, _) = crate::account_entry::tests::postgres_fixture().await;
    let f = deployed_fixture(AuthBackend::Postgres(Arc::new(store)), directory()).await;
    exercise(&f, &fixture, &fixture.issuer.postgres).await;
    f.close().await;
    crate::account_entry::tests::postgres_cleanup(admin, schema).await;
}
