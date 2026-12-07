// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit deployment acceptance against a separately provisioned Auth issuer.

use std::path::{Path, PathBuf};

use reqwest::{Client, header};
use scoplen_api::auth_connection::ConnectionResource;
use scoplen_api::auth_connection_draft::test_login::{
    DraftLoginAttempt, DraftLoginCredentials, DraftLoginStarted, DraftLoginStatus,
};
use scoplen_api::auth_device_proof::{DeviceProofAttempt, DeviceProofStarted};
use scoplen_api::member_link::{LinkMembership, MemberLink, SelfLinkStatus};
use serde::Deserialize;
use serde_json::json;
use zeroize::{Zeroize as _, Zeroizing};

use super::super::super::auth_connection::assert_suspension_event;
use super::member_link::{confirm_link, metadata, start_link};
use super::*;
use crate::{EnterpriseIdentitySettings, TrustedIssuerSettings};

mod agent_consent;
mod device_scope;
mod governed;

async fn deployed_fixture(backend: AuthBackend, directory: PathBuf) -> Fixture {
    let key = scoplen_crypto::random_key().expect("fresh deployment key");
    let path = directory.join("deployment.key");
    let encoded = Zeroizing::new(data_encoding::HEXLOWER.encode(key.as_bytes()));
    crate::private_material::write_private(&path, &encoded).expect("write private deployment key");
    let kms = scoplen_store::kms::LocalKeyFile::load(&path).expect("load deployment key");
    std::fs::remove_file(path).expect("remove loaded deployment key");
    let audit = scoplen_crypto::generate_ed25519_signing_key().expect("fresh audit key");
    Fixture::start_with_keys(backend, directory, Arc::new(kms), audit.public_key()).await
}

async fn deployed_actor(f: &Fixture, username: &str) -> Actor {
    let keys = crate::test_legacy_identity::AccountFixtureKeys {
        kem: scoplen_crypto::AccountKemKeyPair::generate().expect("fresh account KEM"),
        ark: scoplen_crypto::random_key().expect("fresh account root key"),
        vault_key: scoplen_crypto::random_key().expect("fresh personal vault key"),
    };
    register_actor(f, Registration::with_keys(username, &keys)).await
}

#[derive(Deserialize)]
struct IssuerFixture {
    primary: DeployedIssuer,
    replacement: DeployedIssuer,
    outage_marker: PathBuf,
}

#[derive(Deserialize)]
struct DeployedIssuer {
    issuer: String,
    ca_certificate: PathBuf,
    allowed_address: String,
    space_id: String,
    client_id: String,
    client_secret: String,
    sqlite: IssuerLogins,
    postgres: IssuerLogins,
}

impl Drop for DeployedIssuer {
    fn drop(&mut self) {
        self.client_secret.zeroize();
    }
}

#[derive(Deserialize)]
struct IssuerLogins {
    owner: LoginFixture,
    member: LoginFixture,
}

#[derive(Deserialize)]
struct LoginFixture {
    email: String,
    password: String,
}

impl Drop for LoginFixture {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

struct IssuerOutage<'a>(&'a Path);

impl Drop for IssuerOutage<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0);
    }
}

impl IssuerFixture {
    fn load() -> Self {
        let path = std::env::var_os("SCOPLEN_ACCEPTANCE_ISSUER_FIXTURE")
            .expect("set the disposable issuer fixture path");
        let bytes = Zeroizing::new(std::fs::read(path).expect("read the issuer fixture"));
        serde_json::from_slice(&bytes).expect("parse the issuer fixture")
    }

    async fn interrupt_issuer(&self) -> IssuerOutage<'_> {
        self.replacement.wait_for_issuer(true).await;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&self.outage_marker)
            .expect("request interruption of the disposable issuer");
        let outage = IssuerOutage(&self.outage_marker);
        self.replacement.wait_for_issuer(false).await;
        outage
    }
}

impl DeployedIssuer {
    fn trust(&self) -> TrustedIssuerSettings {
        TrustedIssuerSettings {
            issuer: self.issuer.clone(),
            addresses: vec![self.allowed_address.clone()],
            ca_certificate: Some(self.ca_certificate.clone()),
        }
    }

    fn target(&self) -> ConnectionTarget {
        ConnectionTarget {
            issuer: self.issuer.clone(),
            client_id: self.client_id.clone(),
            space_id: self.space_id.clone(),
        }
    }

    fn https_client(&self) -> Client {
        let ca = std::fs::read(&self.ca_certificate).expect("read the issuer CA");
        Client::builder()
            .no_proxy()
            .https_only(true)
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .tls_certs_merge([reqwest::Certificate::from_pem(&ca).expect("parse the issuer CA")])
            .build()
            .expect("build the browser test client")
    }

    async fn wait_for_issuer(&self, available: bool) {
        let client = self.https_client();
        let discovery =
            format!("{}/.well-known/openid-configuration", self.issuer.trim_end_matches('/'));
        tokio::time::timeout(Duration::from_secs(25), async {
            loop {
                let reached = match client.get(&discovery).send().await {
                    Ok(reply) if available => reply.status().is_success(),
                    Ok(reply) => matches!(reply.status().as_u16(), 502 | 503),
                    Err(error) => !available && error.is_connect(),
                };
                if reached {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("disposable issuer did not reach the requested availability");
    }

    // Drive Auth's public same-origin interaction API until the hosted pages are available.
    async fn authorize(&self, login: &LoginFixture, authorization_url: &[u8]) -> Zeroizing<String> {
        let client = self.https_client();
        let request = self.request_authorization(&client, authorization_url).await;
        self.authorize_request(&client, login, &request).await
    }

    async fn request_authorization(
        &self,
        client: &Client,
        authorization_url: &[u8],
    ) -> Zeroizing<String> {
        let endpoint =
            url::Url::parse(std::str::from_utf8(authorization_url).expect("OIDC URL is UTF-8"))
                .expect("parse OIDC URL");
        let issuer = url::Url::parse(&self.issuer).expect("parse configured issuer");
        assert_eq!(endpoint.origin(), issuer.origin());
        let authorization = client
            .get(endpoint)
            .send()
            .await
            .unwrap_or_else(|_| panic!("start the standard Auth authorization"));
        assert_eq!(authorization.status().as_u16(), 200);
        let authorization = authorization.bytes().await.expect("read authorization");
        let authorization: serde_json::Value =
            serde_json::from_slice(&authorization).expect("decode authorization");
        Zeroizing::new(
            authorization["request_id"].as_str().expect("authorization request handle").into(),
        )
    }

    async fn authorize_request(
        &self,
        client: &Client,
        login: &LoginFixture,
        request_id: &str,
    ) -> Zeroizing<String> {
        let issuer = url::Url::parse(&self.issuer).expect("parse configured issuer");
        let origin = issuer.origin().ascii_serialization();
        let base = format!("{origin}/v1/auth/oidc-interactions");
        let start = client
            .post(format!("{base}/from-authorization"))
            .header(header::ORIGIN, &origin)
            .header(header::CONTENT_TYPE, "application/json")
            .body(serde_json::to_vec(&json!({"request_id": request_id})).unwrap())
            .send()
            .await
            .unwrap_or_else(|_| panic!("start the Auth browser interaction"));
        assert_eq!(start.status().as_u16(), 201);
        let cookie = Zeroizing::new(
            start
                .headers()
                .get(header::SET_COOKIE)
                .expect("interaction cookie")
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned(),
        );
        let started = interaction_data(start).await;
        let id = started["id"].as_str().expect("interaction identifier");
        assert!(
            id.starts_with("lrq_")
                && id.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        );
        let send = |step: &str, body: serde_json::Value| {
            client
                .post(format!("{base}/{id}/{step}"))
                .header(header::ORIGIN, &origin)
                .header(header::COOKIE, cookie.as_str())
                .header(header::CONTENT_TYPE, "application/json")
                .body(serde_json::to_vec(&body).unwrap())
                .send()
        };
        let identified = interaction_data(
            send("identify", json!({"email":login.email,"method":"password"}))
                .await
                .unwrap_or_else(|_| panic!("identify the test human")),
        )
        .await;
        assert_eq!(identified["next_step"], "password");
        let authenticated = interaction_data(
            send("authenticate", json!({"password":login.password}))
                .await
                .unwrap_or_else(|_| panic!("authenticate the test human")),
        )
        .await;
        assert_eq!(authenticated["next_step"], "consent");
        let approved = interaction_data(
            send("decision", json!({"decision":"approve"}))
                .await
                .unwrap_or_else(|_| panic!("approve the test request")),
        )
        .await;
        Zeroizing::new(approved["redirect_to"].as_str().expect("registered callback").into())
    }
}

async fn interaction_data(response: reqwest::Response) -> serde_json::Value {
    assert!(response.status().is_success(), "Auth interaction returned HTTP {}", response.status());
    let bytes = response.bytes().await.unwrap_or_else(|_| panic!("read Auth interaction"));
    let mut response: serde_json::Value =
        serde_json::from_slice(&bytes).expect("decode Auth interaction");
    response["data"].take()
}

async fn verify_callback(
    tls: &TlsFixture,
    fixture: &DeployedIssuer,
    login: &LoginFixture,
    authorization_url: &SecretVec,
    cookie: &str,
) {
    let callback = visit_issuer_callback(tls, fixture, login, authorization_url, cookie).await;
    check_callback(&callback, Some(cookie.split_once('=').unwrap().0));
}

async fn visit_issuer_callback(
    tls: &TlsFixture,
    fixture: &DeployedIssuer,
    login: &LoginFixture,
    authorization_url: &SecretVec,
    cookie: &str,
) -> Reply {
    let redirect = fixture.authorize(login, authorization_url.as_bytes()).await;
    visit_authorized_redirect(tls, &redirect, cookie).await
}

async fn visit_authorized_redirect(tls: &TlsFixture, redirect: &str, cookie: &str) -> Reply {
    let redirect = url::Url::parse(redirect).expect("parse the returned callback");
    assert_eq!(redirect.origin().ascii_serialization(), ORIGIN);
    let navigation = Zeroizing::new(format!(
        "{}?{}",
        redirect.path(),
        redirect.query().expect("callback query")
    ));
    visit(tls, &navigation, cookie).await
}

async fn activation(
    f: &Fixture,
    fixture: &IssuerFixture,
    primary_logins: &IssuerLogins,
    replacement_logins: &IssuerLogins,
) {
    let primary = &fixture.primary;
    let next = &fixture.replacement;
    primary.wait_for_issuer(true).await;
    next.wait_for_issuer(true).await;
    let mut trusted_issuers = vec![primary.trust()];
    if primary.issuer != next.issuer {
        trusted_issuers.push(next.trust());
    }
    let tls = TlsFixture::start_with_enterprise_identity(
        f,
        EnterpriseIdentitySettings { trusted_issuers, ..Default::default() },
    )
    .await;
    let owner = deployed_actor(f, "deployed-issuer-owner").await;
    let org = create_team(f, &owner).await.id;
    let native = create_team(f, &owner).await.id;
    let browser = login(f, &owner.registration).await;
    assert_native_identity_boundary(&tls, &owner, &browser, org, native).await;
    let draft = save_draft(&tls, &browser, org, &primary.issuer).await;
    test_draft_login(f, &tls, primary, &primary_logins.owner, &owner, &browser, &draft).await;
    assert_native_identity_boundary(&tls, &owner, &browser, org, native).await;
    let (start, original_key, active) = activate_connection(
        &tls,
        primary,
        &primary_logins.owner,
        &browser,
        &draft,
        &primary.space_id,
    )
    .await;

    let member = invite_linked_member(f, &owner, org).await;
    let primary_login = &primary_logins.member;
    let linked = link_member(f, &tls, primary, primary_login, &member, org).await;
    let device = member.registration.payload.device_id;
    let (retired_proof, retired_cookie) =
        start_device_proof(&tls, &linked.browser, &linked.link, device).await;
    let replacement = replace_deployed_connection(
        &tls,
        next,
        &replacement_logins.owner,
        &browser,
        &draft,
        &active,
        &linked,
    )
    .await;
    let receipt =
        confirm(&tls, &browser, &start.attempt, ("If-None-Match", "*"), &original_key).await;
    assert_eq!(connection(&receipt, org, ConnectionStatus::Active), active);
    let path = format!("/api/v1/orgs/{org}/auth-connection");
    assert_eq!(
        connection(
            &send(&tls, &browser, "GET", &path, &[], &[]).await,
            org,
            ConnectionStatus::Active
        ),
        replacement
    );
    assert!(read_member_link(&tls, &linked.browser, linked.membership).await.is_none());
    assert_eq!(current_team(f, &member, org).await.membership.id, linked.membership.membership_id);
    let relinked = link_member(f, &tls, next, &replacement_logins.member, &member, org).await;
    assert_eq!(relinked.membership, linked.membership);
    let (current_proof, current_cookie) =
        start_device_proof(&tls, &relinked.browser, &relinked.link, device).await;
    let retired_callback = visit_issuer_callback(
        &tls,
        primary,
        primary_login,
        &retired_proof.authorization_url,
        &retired_cookie,
    )
    .await;
    check_callback(&retired_callback, None);
    send(&tls, &linked.browser, "GET", &device_proof_path(&retired_proof.proof), &[], &[])
        .await
        .problem(404, "organization.not_found", false);
    assert_eq!(
        read_device_proof(&tls, &relinked.browser, &current_proof.proof).await,
        current_proof.proof
    );
    verify_callback(
        &tls,
        next,
        &replacement_logins.member,
        &current_proof.authorization_url,
        &current_cookie,
    )
    .await;
    let verified = read_device_proof(&tls, &relinked.browser, &current_proof.proof).await;
    assert_eq!(verified.attempt.status, DraftLoginStatus::Verified);
    unlink_member(&tls, &relinked).await;
    assert_native_identity_boundary(&tls, &owner, &browser, org, native).await;
    suspend_after_outage(f, &tls, fixture, &owner, &browser, &replacement, native).await;
}

async fn activate_connection(
    tls: &TlsFixture,
    issuer: &DeployedIssuer,
    login: &LoginFixture,
    browser: &Browser,
    draft: &DraftResource,
    space_id: &str,
) -> (ActivationStarted, String, ConnectionResource) {
    let target = ConnectionTarget { space_id: space_id.to_owned(), ..issuer.target() };
    let (start, cookie) = start_deployed_activation(
        tls,
        browser,
        draft,
        &target,
        &issuer.client_secret,
        ExpectedRevision::Empty,
    )
    .await;
    verify_callback(tls, issuer, login, &start.authorization_url, &cookie).await;
    let key = Uuid::now_v7().to_string();
    let installed = confirm(tls, browser, &start.attempt, ("If-None-Match", "*"), &key).await;
    let active = connection(&installed, draft.organization_id, ConnectionStatus::Active);
    assert_eq!(active.target, target);
    (start, key, active)
}

async fn start_deployed_activation(
    tls: &TlsFixture,
    browser: &Browser,
    draft: &DraftResource,
    target: &ConnectionTarget,
    client_secret: &str,
    expected_revision: ExpectedRevision,
) -> (ActivationStarted, Zeroizing<String>) {
    let candidate = ActivationCandidate {
        draft_generation: draft.id,
        space_id: target.space_id.clone(),
        credentials: DraftLoginCredentials {
            client_id: SecretVec::new(target.client_id.as_bytes().to_vec()),
            client_secret: SecretVec::new(client_secret.as_bytes().to_vec()),
        },
    }
    .to_json()
    .unwrap();
    let org = draft.organization_id;
    let path = format!("/api/v1/orgs/{org}/auth-connection/activations");
    let etag: String;
    let condition = match expected_revision {
        ExpectedRevision::Empty => ("If-None-Match", "*"),
        ExpectedRevision::Current(revision) => {
            etag = format!("\"{revision}\"");
            ("If-Match", etag.as_str())
        }
    };
    let reply =
        send(tls, browser, "POST", &path, &start_headers(condition), candidate.as_bytes()).await;
    assert_eq!(reply.status, 201);
    let start = ActivationStarted::from_http_json(
        &reply.body,
        &ActivationContext {
            organization_id: org,
            draft_generation: draft.id,
            expected_revision,
            target: target.clone(),
        },
        reply.header("etag"),
        reply.header("cache-control"),
        reply.header("pragma"),
    )
    .unwrap();
    let cookie = Zeroizing::new(
        reply
            .header("set-cookie")
            .expect("Scoplen callback cookie")
            .split(';')
            .next()
            .unwrap()
            .to_owned(),
    );
    (start, cookie)
}

async fn replace_deployed_connection(
    tls: &TlsFixture,
    fixture: &DeployedIssuer,
    login: &LoginFixture,
    browser: &Browser,
    draft: &DraftResource,
    previous: &ConnectionResource,
    linked: &LinkedMember,
) -> ConnectionResource {
    let org = previous.organization_id;
    let replacement = fixture.target();
    assert_ne!(replacement, previous.target);
    let new_draft;
    let draft = if replacement.issuer == draft.issuer {
        draft
    } else {
        let path = format!("/api/v1/orgs/{org}/auth-connection-draft");
        let cancelled = send(
            tls,
            browser,
            "DELETE",
            &path,
            &[
                ("Origin", ORIGIN),
                ("If-Match", &draft.etag()),
                ("Idempotency-Key", &Uuid::now_v7().to_string()),
            ],
            &[],
        )
        .await;
        assert_eq!(cancelled.status, 204);
        new_draft = save_draft(tls, browser, org, &replacement.issuer).await;
        &new_draft
    };
    let (start, cookie) = start_deployed_activation(
        tls,
        browser,
        draft,
        &replacement,
        &fixture.client_secret,
        ExpectedRevision::Current(previous.id),
    )
    .await;
    verify_callback(tls, fixture, login, &start.authorization_url, &cookie).await;
    let path = format!("/api/v1/orgs/{org}/auth-connection");
    let current = send(tls, browser, "GET", &path, &[], &[]).await;
    assert_eq!(&connection(&current, org, ConnectionStatus::Active), previous);
    assert_eq!(
        read_member_link(tls, &linked.browser, linked.membership).await.as_ref(),
        Some(&linked.link)
    );
    let etag = previous.etag();
    let installed =
        confirm(tls, browser, &start.attempt, ("If-Match", &etag), &Uuid::now_v7().to_string())
            .await;
    let active = connection(&installed, org, ConnectionStatus::Active);
    assert_ne!(active.id, previous.id);
    assert_eq!(active.target, replacement);
    active
}

async fn suspend_after_outage(
    f: &Fixture,
    tls: &TlsFixture,
    fixture: &IssuerFixture,
    owner: &Actor,
    browser: &Browser,
    active: &ConnectionResource,
    native: Uuid,
) {
    let org = active.organization_id;
    let family = scope::current_session(f, browser).await.unwrap().family_id;
    let other_family = login(f, &owner.registration).await;
    let path = format!("/api/v1/orgs/{org}/auth-connection");
    let suspension = format!("{path}/suspend");
    let key = Uuid::now_v7().to_string();
    let tag = active.etag();
    let headers =
        [("Origin", ORIGIN), ("If-Match", tag.as_str()), ("Idempotency-Key", key.as_str())];
    let audits = f.count("SELECT count(*) FROM audit_events").await;
    let receipts = f.count("SELECT count(*) FROM organization_auth_connection_receipts").await;
    let outage = fixture.interrupt_issuer().await;
    if fixture.primary.issuer != fixture.replacement.issuer {
        fixture.primary.wait_for_issuer(true).await;
    }
    let reply = send(tls, browser, "POST", &suspension, &headers, &[]).await;
    let suspended = connection(&reply, org, ConnectionStatus::Suspended);
    assert_ne!(suspended.id, active.id);
    assert_eq!(suspended.target, active.target);
    let recovery = send(tls, browser, "POST", &suspension, &headers, &[]).await;
    assert_eq!(connection(&recovery, org, ConnectionStatus::Suspended), suspended);
    assert_eq!(recovery.body, reply.body);
    send(tls, &other_family, "POST", &suspension, &headers, &[]).await.problem(
        409,
        "organization.conflict",
        false,
    );
    let current = send(tls, &other_family, "GET", &path, &[], &[]).await;
    assert_eq!(connection(&current, org, ConnectionStatus::Suspended), suspended);
    assert_eq!(f.count("SELECT count(*) FROM audit_events").await, audits + 1);
    assert_eq!(
        f.count("SELECT count(*) FROM organization_auth_connection_receipts").await,
        receipts + 1
    );
    assert_eq!(f.count("SELECT count(*) FROM organization_auth_connections WHERE status='suspended' AND credential IS NULL AND provider IS NULL AND trust_fingerprint IS NULL").await, 1);
    let audit_page =
        send(tls, browser, "GET", &format!("/api/v1/orgs/{org}/audit-events"), &[], &[]).await;
    assert_suspension_event(
        &audit_page,
        org,
        owner.registration.payload.account_id,
        Uuid::from_bytes(family),
        &[
            &fixture.primary.issuer,
            &fixture.primary.client_id,
            &fixture.primary.client_secret,
            &fixture.primary.space_id,
            &fixture.replacement.issuer,
            &fixture.replacement.client_id,
            &fixture.replacement.client_secret,
            &fixture.replacement.space_id,
            &fixture.replacement.sqlite.owner.email,
            &fixture.replacement.sqlite.member.email,
            &fixture.replacement.postgres.owner.email,
            &fixture.replacement.postgres.member.email,
        ],
    );
    let fresh_browser = login(f, &owner.registration).await;
    assert_native_identity_boundary(tls, owner, &fresh_browser, org, native).await;
    fixture.replacement.wait_for_issuer(false).await;
    drop(outage);
    fixture.replacement.wait_for_issuer(true).await;
}

async fn test_draft_login(
    f: &Fixture,
    tls: &TlsFixture,
    fixture: &DeployedIssuer,
    login_fixture: &LoginFixture,
    owner: &Actor,
    browser: &Browser,
    draft: &DraftResource,
) {
    let org = draft.organization_id;
    let team_revision = f.revision(org).await;
    let audits_before = f.count("SELECT count(*) FROM audit_events").await;
    let path = format!("/api/v1/orgs/{org}/auth-connection-draft/test-login");
    let credentials = DraftLoginCredentials {
        client_id: SecretVec::new(fixture.client_id.as_bytes().to_vec()),
        client_secret: SecretVec::new(fixture.client_secret.as_bytes().to_vec()),
    }
    .to_json()
    .unwrap();
    let reply = send(
        tls,
        browser,
        "POST",
        &path,
        &start_headers(("If-Match", &draft.etag())),
        credentials.as_bytes(),
    )
    .await;
    assert_eq!(reply.status, 201);
    let started = DraftLoginStarted::from_http_json(
        &reply.body,
        (org, draft.id),
        &draft.issuer,
        reply.header("cache-control"),
        reply.header("pragma"),
    )
    .unwrap();
    let cookie = reply.header("set-cookie").expect("draft test cookie");
    assert!(cookie.starts_with("__Host-spl-auth-test="));
    verify_callback(
        tls,
        fixture,
        login_fixture,
        &started.authorization_url,
        cookie.split(';').next().unwrap(),
    )
    .await;

    let status_path = format!("{path}/{}", started.attempt.id);
    let other = login(f, &owner.registration).await;
    send(tls, &other, "GET", &status_path, &[], &[]).await.problem(
        404,
        "organization.not_found",
        false,
    );
    let verified = send(tls, browser, "GET", &status_path, &[], &[]).await;
    assert_eq!(verified.status, 200);
    let attempt = DraftLoginAttempt::from_http_json(
        &verified.body,
        (org, draft.id, started.attempt.id),
        verified.header("cache-control"),
        verified.header("pragma"),
    )
    .unwrap();
    assert_eq!(attempt.status, DraftLoginStatus::Verified);
    assert_eq!(f.count("SELECT count(*) FROM audit_events").await, audits_before + 2);
    assert_eq!(f.count("SELECT count(*) FROM organization_auth_links").await, 0);
    let current =
        send(tls, browser, "GET", &format!("/api/v1/orgs/{org}/auth-connection"), &[], &[]).await;
    current.problem(404, "organization.not_found", false);
    assert_eq!(f.revision(org).await, team_revision);
}

async fn invite_linked_member(f: &Fixture, owner: &Actor, org: Uuid) -> Actor {
    let member = deployed_actor(f, "deployed-issuer-member").await;
    let (invitation, password, _, _) = issue(f, owner, &member, org, vec![TeamRole::Member]).await;
    let accept = format!("/api/v1/orgs/{org}/invitations/{}/accept", invitation.id);
    let body = TeamInvitationAcceptRequest { password }.to_json().unwrap();
    let key = Uuid::now_v7().to_string();
    assert_eq!(
        call(f, &member, "POST", &accept, body.as_bytes(), &[("Idempotency-Key", &key)])
            .await
            .status,
        200
    );
    member
}

struct LinkedMember {
    browser: Browser,
    membership: LinkMembership,
    link: MemberLink,
}

async fn link_member(
    f: &Fixture,
    tls: &TlsFixture,
    fixture: &DeployedIssuer,
    login_fixture: &LoginFixture,
    member: &Actor,
    org: Uuid,
) -> LinkedMember {
    let membership = LinkMembership {
        organization_id: org,
        membership_id: current_team(f, member, org).await.membership.id,
    };
    let original = login(f, &member.registration).await;
    let other_family = login(f, &member.registration).await;
    let (start, cookie) = start_link(tls, &original, membership).await;
    verify_callback(tls, fixture, login_fixture, &start.authorization_url, &cookie).await;
    assert_eq!(f.count("SELECT count(*) FROM organization_auth_links").await, 0);
    let key = Uuid::now_v7().to_string();
    confirm_link(tls, &other_family, &start.attempt, &key).await.problem(
        404,
        "organization.not_found",
        false,
    );
    let confirmed = confirm_link(tls, &original, &start.attempt, &key).await;
    assert_eq!(confirmed.status, 201);
    let link =
        MemberLink::from_http_json(&confirmed.body, membership, metadata(&confirmed)).unwrap();
    assert_eq!(read_member_link(tls, &original, membership).await.as_ref(), Some(&link));
    LinkedMember { browser: original, membership, link }
}

async fn verify_device_proof(
    tls: &TlsFixture,
    issuer: &DeployedIssuer,
    login: &LoginFixture,
    browser: &Browser,
    link: &MemberLink,
    device: Uuid,
) {
    let (started, cookie) = start_device_proof(tls, browser, link, device).await;
    verify_callback(tls, issuer, login, &started.authorization_url, &cookie).await;
    let verified = read_device_proof(tls, browser, &started.proof).await;
    assert_eq!(verified.attempt.status, DraftLoginStatus::Verified);
}

async fn start_device_proof(
    tls: &TlsFixture,
    browser: &Browser,
    link: &MemberLink,
    device: Uuid,
) -> (DeviceProofStarted, Zeroizing<String>) {
    let membership = link.membership;
    let organization = membership.organization_id;
    let reply =
        send(tls, browser, "GET", &format!("/api/v1/orgs/{organization}/auth-link"), &[], &[])
            .await;
    let connection = SelfLinkStatus::from_http_json(&reply.body, membership, metadata(&reply))
        .unwrap()
        .connection
        .unwrap();
    let root = format!("/api/v1/orgs/{organization}/auth-proof/attempts");
    let reply = send(
        tls,
        browser,
        "POST",
        &root,
        &start_headers(("If-Match", &connection.etag())),
        json!({"device_id": device}).to_string().as_bytes(),
    )
    .await;
    assert_eq!(reply.status, 201);
    let started = DeviceProofStarted::from_http_json(
        &reply.body,
        membership,
        device,
        link.id,
        &connection,
        metadata(&reply),
    )
    .unwrap();
    let cookie = Zeroizing::new(
        reply.header("set-cookie").expect("device proof cookie").split(';').next().unwrap().into(),
    );
    (started, cookie)
}

fn device_proof_path(proof: &DeviceProofAttempt) -> String {
    format!(
        "/api/v1/orgs/{}/auth-proof/attempts/{}",
        proof.attempt.membership.organization_id, proof.attempt.id
    )
}

async fn read_device_proof(
    tls: &TlsFixture,
    browser: &Browser,
    proof: &DeviceProofAttempt,
) -> DeviceProofAttempt {
    let reply = send(tls, browser, "GET", &device_proof_path(proof), &[], &[]).await;
    assert_eq!(reply.status, 200);
    DeviceProofAttempt::from_http_json(&reply.body, proof, metadata(&reply)).unwrap()
}

async fn read_member_link(
    tls: &TlsFixture,
    browser: &Browser,
    membership: LinkMembership,
) -> Option<MemberLink> {
    let root = format!("/api/v1/orgs/{}/auth-link", membership.organization_id);
    let status = send(tls, browser, "GET", &root, &[], &[]).await;
    assert_eq!(status.status, 200);
    SelfLinkStatus::from_http_json(&status.body, membership, metadata(&status)).unwrap().status.link
}

async fn unlink_member(tls: &TlsFixture, linked: &LinkedMember) {
    let root = format!("/api/v1/orgs/{}/auth-link", linked.membership.organization_id);
    let removed = send(
        tls,
        &linked.browser,
        "DELETE",
        &root,
        &[("Origin", ORIGIN), ("If-Match", &linked.link.etag())],
        &[],
    )
    .await;
    assert_eq!(removed.status, 204);
    assert!(read_member_link(tls, &linked.browser, linked.membership).await.is_none());
}

#[tokio::test]
#[ignore = "requires a disposable independently deployed HTTPS issuer and registered confidential application"]
async fn sqlite_deployed_issuer_native_boundary() {
    let fixture = IssuerFixture::load();
    let directory = directory();
    let store = SqliteStore::open(&directory.join("store.sqlite")).await.expect("owned SQLite");
    let f = deployed_fixture(AuthBackend::Sqlite(Arc::new(store)), directory).await;
    activation(&f, &fixture, &fixture.primary.sqlite, &fixture.replacement.sqlite).await;
    f.close().await;
}

#[cfg(feature = "postgres-integration")]
#[tokio::test]
#[ignore = "requires a disposable independently deployed HTTPS issuer and registered confidential application"]
async fn postgres_deployed_issuer_native_boundary() {
    let fixture = IssuerFixture::load();
    let (store, admin, schema, _) = crate::account_entry::tests::postgres_fixture().await;
    let f = deployed_fixture(AuthBackend::Postgres(Arc::new(store)), directory()).await;
    activation(&f, &fixture, &fixture.primary.postgres, &fixture.replacement.postgres).await;
    f.close().await;
    crate::account_entry::tests::postgres_cleanup(admin, schema).await;
}

#[cfg(feature = "postgres-integration")]
#[tokio::test]
#[ignore = "requires a disposable independently deployed HTTPS issuer and registered confidential application"]
async fn postgres_deployed_issuer_recovers_unconfirmed_activation() {
    use super::confirm_recovery::{assert_unconfirmed, lose_commit_ack_at_write};
    use crate::test_lost_commit::LostCommitProxy;

    let fixture = IssuerFixture::load();
    let issuer = &fixture.replacement;
    let (store, admin, schema, mut database) =
        crate::account_entry::tests::postgres_fixture().await;
    let application = format!("deployed_activation_{}", Uuid::new_v4().simple());
    database.query_pairs_mut().append_pair("application_name", &application);
    let proxy = LostCommitProxy::start(database.as_str()).await;
    let proxied = scoplen_store::PostgresStore::connect(&proxy.database_url).await.unwrap();
    let f = deployed_fixture(AuthBackend::Postgres(Arc::new(proxied)), directory()).await;
    let tls = TlsFixture::start_with_enterprise_identity(
        &f,
        EnterpriseIdentitySettings { trusted_issuers: vec![issuer.trust()], ..Default::default() },
    )
    .await;
    let owner = deployed_actor(&f, "deployed-issuer-unconfirmed").await;
    let org = create_team(&f, &owner).await.id;
    let native = create_team(&f, &owner).await.id;
    let original = login(&f, &owner.registration).await;
    let other = login(&f, &owner.registration).await;
    let draft = save_draft(&tls, &original, org, &issuer.issuer).await;
    let target = issuer.target();
    let (start, cookie) = start_deployed_activation(
        &tls,
        &original,
        &draft,
        &target,
        &issuer.client_secret,
        ExpectedRevision::Empty,
    )
    .await;
    verify_callback(&tls, issuer, &issuer.postgres.owner, &start.authorization_url, &cookie).await;

    let condition = ("If-None-Match", "*");
    let key = Uuid::now_v7().to_string();
    let audit = f.count("SELECT count(*) FROM audit_events").await;
    let unconfirmed = lose_commit_ack_at_write(
        store.pool(),
        &application,
        &proxy,
        "LOCK TABLE organization_auth_connection_receipts IN SHARE MODE",
        "INSERT INTO organization_auth_connection_receipts ",
        confirm(&tls, &original, &start.attempt, condition, &key),
    )
    .await;
    assert_unconfirmed(&unconfirmed, &issuer.issuer, &issuer.client_secret);
    let root = format!("/api/v1/orgs/{org}/auth-connection");
    let committed = send(&tls, &other, "GET", &root, &[], &[]).await;
    let active = connection(&committed, org, ConnectionStatus::Active);
    assert_eq!(active.target, target);
    assert_eq!(f.count("SELECT count(*) FROM audit_events").await, audit + 1);

    let outage = fixture.interrupt_issuer().await;
    let suspended = send(
        &tls,
        &other,
        "POST",
        &format!("{root}/suspend"),
        &[
            ("Origin", ORIGIN),
            ("If-Match", &active.etag()),
            ("Idempotency-Key", &Uuid::now_v7().to_string()),
        ],
        &[],
    )
    .await;
    let suspended = connection(&suspended, org, ConnectionStatus::Suspended);
    confirm(&tls, &other, &start.attempt, condition, &key).await.problem(
        409,
        "organization.conflict",
        false,
    );
    let recovered = confirm(&tls, &original, &start.attempt, condition, &key).await;
    assert_eq!(connection(&recovered, org, ConnectionStatus::Active), active);
    assert_eq!(recovered.body, committed.body);
    let current = send(&tls, &original, "GET", &root, &[], &[]).await;
    assert_eq!(connection(&current, org, ConnectionStatus::Suspended), suspended);
    assert_eq!(f.count("SELECT count(*) FROM organization_auth_connection_receipts").await, 2);
    assert_eq!(f.count("SELECT count(*) FROM audit_events").await, audit + 2);
    let fresh = login(&f, &owner.registration).await;
    assert_native_identity_boundary(&tls, &owner, &fresh, org, native).await;
    issuer.wait_for_issuer(false).await;
    drop(outage);
    issuer.wait_for_issuer(true).await;

    drop(tls);
    f.close().await;
    store.pool().close().await;
    drop(proxy);
    crate::account_entry::tests::postgres_cleanup(admin, schema).await;
}
