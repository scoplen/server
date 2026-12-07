// SPDX-License-Identifier: AGPL-3.0-only

use scoplen_api::{
    auth_device_proof::{DeviceProofAttempt, DeviceProofStarted, ProofDevicePage},
    certificate::{CertificateIssuanceRequest, CertificateTargets},
    inventory::InventoryType,
    member_link::LinkConnection,
    organization::OrganizationListQuery,
};

use super::*;
mod governance;
use crate::account_entry::tests::registration::{
    admission::admit_test_device,
    team::inventory::{create_asset, user_ca},
};

async fn issue(
    tls: &TlsFixture,
    key: &scoplen_crypto::P256SigningKey,
    token: &str,
    org: Uuid,
    operation: Uuid,
    request: &CertificateIssuanceRequest,
) -> Reply {
    tls.send(
        TlsFixture::signed(key, token, "POST", &format!("/api/v1/orgs/{org}/certificates"))
            .header("Content-Type", "application/json")
            .header("Idempotency-Key", operation.to_string())
            .body(Body::from(request.to_json().unwrap()))
            .unwrap(),
    )
    .await
}

pub(in super::super) struct CertificateCase {
    pub(in super::super) org: Uuid,
    pub(in super::super) key: Uuid,
    pub(in super::super) request: CertificateIssuanceRequest,
    pub(in super::super) subject: ssh_key::PrivateKey,
    pub(in super::super) ca: scoplen_api::user_ca::UserCaResource,
}

impl CertificateCase {
    pub(in super::super) async fn setup(
        f: &Fixture,
        owner: &Actor,
        org: Uuid,
        requires_sso: bool,
    ) -> Self {
        let ca = user_ca::provision(f, owner, org).await;
        let host = create_asset(
            f,
            owner,
            org,
            InventoryType::Host,
            serde_json::json!({"name":"SSH host","address":"ssh.example.test"}),
        )
        .await;
        if requires_sso {
            user_ca::add_policy(f, owner, org,
                r#"forbid(principal, action == Action::"connect", resource) when {
                    !(context has sso_age_seconds) || (context has sso_age_seconds && context.sso_age_seconds > 300)
                };"#).await;
        }
        let seed = scoplen_crypto::random_key().expect("fresh SSH subject key");
        let subject =
            ssh_key::PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(seed.as_bytes()));
        let public = subject.public_key().to_openssh().expect("SSH subject public key");
        Self {
            org,
            key: Uuid::now_v7(),
            request: CertificateIssuanceRequest::new(
                public,
                CertificateTargets::Hosts(vec![host.id]),
                "deploy",
                120,
            )
            .expect("certificate request"),
            subject,
            ca,
        }
    }

    pub(in super::super) async fn issue(&self, tls: &TlsFixture, actor: &Actor) -> Reply {
        self.issue_with_key(tls, actor, self.key).await
    }

    pub(in super::super) async fn issue_with_key(
        &self,
        tls: &TlsFixture,
        actor: &Actor,
        operation: Uuid,
    ) -> Reply {
        let submit = || {
            issue(
                tls,
                &actor.registration.device,
                &actor.token.access_token,
                self.org,
                operation,
                &self.request,
            )
        };
        let reply = submit().await;
        if reply.status != 429 {
            return reply;
        }
        // Only retry a documented no-change admission refusal, once, with the same operation.
        reply.problem(429, "auth.rate_limited", true);
        let wait: u64 = reply.header("retry-after").expect("retry delay").parse().expect("seconds");
        assert!((1..=300).contains(&wait));
        tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
        submit().await
    }
}

struct ProofRequest {
    membership: LinkMembership,
    device: Uuid,
    link: Uuid,
    connection: LinkConnection,
}

impl ProofRequest {
    fn root(&self) -> String {
        format!("/api/v1/orgs/{}/auth-proof", self.membership.organization_id)
    }

    async fn start(&self, tls: &TlsFixture, browser: &Browser, device: Uuid) -> Reply {
        send(
            tls,
            browser,
            "POST",
            &format!("{}/attempts", self.root()),
            &start_headers(("If-Match", &self.connection.etag())),
            format!(r#"{{"device_id":"{device}"}}"#).as_bytes(),
        )
        .await
    }

    async fn complete(
        &self,
        tls: &TlsFixture,
        browser: &Browser,
        other: &Browser,
        provider: &Provider,
    ) -> (DeviceProofStarted, String) {
        let reply = self.start(tls, browser, self.device).await;
        assert_eq!(reply.status, 201);
        let started = DeviceProofStarted::from_http_json(
            &reply.body,
            self.membership,
            self.device,
            self.link,
            &self.connection,
            metadata(&reply),
        )
        .unwrap();
        self.start(tls, browser, self.device).await.problem(409, "organization.conflict", false);
        let path = format!("{}/attempts/{}", self.root(), started.proof.attempt.id);
        send(tls, other, "GET", &path, &[], &[]).await.problem(
            404,
            "organization.not_found",
            false,
        );
        let cookie = reply.header("set-cookie").unwrap().split(';').next().unwrap();
        let name = cookie.split_once('=').unwrap().0;
        assert!(name.starts_with("__Host-spl-auth-proof-"));
        let authorization_url = std::str::from_utf8(started.authorization_url.as_bytes()).unwrap();
        let request = url::Url::parse(authorization_url).unwrap();
        let requested: Vec<_> = request
            .query_pairs()
            .filter(|(key, _)| key == "max_age")
            .map(|(_, value)| value)
            .collect();
        let sample = 1_700_000_000;
        let expected =
            scoplen_api::auth_device_proof::proof_expiry(sample, sample, sample).unwrap() - sample;
        assert_eq!(requested, [expected.to_string()]);
        let redirect = provider.navigate(authorization_url).await;
        let target = format!("{}?{}", redirect.path(), redirect.query().unwrap());
        check_callback(&visit(tls, &target, cookie).await, Some(name));
        check_callback(&visit(tls, &target, cookie).await, None);
        (started, path)
    }
}

#[allow(clippy::too_many_lines)]
async fn device_proof_lifecycle(f: &Fixture) {
    let provider = Provider::start(f.directory.join("device-proof-issuer"), ORIGIN).await;
    let tls = TlsFixture::start_with_enterprise_identity(f, provider.settings.clone()).await;
    let owner = actor(f, "device-proof-owner").await;
    let foreign = actor(f, "device-proof-foreign").await;
    let org = create_team(f, &owner).await;
    let membership = LinkMembership { organization_id: org.id, membership_id: org.membership.id };
    let browser = login(f, &owner.registration).await;
    let other = login(f, &owner.registration).await;
    install_provider(&tls, &browser, &provider, org.id).await;
    let device = owner.registration.payload.device_id;
    let stale = format!("\"{}\"", Uuid::now_v7());
    send(
        &tls,
        &browser,
        "POST",
        &format!("/api/v1/orgs/{}/auth-proof/attempts", org.id),
        &start_headers(("If-Match", &stale)),
        format!(r#"{{"device_id":"{device}"}}"#).as_bytes(),
    )
    .await
    .problem(409, "organization.conflict", false);
    let connection = {
        let reply =
            send(&tls, &browser, "GET", &format!("/api/v1/orgs/{}/auth-link", org.id), &[], &[])
                .await;
        SelfLinkStatus::from_http_json(&reply.body, membership, metadata(&reply))
            .unwrap()
            .connection
            .unwrap()
    };
    let start = begin_link(&tls, &browser, &provider, membership).await;
    let name = start.cookie.split_once('=').unwrap().0;
    check_callback(&visit(&tls, &start.target, &start.cookie).await, Some(name));
    let confirmed = confirm_link(&tls, &browser, &start.attempt, &Uuid::now_v7().to_string()).await;
    assert_eq!(confirmed.status, 201);
    let link =
        MemberLink::from_http_json(&confirmed.body, membership, metadata(&confirmed)).unwrap();
    let request = ProofRequest { membership, device, link: link.id, connection };
    let response =
        send(&tls, &browser, "GET", &format!("{}/devices?limit=1", request.root()), &[], &[]).await;
    assert_eq!(response.status, 200);
    let query = OrganizationListQuery { limit: 1, cursor: None };
    let page =
        ProofDevicePage::from_http_json(&response.body, membership, query, metadata(&response))
            .unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].id, request.device);
    assert!(page.next_cursor.is_none());
    request.start(&tls, &browser, foreign.registration.payload.device_id).await.problem(
        404,
        "organization.not_found",
        false,
    );
    let certificate = CertificateCase::setup(f, &owner, org.id, true).await;
    certificate.issue(&tls, &owner).await.problem(403, "policy.denied", false);
    let (second_device, second_key, second_token) =
        admit_test_device(f.address, &owner.registration).await;

    let (unverified, path) = request.complete(&tls, &browser, &other, &provider).await;
    let failed = send(&tls, &browser, "GET", &path, &[], &[]).await;
    let failed =
        DeviceProofAttempt::from_http_json(&failed.body, &unverified.proof, metadata(&failed))
            .unwrap();
    assert_eq!(failed.attempt.status, DraftLoginStatus::Failed);
    assert_eq!(f.count("SELECT count(*) FROM organization_auth_device_proofs").await, 0);

    provider.include_auth_time();
    let (started, path) = request.complete(&tls, &browser, &other, &provider).await;
    let verified = send(&tls, &browser, "GET", &path, &[], &[]).await;
    let public = std::str::from_utf8(&verified.body).unwrap();
    assert!(
        !public.contains(crate::oidc::provider_test::SUBJECT) && !public.contains("fixture-access")
    );
    let verified =
        DeviceProofAttempt::from_http_json(&verified.body, &started.proof, metadata(&verified))
            .unwrap();
    assert_eq!(verified.attempt.status, DraftLoginStatus::Verified);
    assert!(verified.proof_expires_at.is_some());
    assert_eq!(f.count("SELECT count(*) FROM organization_auth_device_proofs").await, 1);
    issue(&tls, &second_key, &second_token, org.id, Uuid::now_v7(), &certificate.request)
        .await
        .problem(403, "policy.denied", false);
    let issued = user_ca::issued(&certificate.issue(&tls, &owner).await);
    user_ca::verify(&issued, &certificate.request, &certificate.ca, &owner, org.id, 1);
    assert_eq!(user_ca::issued(&certificate.issue(&tls, &owner).await), issued);
    let second_request = ProofRequest { device: second_device, ..request };
    let (second_started, second_path) =
        second_request.complete(&tls, &browser, &other, &provider).await;
    let second_proof = send(&tls, &browser, "GET", &second_path, &[], &[]).await;
    let second_proof = DeviceProofAttempt::from_http_json(
        &second_proof.body,
        &second_started.proof,
        metadata(&second_proof),
    )
    .unwrap();
    assert_eq!(second_proof.attempt.status, DraftLoginStatus::Verified);
    assert_eq!(f.count("SELECT count(*) FROM organization_auth_device_proofs").await, 2);
    let second_operation = Uuid::now_v7();
    let second = user_ca::issued(
        &issue(&tls, &second_key, &second_token, org.id, second_operation, &certificate.request)
            .await,
    );
    second.validate_request_subject(&certificate.request).unwrap();
    let certificate_for_second = ssh_key::Certificate::from_openssh(&second.certificate).unwrap();
    certificate_for_second.verify_signature().unwrap();
    assert_eq!(
        certificate_for_second.signature_key(),
        ssh_key::PublicKey::from_openssh(&certificate.ca.public_key).unwrap().key_data()
    );
    assert_eq!(
        certificate_for_second.key_id(),
        format!(
            "spl:{}:{}:{second_device}:{}",
            org.id, owner.registration.payload.account_id, second.id
        )
    );
    let untrusted = TlsFixture::start(f).await;
    certificate.issue(&untrusted, &owner).await.problem(403, "policy.denied", false);
    f.execute("UPDATE organization_auth_device_proofs SET authenticated_at_ms=authenticated_at_ms-1000,expires_at_ms=expires_at_ms-1000").await;
    certificate.issue(&tls, &owner).await.problem(503, "organization.storage_unavailable", true);
    assert_eq!(
        f.count(
            "SELECT count(*) FROM organization_auth_device_attempts WHERE verifier IS NOT NULL"
        )
        .await,
        0
    );
    send(&tls, &browser, "DELETE", &path, &[("Origin", ORIGIN)], &[]).await.problem(
        409,
        "organization.conflict",
        false,
    );
    let withdrawn = send(
        &tls,
        &browser,
        "DELETE",
        &format!("/api/v1/orgs/{}/auth-link", org.id),
        &[("Origin", ORIGIN), ("If-Match", &link.etag())],
        &[],
    )
    .await;
    assert_eq!(withdrawn.status, 204);
    send(&tls, &browser, "GET", &path, &[], &[]).await.problem(
        404,
        "organization.not_found",
        false,
    );
    assert_eq!(f.count("SELECT count(*) FROM organization_auth_device_proofs").await, 0);
    certificate.issue(&tls, &owner).await.problem(403, "policy.denied", false);
    issue(&tls, &second_key, &second_token, org.id, second_operation, &certificate.request)
        .await
        .problem(403, "policy.denied", false);
    assert_eq!(f.count("SELECT count(*) FROM organization_user_certificates").await, 2);
    let native_org = create_team(f, &owner).await;
    let native = CertificateCase::setup(f, &owner, native_org.id, false).await;
    let issued = user_ca::issued(&native.issue(&untrusted, &owner).await);
    user_ca::verify(&issued, &native.request, &native.ca, &owner, native_org.id, 1);
    assert_eq!(current_team(f, &owner, org.id).await.membership.id, membership.membership_id);
    provider.close().await;
}

browser_tests!(
    sqlite_linked_device_proof_https_survives_only_current_link,
    postgres_linked_device_proof_https_survives_only_current_link,
    device_proof_lifecycle
);
