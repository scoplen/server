// SPDX-License-Identifier: AGPL-3.0-only

use scoplen_api::{
    auth_device_proof::{DeviceProofAttempt, DeviceProofStarted, ProofDevicePage},
    member_link::LinkConnection,
    organization::OrganizationListQuery,
};

use super::*;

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
        let redirect = provider
            .navigate(std::str::from_utf8(started.authorization_url.as_bytes()).unwrap())
            .await;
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
    assert!(!public.contains("opaque-human") && !public.contains("fixture-access"));
    let verified =
        DeviceProofAttempt::from_http_json(&verified.body, &started.proof, metadata(&verified))
            .unwrap();
    assert_eq!(verified.attempt.status, DraftLoginStatus::Verified);
    assert!(verified.proof_expires_at.is_some());
    assert_eq!(f.count("SELECT count(*) FROM organization_auth_device_proofs").await, 1);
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
    assert_eq!(current_team(f, &owner, org.id).await.membership.id, membership.membership_id);
    provider.close().await;
}

browser_tests!(
    sqlite_linked_device_proof_https_survives_only_current_link,
    postgres_linked_device_proof_https_survives_only_current_link,
    device_proof_lifecycle
);
