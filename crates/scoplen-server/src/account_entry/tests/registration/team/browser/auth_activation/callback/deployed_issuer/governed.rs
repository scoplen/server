// SPDX-License-Identifier: AGPL-3.0-only
//! Real issuer acceptance for an optional team SSH policy.

use scoplen_api::{
    auth_device_proof::{DeviceProofAttempt, DeviceProofStarted},
    auth_governance::{GovernanceSetting, GovernanceStatus},
    certificate::CertificateIssuanceResponse,
};
use ssh_key::{Certificate, PrivateKey, private::Ed25519Keypair};

use super::super::member_link::device_proof::CertificateCase;
use super::*;
use crate::{
    TrustedServerPlaneSettings, account_entry::tests::registration::team::inventory::user_ca,
};

#[derive(Deserialize)]
struct GovernanceFixture {
    server_plane: String,
    api_key: String,
    ssh_image: String,
    directory_id: String,
    directory_token: String,
    sqlite: DeployedMember,
    #[cfg(feature = "postgres-integration")]
    postgres: DeployedMember,
}

#[derive(Deserialize)]
struct DeployedMember {
    login: LoginFixture,
    scim_user_id: String,
}

impl Drop for GovernanceFixture {
    fn drop(&mut self) {
        self.api_key.zeroize();
        self.directory_token.zeroize();
    }
}

impl GovernanceFixture {
    fn load() -> Self {
        let path = std::env::var_os("SCOPLEN_ACCEPTANCE_GOVERNANCE_FIXTURE")
            .expect("set the disposable governance fixture path");
        let bytes = Zeroizing::new(std::fs::read(path).expect("read the governance fixture"));
        serde_json::from_slice(&bytes).expect("parse the governance fixture")
    }
}

async fn link_device(
    tls: &TlsFixture,
    issuer: &IssuerFixture,
    login: &LoginFixture,
    browser: &Browser,
    membership: LinkMembership,
    device: Uuid,
) {
    let (start, cookie) = start_link(tls, browser, membership).await;
    verify_callback(tls, issuer, login, &start.authorization_url, &cookie).await;
    let confirmed = confirm_link(tls, browser, &start.attempt, &Uuid::now_v7().to_string()).await;
    assert_eq!(confirmed.status, 201);
    let link =
        MemberLink::from_http_json(&confirmed.body, membership, metadata(&confirmed)).unwrap();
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
    let cookie =
        reply.header("set-cookie").expect("device proof cookie").split(';').next().unwrap();
    verify_callback(tls, issuer, login, &started.authorization_url, cookie).await;
    let path = format!("{root}/{}", started.proof.attempt.id);
    let verified = send(tls, browser, "GET", &path, &[], &[]).await;
    assert_eq!(verified.status, 200);
    let verified =
        DeviceProofAttempt::from_http_json(&verified.body, &started.proof, metadata(&verified))
            .unwrap();
    assert_eq!(verified.attempt.status, DraftLoginStatus::Verified);
    assert!(verified.proof_expires_at.is_some());
}

async fn enable(
    tls: &TlsFixture,
    browser: &Browser,
    org: Uuid,
    revision: Uuid,
    governance: &GovernanceFixture,
) -> GovernanceSetting {
    let body = Zeroizing::new(
        json!({
            "connection_revision": revision, "api_key": governance.api_key.as_str(),
        })
        .to_string(),
    );
    let reply = send(
        tls,
        browser,
        "PUT",
        &format!("/api/v1/orgs/{org}/auth-governance"),
        &[("Origin", ORIGIN), ("Content-Type", "application/json"), ("If-None-Match", "*")],
        body.as_bytes(),
    )
    .await;
    assert_eq!(reply.status, 200);
    let setting = GovernanceSetting::from_http_json(
        &reply.body,
        org,
        reply.header("etag"),
        reply.header("cache-control"),
        reply.header("pragma"),
    )
    .unwrap();
    assert!(matches!(setting.status, GovernanceStatus::Enabled(_)));
    setting
}

async fn exercise(
    f: &Fixture,
    issuer: &IssuerFixture,
    governance: &GovernanceFixture,
    activation_login: &LoginFixture,
    member: &DeployedMember,
) {
    let tls = TlsFixture::start_with_enterprise_identity(
        f,
        EnterpriseIdentitySettings {
            trusted_issuers: vec![TrustedIssuerSettings {
                issuer: issuer.issuer.clone(),
                addresses: vec![issuer.allowed_address.clone()],
                ca_certificate: Some(issuer.ca_certificate.clone()),
            }],
            trusted_server_planes: vec![TrustedServerPlaneSettings {
                issuer: issuer.issuer.clone(),
                origin: governance.server_plane.clone(),
                addresses: vec![issuer.allowed_address.clone()],
                ca_certificate: Some(issuer.ca_certificate.clone()),
            }],
        },
    )
    .await;
    let owner = actor(f, "governed-deployed-owner").await;
    let org = create_team(f, &owner).await;
    let native = create_team(f, &owner).await.id;
    let browser = login(f, &owner.registration).await;
    let draft = save_draft(&tls, &browser, org.id, &issuer.issuer).await;
    let active = activate_connection(&tls, issuer, activation_login, &browser, &draft).await;
    let setting = enable(&tls, &browser, org.id, active.id, governance).await;
    let mut certificate = CertificateCase::setup(f, &owner, org.id, false).await;
    certificate.issue(&tls, &owner).await.problem(403, "policy.denied", false);
    let membership = LinkMembership { organization_id: org.id, membership_id: org.membership.id };
    link_device(
        &tls,
        issuer,
        &member.login,
        &browser,
        membership,
        owner.registration.payload.device_id,
    )
    .await;
    let receipt = user_ca::issued(&certificate.issue(&tls, &owner).await);
    user_ca::verify(&receipt, &certificate.request, &certificate.ca, &owner, org.id, 1);
    assert_eq!(user_ca::issued(&certificate.issue(&tls, &owner).await), receipt);
    assert_scoped_audit(f, org.id, setting.revision).await;

    deprovision(issuer, governance, member).await;
    certificate.issue(&tls, &owner).await.problem(403, "policy.denied", false);
    certificate.key = Uuid::now_v7();
    certificate.issue(&tls, &owner).await.problem(403, "policy.denied", false);
    assert_eq!(f.count("SELECT count(*) FROM organization_user_certificates").await, 1);

    assert_native_identity_boundary(&tls, &owner, &browser, org.id, native).await;
    let native_certificate = CertificateCase::setup(f, &owner, native, false).await;
    user_ca::issued(&native_certificate.issue(&tls, &owner).await);
    check_ssh(f, &governance.ssh_image, &certificate, &receipt).await;
}

async fn deprovision(
    issuer: &IssuerFixture,
    governance: &GovernanceFixture,
    member: &DeployedMember,
) {
    let client = issuer.browser_client();
    for id in [&governance.directory_id, &member.scim_user_id] {
        assert!(
            !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        );
    }
    let url = format!(
        "{}/scim/v2/{}/Users/{}",
        issuer.issuer, governance.directory_id, member.scim_user_id
    );
    let authentic =
        |request: reqwest::RequestBuilder| request.bearer_auth(&governance.directory_token);
    let current = authentic(client.get(&url)).send().await.unwrap();
    assert_eq!(current.status(), reqwest::StatusCode::OK);
    let version = current.headers().get(header::ETAG).expect("SCIM resource version").clone();
    let patch = authentic(client.patch(url))
        .header(header::IF_MATCH, version)
        .header(header::CONTENT_TYPE, "application/scim+json")
        .body(
            json!({
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [{"op": "replace", "path": "active", "value": false}],
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(patch.status(), reqwest::StatusCode::OK);
    let updated: serde_json::Value = serde_json::from_slice(&patch.bytes().await.unwrap()).unwrap();
    assert_eq!(updated["id"], member.scim_user_id);
    assert_eq!(updated["active"], false);
}

async fn check_ssh(
    f: &Fixture,
    image: &str,
    certificate: &CertificateCase,
    issued: &CertificateIssuanceResponse,
) {
    let directory = f.directory.join("governed-ssh");
    std::fs::create_dir(&directory).unwrap();
    let private = PrivateKey::from(Ed25519Keypair::from_seed(&[9; 32]));
    std::fs::write(
        directory.join("device-key"),
        private.to_openssh(ssh_key::LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();
    std::fs::write(directory.join("certificate.pub"), &issued.certificate).unwrap();
    std::fs::write(directory.join("ca.pub"), &certificate.ca.public_key).unwrap();
    let signed = Certificate::from_openssh(&issued.certificate).unwrap();
    std::fs::write(directory.join("principals"), signed.valid_principals().join("\n")).unwrap();
    let script =
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/governed-ssh-probe.sh"))
            .replace("\r\n", "\n");
    let image = image.to_owned();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new("docker")
            .args(["run", "--rm", "--network", "none", "--pull", "never", "--entrypoint", "sh"])
            .arg("--mount")
            .arg(format!("type=bind,source={},target=/fixture,readonly", directory.display()))
            .arg(image)
            .args(["-c", &script])
            .output()
    })
    .await
    .expect("join the OpenSSH acceptance process")
    .expect("run isolated OpenSSH acceptance");
    assert!(output.status.success(), "isolated OpenSSH acceptance failed with {}", output.status);
    assert!(std::str::from_utf8(&output.stdout).unwrap().contains("Verified SSH and SFTP"));
}

async fn assert_scoped_audit(f: &Fixture, org: Uuid, revision: Uuid) {
    let query = "SELECT event_bytes FROM audit_events WHERE organization_id=$1 ORDER BY sequence DESC LIMIT 1";
    let bytes: Vec<u8> = match &f.backend {
        AuthBackend::Sqlite(store) => sqlx::query_scalar(query)
            .bind(org.as_bytes().as_slice())
            .fetch_one(store.pool())
            .await
            .unwrap(),
        AuthBackend::Postgres(store) => sqlx::query_scalar(query)
            .bind(org.as_bytes().as_slice())
            .fetch_one(store.pool())
            .await
            .unwrap(),
    };
    let audit: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(audit["action"], "organization.certificate_issued");
    assert_eq!(audit["governance"]["revision"], revision.to_string());
    assert!(
        audit["governance"]["decisions"][0]["decision_id"]
            .as_str()
            .is_some_and(|id| !id.is_empty())
    );
}

#[tokio::test]
#[ignore = "requires a disposable Auth deployment and a bounded server-plane key"]
async fn sqlite_deployed_issuer_governs_team_certificates() {
    let issuer = IssuerFixture::load();
    let governance = GovernanceFixture::load();
    let directory = directory();
    let store = SqliteStore::open(&directory.join("store.sqlite")).await.expect("owned SQLite");
    let f = Fixture::start(AuthBackend::Sqlite(Arc::new(store)), directory).await;
    exercise(&f, &issuer, &governance, &issuer.sqlite_member_login, &governance.sqlite).await;
    f.close().await;
}

#[cfg(feature = "postgres-integration")]
#[tokio::test]
#[ignore = "requires a disposable Auth deployment and a bounded server-plane key"]
async fn postgres_deployed_issuer_governs_team_certificates() {
    let issuer = IssuerFixture::load();
    let governance = GovernanceFixture::load();
    let (store, admin, schema, _) = crate::account_entry::tests::postgres_fixture().await;
    let f = Fixture::start(AuthBackend::Postgres(Arc::new(store)), directory()).await;
    exercise(&f, &issuer, &governance, &issuer.postgres_member_login, &governance.postgres).await;
    f.close().await;
    crate::account_entry::tests::postgres_cleanup(admin, schema).await;
}
