// SPDX-License-Identifier: AGPL-3.0-only
//! Real issuer acceptance for an optional team SSH policy.

mod bindings;
mod console;

use bindings::{BindingAdmin, BindingTarget, Change};
use scoplen_api::{
    auth_governance::{GovernanceSetting, GovernanceStatus},
    certificate::CertificateIssuanceResponse,
    sync::SyncVaultKeysResponse,
};
use ssh_key::Certificate;
use tokio::{
    net::{TcpListener, TcpStream},
    task::{JoinHandle, JoinSet},
};

use super::super::member_link::device_proof::CertificateCase;
use super::*;
use crate::{
    TrustedServerPlaneSettings, account_entry::tests::registration::team::inventory::user_ca,
};

#[derive(Deserialize)]
struct GovernanceFixture {
    server_plane: String,
    ssh_image: String,
    binding_admin: BindingAdmin,
    primary: GovernanceSpace,
    secondary: GovernanceSpace,
}

#[derive(Deserialize)]
struct GovernanceSpace {
    space_id: String,
    api_key: String,
    directory_id: String,
    directory_token: String,
    sqlite: DeployedMember,
    #[cfg(feature = "postgres-integration")]
    postgres: DeployedMember,
}

#[derive(Deserialize)]
struct DeployedMember {
    activation_login: LoginFixture,
    login: LoginFixture,
    scim_user_id: String,
}

impl Drop for GovernanceSpace {
    fn drop(&mut self) {
        self.api_key.zeroize();
        self.directory_token.zeroize();
    }
}

struct DecisionRelay {
    origin: String,
    task: JoinHandle<()>,
}

impl DecisionRelay {
    async fn start(upstream: &str) -> Self {
        let mut url = url::Url::parse(upstream).expect("valid HTTPS provider origin");
        assert_eq!(url.scheme(), "https");
        let host = url.host_str().unwrap().to_owned();
        assert_eq!(host, "localhost", "the disposable relay uses the same TLS name");
        let destination = (host, url.port_or_known_default().unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        url.set_port(Some(listener.local_addr().unwrap().port())).unwrap();
        let task = tokio::spawn(async move {
            let mut streams = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let (mut downstream, _) = accepted.unwrap();
                        let destination = destination.clone();
                        streams.spawn(async move {
                            if let Ok(mut upstream) = TcpStream::connect((&*destination.0, destination.1)).await {
                                let _ = tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await;
                            }
                        });
                    }
                    Some(result) = streams.join_next() => { result.unwrap(); }
                }
            }
        });
        Self { origin: url.origin().ascii_serialization(), task }
    }

    async fn stop(&mut self) {
        self.task.abort();
        assert!((&mut self.task).await.unwrap_err().is_cancelled());
    }
}

impl Drop for DecisionRelay {
    fn drop(&mut self) {
        self.task.abort();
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
    issuer: &DeployedIssuer,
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
    verify_device_proof(tls, issuer, login, browser, &link, device).await;
}

async fn enable(
    tls: &TlsFixture,
    browser: &Browser,
    org: Uuid,
    revision: Uuid,
    api_key: &str,
) -> Reply {
    let body = Zeroizing::new(
        json!({
            "connection_revision": revision, "api_key": api_key,
        })
        .to_string(),
    );
    send(
        tls,
        browser,
        "PUT",
        &format!("/api/v1/orgs/{org}/auth-governance"),
        &[("Origin", ORIGIN), ("Content-Type", "application/json"), ("If-None-Match", "*")],
        body.as_bytes(),
    )
    .await
}

fn enabled_setting(reply: &Reply, org: Uuid) -> GovernanceSetting {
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

async fn reject_unadmitted_decision_issuer(
    f: &Fixture,
    tls: &TlsFixture,
    issuer: &DeployedIssuer,
    issuer_owner: &LoginFixture,
    other_issuer_key: &str,
) {
    let owner = deployed_actor(f, "unadmitted-decision-issuer-owner").await;
    let org = create_team(f, &owner).await.id;
    let browser = login(f, &owner.registration).await;
    let draft = save_draft(tls, &browser, org, &issuer.issuer).await;
    let (_, _, active) =
        activate_connection(tls, issuer, issuer_owner, &browser, &draft, &issuer.space_id).await;

    enable(tls, &browser, org, active.id, other_issuer_key).await.problem(
        403,
        "policy.denied",
        false,
    );
    send(tls, &browser, "GET", &format!("/api/v1/orgs/{org}/auth-governance"), &[], &[])
        .await
        .problem(404, "organization.not_found", false);
}

async fn exercise(
    f: &Fixture,
    issuers: &IssuerFixture,
    governance: &GovernanceFixture,
    members: [&DeployedMember; 2],
    extra_binding: &BindingTarget,
    replacement_owner: &LoginFixture,
) {
    let issuer = &issuers.primary;
    assert_ne!(issuer.issuer, issuers.replacement.issuer);
    assert_ne!(governance.primary.space_id, governance.secondary.space_id);
    let mut binding_session =
        governance.binding_admin.sign_in(issuer, &governance.primary.space_id, extra_binding).await;
    let mut relay = DecisionRelay::start(&governance.server_plane).await;
    let tls = TlsFixture::start_with_enterprise_identity(
        f,
        EnterpriseIdentitySettings {
            trusted_issuers: vec![issuer.trust(), issuers.replacement.trust()],
            trusted_server_planes: vec![TrustedServerPlaneSettings {
                issuer: issuer.issuer.clone(),
                origin: relay.origin.clone(),
                addresses: vec![issuer.allowed_address.clone()],
                ca_certificate: Some(issuer.ca_certificate.clone()),
            }],
        },
    )
    .await;
    reject_unadmitted_decision_issuer(
        f,
        &tls,
        &issuers.replacement,
        replacement_owner,
        &governance.primary.api_key,
    )
    .await;
    let owner = deployed_actor(f, "governed-deployed-owner").await;
    let native = create_team(f, &owner).await.id;
    let browser = login(f, &owner.registration).await;
    let secondary_owner = deployed_actor(f, "governed-deployed-secondary-owner").await;
    let secondary_browser = login(f, &secondary_owner.registration).await;
    let [primary_member, secondary_member] = members;
    let (primary, receipt) =
        governed_team(f, &tls, issuer, &owner, &browser, &governance.primary, primary_member, None)
            .await;
    let (secondary, second_receipt) = governed_team(
        f,
        &tls,
        issuer,
        &secondary_owner,
        &secondary_browser,
        &governance.secondary,
        secondary_member,
        Some(&governance.primary.api_key),
    )
    .await;
    check_cedar_denial(f, &tls, &secondary_owner, &secondary, &second_receipt).await;

    let native_certificate = CertificateCase::setup(f, &owner, native, false).await;
    let native_receipt = user_ca::issued(&native_certificate.issue(&tls, &owner).await);
    let check_other_teams = async || {
        assert_available(&tls, &secondary_owner, &secondary, &second_receipt).await;
        assert_available(&tls, &owner, &native_certificate, &native_receipt).await;
    };
    binding_session.change(Change::Bind).await;
    assert_denied(f, &tls, &owner, &primary).await;
    check_other_teams().await;

    binding_session.change(Change::Revoke).await;
    check_other_teams().await;
    let restored = assert_available(&tls, &owner, &primary, &receipt).await;

    let before_offboarding = f.count("SELECT count(*) FROM organization_user_certificates").await;
    check_ssh(
        f,
        &governance.ssh_image,
        &primary,
        &restored,
        deprovision(issuer, &governance.primary, primary_member),
    )
    .await;
    assert_denied(f, &tls, &owner, &primary).await;
    check_other_teams().await;
    assert_eq!(
        f.count("SELECT count(*) FROM organization_user_certificates").await,
        before_offboarding + 2
    );
    assert_native_identity_boundary(&tls, &owner, &browser, primary.org, native).await;

    relay.stop().await;
    secondary.issue(&tls, &secondary_owner).await.problem(
        503,
        "organization.storage_unavailable",
        true,
    );
    secondary.issue_with_key(&tls, &secondary_owner, Uuid::now_v7()).await.problem(
        503,
        "organization.storage_unavailable",
        true,
    );
    assert_available(&tls, &owner, &native_certificate, &native_receipt).await;
    assert_eq!(
        f.count("SELECT count(*) FROM organization_user_certificates").await,
        before_offboarding + 3
    );
    let personal = owner.registration.payload.personal_vault_id;
    let keys = tls.get(&owner, &format!("/sync/v1/vaults/{personal}/keys")).await;
    assert_eq!(keys.status, 200);
    keys.private();
    assert_eq!(SyncVaultKeysResponse::from_cbor(&keys.body).unwrap().keys.len(), 1);
}

async fn check_cedar_denial(
    f: &Fixture,
    tls: &TlsFixture,
    owner: &Actor,
    certificate: &CertificateCase,
    receipt: &CertificateIssuanceResponse,
) {
    let policy = user_ca::add_policy(
        f,
        owner,
        certificate.org,
        "forbid(principal, action == Action::\"connect\", resource);",
    )
    .await;
    certificate.issue(tls, owner).await.problem(403, "policy.denied", false);
    let path = format!("/api/v1/orgs/{}/policies/{}", certificate.org, policy.id);
    assert_eq!(
        call(f, owner, "DELETE", &path, &[], &[("If-Match", &policy.etag)]).await.status,
        204
    );
    assert_eq!(&user_ca::issued(&certificate.issue(tls, owner).await), receipt);
}

async fn assert_denied(
    f: &Fixture,
    tls: &TlsFixture,
    owner: &Actor,
    certificate: &CertificateCase,
) {
    let certificates = f.count("SELECT count(*) FROM organization_user_certificates").await;
    certificate.issue(tls, owner).await.problem(403, "policy.denied", false);
    certificate.issue_with_key(tls, owner, Uuid::now_v7()).await.problem(
        403,
        "policy.denied",
        false,
    );
    assert_eq!(f.count("SELECT count(*) FROM organization_user_certificates").await, certificates);
}

async fn assert_available(
    tls: &TlsFixture,
    owner: &Actor,
    certificate: &CertificateCase,
    receipt: &CertificateIssuanceResponse,
) -> CertificateIssuanceResponse {
    assert_eq!(&user_ca::issued(&certificate.issue(tls, owner).await), receipt);
    let fresh = user_ca::issued(&certificate.issue_with_key(tls, owner, Uuid::now_v7()).await);
    assert_ne!(fresh.certificate, receipt.certificate);
    fresh
}

#[allow(clippy::too_many_arguments)]
async fn governed_team(
    f: &Fixture,
    tls: &TlsFixture,
    issuer: &DeployedIssuer,
    owner: &Actor,
    browser: &Browser,
    scope: &GovernanceSpace,
    member: &DeployedMember,
    wrong_key: Option<&str>,
) -> (CertificateCase, CertificateIssuanceResponse) {
    let org = create_team(f, owner).await;
    let draft = save_draft(tls, browser, org.id, &issuer.issuer).await;
    let (_, _, active) = activate_connection(
        tls,
        issuer,
        &member.activation_login,
        browser,
        &draft,
        &scope.space_id,
    )
    .await;
    if let Some(key) = wrong_key {
        enable(tls, browser, org.id, active.id, key).await.problem(403, "policy.denied", false);
    }
    let setting =
        enabled_setting(&enable(tls, browser, org.id, active.id, &scope.api_key).await, org.id);
    let certificate = CertificateCase::setup(f, owner, org.id, false).await;
    certificate.issue(tls, owner).await.problem(403, "policy.denied", false);
    let membership = LinkMembership { organization_id: org.id, membership_id: org.membership.id };
    link_device(
        tls,
        issuer,
        &member.login,
        browser,
        membership,
        owner.registration.payload.device_id,
    )
    .await;
    let receipt = user_ca::issued(&certificate.issue(tls, owner).await);
    user_ca::verify(&receipt, &certificate.request, &certificate.ca, owner, org.id, 1);
    assert_eq!(user_ca::issued(&certificate.issue(tls, owner).await), receipt);
    assert_scoped_audit(f, org.id, setting.revision).await;

    (certificate, receipt)
}

async fn deprovision(
    issuer: &DeployedIssuer,
    governance: &GovernanceSpace,
    member: &DeployedMember,
) {
    let client = issuer.https_client();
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
    offboard: impl Future<Output = ()>,
) {
    let directory = f.directory.join("governed-ssh");
    std::fs::create_dir(&directory).unwrap();
    let private = certificate.subject.to_openssh(ssh_key::LineEnding::LF).unwrap();
    crate::private_material::write_private(&directory.join("device-key"), private.trim_end())
        .unwrap();
    std::fs::write(directory.join("certificate.pub"), &issued.certificate).unwrap();
    std::fs::write(directory.join("ca.pub"), &certificate.ca.public_key).unwrap();
    let signed = Certificate::from_openssh(&issued.certificate).unwrap();
    std::fs::write(directory.join("principals"), signed.valid_principals().join("\n")).unwrap();
    let script =
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/governed-ssh-probe.sh"))
            .replace("\r\n", "\n");
    let image = image.to_owned();
    let mount = format!("type=bind,source={},target=/fixture", directory.display());
    let container = tokio::task::spawn_blocking(move || {
        std::process::Command::new("docker")
            .args(["run", "--rm", "--network", "none", "--pull", "never", "--entrypoint", "sh"])
            .arg("--mount")
            .arg(mount)
            .arg(image)
            .args(["-c", &script])
            .output()
    });
    let withdraw = async {
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            while !directory.join("connected").is_file() {
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("open the SSH session before offboarding");
        offboard.await;
        std::fs::write(directory.join("offboarded"), []).unwrap();
    };
    let (output, ()) = tokio::join!(container, withdraw);
    let output = output
        .expect("join the OpenSSH acceptance process")
        .expect("run isolated OpenSSH acceptance");
    assert!(output.status.success(), "isolated OpenSSH acceptance failed with {}", output.status);
    assert!(
        std::str::from_utf8(&output.stdout)
            .unwrap()
            .contains("Verified established SSH, new SSH and SFTP")
    );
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
    let f = deployed_fixture(AuthBackend::Sqlite(Arc::new(store)), directory).await;
    exercise(
        &f,
        &issuer,
        &governance,
        [&governance.primary.sqlite, &governance.secondary.sqlite],
        &governance.binding_admin.sqlite,
        &issuer.replacement.sqlite.owner,
    )
    .await;
    f.close().await;
}

#[cfg(feature = "postgres-integration")]
#[tokio::test]
#[ignore = "requires a disposable Auth deployment and a bounded server-plane key"]
async fn postgres_deployed_issuer_governs_team_certificates() {
    let issuer = IssuerFixture::load();
    let governance = GovernanceFixture::load();
    let (store, admin, schema, _) = crate::account_entry::tests::postgres_fixture().await;
    let f = deployed_fixture(AuthBackend::Postgres(Arc::new(store)), directory()).await;
    exercise(
        &f,
        &issuer,
        &governance,
        [&governance.primary.postgres, &governance.secondary.postgres],
        &governance.binding_admin.postgres,
        &issuer.replacement.postgres.owner,
    )
    .await;
    f.close().await;
    crate::account_entry::tests::postgres_cleanup(admin, schema).await;
}
