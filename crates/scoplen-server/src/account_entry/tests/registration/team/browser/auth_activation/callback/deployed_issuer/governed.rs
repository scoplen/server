// SPDX-License-Identifier: AGPL-3.0-only
//! Real issuer acceptance for an optional team SSH policy.

use scoplen_api::{
    auth_device_proof::{DeviceProofAttempt, DeviceProofStarted},
    auth_governance::{GovernanceSetting, GovernanceStatus},
    certificate::CertificateIssuanceResponse,
    sync::SyncVaultKeysResponse,
};
use ssh_key::{Certificate, PrivateKey, private::Ed25519Keypair};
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

async fn exercise(
    f: &Fixture,
    issuer: &IssuerFixture,
    governance: &GovernanceFixture,
    members: [&DeployedMember; 2],
) {
    assert_ne!(governance.primary.space_id, governance.secondary.space_id);
    let mut relay = DecisionRelay::start(&governance.server_plane).await;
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
                origin: relay.origin.clone(),
                addresses: vec![issuer.allowed_address.clone()],
                ca_certificate: Some(issuer.ca_certificate.clone()),
            }],
        },
    )
    .await;
    let owner = actor(f, "governed-deployed-owner").await;
    let native = create_team(f, &owner).await.id;
    let browser = login(f, &owner.registration).await;
    let secondary_owner = actor(f, "governed-deployed-secondary-owner").await;
    let secondary_browser = login(f, &secondary_owner.registration).await;
    let [primary_member, secondary_member] = members;
    let (mut primary, receipt) =
        governed_team(f, &tls, issuer, &owner, &browser, &governance.primary, primary_member, None)
            .await;
    let (mut secondary, second_receipt) = governed_team(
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
    let cedar_deny = user_ca::add_policy(
        f,
        &secondary_owner,
        secondary.org,
        "forbid(principal, action == Action::\"connect\", resource);",
    )
    .await;
    secondary.issue(&tls, &secondary_owner).await.problem(403, "policy.denied", false);
    let policy_path = format!("/api/v1/orgs/{}/policies/{}", secondary.org, cedar_deny.id);
    assert_eq!(
        call(f, &secondary_owner, "DELETE", &policy_path, &[], &[("If-Match", &cedar_deny.etag)])
            .await
            .status,
        204
    );
    assert_eq!(user_ca::issued(&secondary.issue(&tls, &secondary_owner).await), second_receipt);

    check_ssh(f, &governance.ssh_image, &primary, &receipt, async {
        deprovision(issuer, &governance.primary, primary_member).await;
        primary.issue(&tls, &owner).await.problem(403, "policy.denied", false);
        assert_eq!(user_ca::issued(&secondary.issue(&tls, &secondary_owner).await), second_receipt);
    })
    .await;
    primary.key = Uuid::now_v7();
    primary.issue(&tls, &owner).await.problem(403, "policy.denied", false);
    secondary.key = Uuid::now_v7();
    user_ca::issued(&secondary.issue(&tls, &secondary_owner).await);
    assert_eq!(f.count("SELECT count(*) FROM organization_user_certificates").await, 3);
    assert_native_identity_boundary(&tls, &owner, &browser, primary.org, native).await;

    relay.stop().await;
    secondary.issue(&tls, &secondary_owner).await.problem(
        503,
        "organization.storage_unavailable",
        true,
    );
    secondary.key = Uuid::now_v7();
    secondary.issue(&tls, &secondary_owner).await.problem(
        503,
        "organization.storage_unavailable",
        true,
    );
    let native_certificate = CertificateCase::setup(f, &owner, native, false).await;
    user_ca::issued(&native_certificate.issue(&tls, &owner).await);
    assert_eq!(f.count("SELECT count(*) FROM organization_user_certificates").await, 4);
    let personal = owner.registration.payload.personal_vault_id;
    let keys = tls.get(&owner, &format!("/sync/v1/vaults/{personal}/keys")).await;
    assert_eq!(keys.status, 200);
    keys.private();
    assert_eq!(SyncVaultKeysResponse::from_cbor(&keys.body).unwrap().keys.len(), 1);
}

#[allow(clippy::too_many_arguments)]
async fn governed_team(
    f: &Fixture,
    tls: &TlsFixture,
    issuer: &IssuerFixture,
    owner: &Actor,
    browser: &Browser,
    scope: &GovernanceSpace,
    member: &DeployedMember,
    wrong_key: Option<&str>,
) -> (CertificateCase, CertificateIssuanceResponse) {
    let org = create_team(f, owner).await;
    let draft = save_draft(tls, browser, org.id, &issuer.issuer).await;
    let active = activate_connection(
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
    issuer: &IssuerFixture,
    governance: &GovernanceSpace,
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
    offboard: impl Future<Output = ()>,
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
    let f = Fixture::start(AuthBackend::Sqlite(Arc::new(store)), directory).await;
    exercise(&f, &issuer, &governance, [&governance.primary.sqlite, &governance.secondary.sqlite])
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
    let f = Fixture::start(AuthBackend::Postgres(Arc::new(store)), directory()).await;
    exercise(
        &f,
        &issuer,
        &governance,
        [&governance.primary.postgres, &governance.secondary.postgres],
    )
    .await;
    f.close().await;
    crate::account_entry::tests::postgres_cleanup(admin, schema).await;
}
