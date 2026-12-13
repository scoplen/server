// SPDX-License-Identifier: AGPL-3.0-only
//! Render the shipped Owner Console against a real local issuer and server plane.

use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

use super::*;

#[tokio::test]
#[ignore = "requires a built Console, Chromium, Playwright and a disposable real HTTPS Auth fixture"]
async fn sqlite_deployed_issuer_owner_console() {
    let assets = std::env::var_os("SCOPLEN_ACCEPTANCE_CONSOLE_ASSETS")
        .expect("set the production Console assets path");
    let issuers = IssuerFixture::load();
    let governance = GovernanceFixture::load();
    let issuer = &issuers.primary;
    let directory = directory();
    let store = SqliteStore::open(&directory.join("store.sqlite")).await.expect("owned SQLite");
    let f = deployed_fixture(AuthBackend::Sqlite(Arc::new(store)), directory).await;
    let tls = TlsFixture::start_with_console(
        &f,
        EnterpriseIdentitySettings {
            trusted_issuers: vec![issuer.trust()],
            trusted_server_planes: vec![TrustedServerPlaneSettings {
                issuer: issuer.issuer.clone(),
                origin: governance.server_plane.clone(),
                addresses: vec![issuer.allowed_address.clone()],
                ca_certificate: Some(issuer.ca_certificate.clone()),
            }],
        },
        Path::new(&assets),
    )
    .await;
    let owner = deployed_actor(&f, "governance-console-owner").await;
    let org = create_team(&f, &owner).await;
    let browser = login(&f, &owner.registration).await;
    let draft = save_draft(&tls, &browser, org.id, &issuer.issuer).await;
    let _ = activate_connection(
        &tls,
        issuer,
        &governance.primary.sqlite.activation_login,
        &browser,
        &draft,
        &governance.primary.space_id,
    )
    .await;
    let (port, pin) = tls.browser_endpoint();
    let handoff = Zeroizing::new(
        serde_json::to_vec(&json!({
            "port": port,
            "pin": pin,
            "username": owner.registration.payload.username,
            "password": "a test password for HTTP registration",
            "org": org.id,
            "apiKey": governance.primary.api_key,
        }))
        .expect("encode the private browser handoff"),
    );
    tokio::task::spawn_blocking(move || run_browser(&handoff)).await.unwrap();
    let current =
        send(&tls, &browser, "GET", &format!("/api/v1/orgs/{}/auth-connection", org.id), &[], &[])
            .await;
    connection(&current, org.id, ConnectionStatus::Suspended);
    let current =
        send(&tls, &browser, "GET", &format!("/api/v1/orgs/{}/auth-governance", org.id), &[], &[])
            .await;
    assert_eq!(current.status, 200);
    let setting = GovernanceSetting::from_http_json(
        &current.body,
        org.id,
        current.header("etag"),
        current.header("cache-control"),
        current.header("pragma"),
    )
    .expect("public governance readback");
    assert!(matches!(setting.status, GovernanceStatus::Disabled));
    drop(tls);
    f.close().await;
}

fn run_browser(handoff: &[u8]) {
    let script = std::env::var_os("SCOPLEN_ACCEPTANCE_OWNER_CONSOLE_SCRIPT").map_or_else(
        || {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../web/console/scripts/check-governance-console.mjs")
        },
        std::path::PathBuf::from,
    );
    assert!(script.is_absolute() && script.is_file(), "expected a trusted Owner Console script");
    let mut child = Command::new("node")
        .arg(script)
        .stdin(Stdio::piped())
        .spawn()
        .expect("start the isolated browser check");
    child.stdin.take().expect("browser stdin").write_all(handoff).expect("pass private fixture");
    assert!(child.wait().expect("wait for browser check").success());
}
