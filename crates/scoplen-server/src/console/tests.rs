// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use scoplen_crypto::{DpopProof, DpopTarget, DpopToken};
use scoplen_store::RelationalStore;
use serde_json::json;
use tokio::{io::AsyncWriteExt, net::TcpListener};

fn directory() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("scoplen-console-{}", uuid::Uuid::new_v4()))
}

async fn fixture(directory: &Path) {
    fixture_with_entry(directory, "<!doctype html><title>Console</title>").await;
}

async fn fixture_with_entry(directory: &Path, html: &str) {
    tokio::fs::create_dir_all(directory.join("assets")).await.expect("owned assets directory");
    let mut entries = Vec::new();
    for (path, content) in [
        ("index.html", html),
        ("assets/console-a.js", "export const consoleName = 'Scoplen';"),
        ("assets/password.wasm", "manifest-listed WebAssembly fixture"),
    ] {
        tokio::fs::write(directory.join(path), content).await.expect("asset fixture");
        entries.push(json!({ "path": path, "bytes": content.len(), "sha256": format!("{:x}", Sha256::digest(content)) }));
    }
    tokio::fs::write(
        directory.join("manifest.json"),
        serde_json::to_vec(&json!({ "version": 1, "assets": entries })).expect("manifest"),
    )
    .await
    .expect("manifest fixture");
}

async fn default_router(directory: &Path, api_enabled: bool) -> Router {
    let mut config = Config::default();
    config.console.assets_dir = directory.to_owned();
    router(&config, api_enabled).await.expect("Console configuration")
}

async fn get(router: Router, path: &str) -> String {
    get_with_headers(router, path, "").await
}

async fn get_with_headers(router: Router, path: &str, headers: &str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("owned listener");
    let address = listener.local_addr().expect("listener address");
    let server = tokio::spawn(async move {
        axum::serve(listener, router.into_make_service_with_connect_info::<std::net::SocketAddr>())
            .await
            .expect("HTTP server");
    });
    let mut stream = tokio::net::TcpStream::connect(address).await.expect("connect");
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{headers}Connection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .expect("send public HTTP request");
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).await.expect("read response");
    server.abort();
    let _ = server.await;
    String::from_utf8(bytes).expect("text fixture")
}

#[tokio::test]
async fn real_http_serves_only_manifest_paths_with_strict_headers() {
    let root = directory();
    fixture(&root).await;
    let router = default_router(&root, true).await;
    for path in ["/", "/operator", "/setup", "/join-team", "/bind-team"] {
        let response = get(router.clone(), path).await;
        assert!(response.starts_with("HTTP/1.1 200 OK"));
        for header in [
            "content-type: text/html; charset=utf-8",
            "cache-control: no-store",
            "referrer-policy: no-referrer",
            "x-content-type-options: nosniff",
            "frame-ancestors 'none'",
            "require-trusted-types-for 'script'",
            "trusted-types scoplen-browser-worker",
            "script-src 'self' 'wasm-unsafe-eval'",
            "worker-src 'self'",
        ] {
            assert!(response.contains(header), "{header}");
        }
        assert!(response.ends_with("<!doctype html><title>Console</title>"));
    }
    let js = get(router.clone(), "/assets/console-a.js").await;
    assert!(js.contains("content-type: text/javascript; charset=utf-8"));
    let wasm = get(router.clone(), "/assets/password.wasm").await;
    assert!(wasm.starts_with("HTTP/1.1 200 OK"));
    assert!(wasm.contains("content-type: application/wasm"));
    assert!(wasm.ends_with("manifest-listed WebAssembly fixture"));
    for path in [
        "/manifest.json",
        "/assets/not-listed.js",
        "/assets/not-listed.wasm",
        "/login",
        "/manage-team",
        "/assets/..%2Fmanifest.json",
        "/assets/%2E%2E%2Findex.html",
        "/assets/console-a.js/extra",
    ] {
        assert!(get(router.clone(), path).await.starts_with("HTTP/1.1 404 Not Found"), "{path}");
    }
    tokio::fs::write(root.join("index.html"), "changed after startup")
        .await
        .expect("mutate fixture");
    assert!(get(router, "/").await.ends_with("<!doctype html><title>Console</title>"));
    assert_eq!(load(&root).await.err(), Some("asset integrity mismatch"));
    tokio::fs::remove_dir_all(root).await.expect("remove owned assets");
}

#[tokio::test]
async fn disabled_console_serves_only_a_configured_hosted_team_frame() {
    let root = directory();
    let mut config: Config = toml::from_str(
        r#"
        [console]
        enabled = false
        [organizations]
        enabled = true
        [hosted_team]
        allocation_id = "this-team"
        [[hosted_team.services]]
        hosting_origin = "https://hosting.example.test"
        enabled = true
        generation = 1
        credential_digest = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        [[hosted_team.services]]
        hosting_origin = "https://disabled.example.test"
        enabled = false
        generation = 2
    "#,
    )
    .expect("managed configuration");
    config.console.assets_dir = root.clone();
    let headers = "Sec-Fetch-Dest: iframe\r\nSec-Fetch-Mode: navigate\r\nReferer: https://hosting.example.test/\r\n";
    fixture(&root).await;
    let legacy = router(&config, true).await.expect("legacy bundle");
    let unavailable = get_with_headers(legacy, "/bind-team", headers).await;
    assert!(unavailable.starts_with("HTTP/1.1 503 Service Unavailable"));
    assert!(!unavailable.contains("<title>Console</title>"));
    fixture_with_entry(&root, &format!("<!doctype html>{BINDING_MARKER}")).await;
    let panel = router(&config, true).await.expect("hosted binding");
    for path in ["/", "/operator", "/setup", "/join-team", "/bind-team?attempt=1", "/manage-team?x"]
    {
        assert!(get_with_headers(panel.clone(), path, headers).await.starts_with("HTTP/1.1 404"));
    }
    for denied in [
        String::new(),
        headers.replace("iframe", "document"),
        headers.replace("navigate", "cors"),
        headers.replace("hosting.", "unknown."),
        headers.replace("hosting.", "disabled."),
        headers.replace("test/", "test.evil/"),
        headers.replace("test/", "test/path"),
        format!("{headers}Referer: https://other.example.test/\r\n"),
        format!("{headers}Sec-Fetch-Dest: document\r\n"),
    ] {
        for path in ["/bind-team", "/manage-team"] {
            let response = get_with_headers(panel.clone(), path, &denied).await;
            assert!(response.starts_with("HTTP/1.1 404"));
            assert!(response.contains("cache-control: no-store"));
            assert!(!response.contains(BINDING_MARKER));
        }
    }
    for path in ["/bind-team", "/manage-team"] {
        let response = get_with_headers(panel.clone(), path, headers).await;
        assert!(response.starts_with("HTTP/1.1 200 OK"));
        assert!(response.contains(BINDING_MARKER));
        assert!(response.contains("frame-ancestors https://hosting.example.test;"));
        assert!(response.contains("trusted-types scoplen-browser-worker"));
        assert!(!response.contains("disabled.example.test"));
    }
    assert!(get(panel.clone(), "/assets/console-a.js").await.contains("frame-ancestors 'none'"));
    assert!(get(panel, "/assets/unlisted.js").await.starts_with("HTTP/1.1 404"));
    config.organizations.enabled = false;
    let no_teams = router(&config, true).await.expect("Teams disabled");
    config.organizations.enabled = true;
    config.server.public_host = "hosting.example.test".into();
    let own_origin = router(&config, true).await.expect("own origin");
    config.hosted_team = None;
    let personal = router(&config, true).await.expect("Personal");
    for disabled in [no_teams, own_origin, personal] {
        for path in [
            "/",
            "/operator",
            "/setup",
            "/join-team",
            "/bind-team",
            "/manage-team",
            "/assets/console-a.js",
        ] {
            assert!(
                get_with_headers(disabled.clone(), path, headers).await.starts_with("HTTP/1.1 404")
            );
        }
    }
    tokio::fs::remove_dir_all(root).await.expect("remove owned assets");
}

#[tokio::test]
async fn one_bounded_password_module_can_exceed_the_ordinary_asset_limit() {
    let root = directory();
    fixture(&root).await;
    let module = vec![b'w'; MAX_ASSET_BYTES + 1];
    tokio::fs::write(root.join("assets/password.wasm"), &module).await.expect("owned module");
    let mut manifest: serde_json::Value = serde_json::from_slice(
        &tokio::fs::read(root.join("manifest.json")).await.expect("manifest"),
    )
    .expect("JSON");
    manifest["assets"][2]["bytes"] = module.len().into();
    manifest["assets"][2]["sha256"] = format!("{:x}", Sha256::digest(&module)).into();
    tokio::fs::write(root.join("manifest.json"), serde_json::to_vec(&manifest).expect("JSON"))
        .await
        .expect("manifest");
    assert_eq!(
        load(&root).await.expect("one supported module")["assets/password.wasm"].content.len(),
        module.len()
    );
    let mut extra = manifest["assets"][2].clone();
    extra["path"] = "assets/second.wasm".into();
    manifest["assets"].as_array_mut().expect("assets").push(extra);
    tokio::fs::write(root.join("manifest.json"), serde_json::to_vec(&manifest).expect("JSON"))
        .await
        .expect("manifest");
    assert_eq!(load(&root).await.err(), Some("console contains multiple WebAssembly modules"));
    manifest["assets"].as_array_mut().expect("assets").pop();
    manifest["assets"][2]["bytes"] = (MAX_WASM_BYTES + 1).into();
    tokio::fs::write(root.join("manifest.json"), serde_json::to_vec(&manifest).expect("JSON"))
        .await
        .expect("manifest");
    assert_eq!(load(&root).await.err(), Some("invalid asset metadata"));
    manifest["assets"][2]["bytes"] = (MAX_ASSET_BYTES + 1).into();
    manifest["assets"][2]["path"] = "assets/ordinary.js".into();
    tokio::fs::write(root.join("manifest.json"), serde_json::to_vec(&manifest).expect("JSON"))
        .await
        .expect("manifest");
    assert_eq!(load(&root).await.err(), Some("invalid asset metadata"));
    tokio::fs::remove_dir_all(root).await.expect("remove owned module fixture");
}

#[tokio::test]
async fn missing_console_keeps_real_api_health_and_readiness_independent() {
    let root = directory();
    let mut config = crate::Config::default();
    config.server.data_dir = root.clone();
    let mut prepared =
        crate::prepare_roles(&config, &[crate::Role::Api]).await.expect("prepare real API");
    let store = prepared.store.take().expect("SQLite store");
    let api = crate::runtime::api_router(
        crate::runtime::ListenerDatabase::Sqlite(Arc::new(store.clone())),
        Arc::new(prepared.object_storage.take().expect("object storage")),
        Arc::new(prepared.key_management.take().expect("KMS")),
        config.public_origin().expect("origin"),
        true,
    );
    config.console.enabled = false;
    let managed = api.clone().merge(router(&config, true).await.expect("managed configuration"));
    assert!(get(managed.clone(), "/").await.starts_with("HTTP/1.1 404"));
    let router = api.merge(default_router(&root.join("missing-assets"), true).await);
    for path in ["/", "/operator", "/setup", "/join-team", "/bind-team"] {
        let response = get(router.clone(), path).await;
        assert!(response.starts_with("HTTP/1.1 503 Service Unavailable"));
        assert!(response.contains("cache-control: no-store"));
        assert!(response.contains("SPL_CONSOLE_ASSETS_DIR"));
        assert!(response.contains("manifest.json"));
        assert!(!response.contains(&root.to_string_lossy().into_owned()));
    }
    for service in [router, managed] {
        for path in ["/healthz", "/readyz", "/metrics"] {
            assert!(get(service.clone(), path).await.starts_with("HTTP/1.1 200 OK"));
        }
        assert!(
            get(service, "/api/v1/auth/operator/login/options")
                .await
                .starts_with("HTTP/1.1 405 Method Not Allowed")
        );
    }
    store.pool().close().await;
    drop(store);
    drop(prepared);
    tokio::fs::remove_dir_all(root).await.expect("remove owned API directory");
}

#[tokio::test]
async fn malformed_or_unbounded_manifests_fail_closed_and_edge_has_no_console() {
    let root = directory();
    fixture(&root).await;
    let manifest = tokio::fs::read(root.join("manifest.json")).await.expect("manifest");
    let base: serde_json::Value = serde_json::from_slice(&manifest).expect("fixture");
    let mut mutations = Vec::new();
    for path in [
        "../index.html",
        "assets/../index.html",
        "/index.html",
        "assets/secret.txt",
        "assets/.hidden.js",
        "assets/a%2fb.js",
    ] {
        let mut value = base.clone();
        value["assets"][0]["path"] = path.into();
        mutations.push(value);
    }
    for field in ["bytes", "sha256"] {
        let mut value = base.clone();
        value["assets"][0][field] =
            if field == "bytes" { json!(MAX_ASSET_BYTES + 1) } else { json!("0".repeat(64)) };
        mutations.push(value);
    }
    let mut duplicate = base.clone();
    duplicate["assets"].as_array_mut().expect("entries").push(base["assets"][0].clone());
    mutations.push(duplicate);
    let mut version = base.clone();
    version["version"] = 2.into();
    mutations.push(version);
    mutations.push(json!({"version": 1, "assets": [base["assets"][1].clone()]}));
    for manifest in mutations {
        tokio::fs::write(
            root.join("manifest.json"),
            serde_json::to_vec(&manifest).expect("mutation"),
        )
        .await
        .expect("write mutation");
        assert!(load(&root).await.is_err());
        assert!(
            get(default_router(&root, true).await, "/setup")
                .await
                .starts_with("HTTP/1.1 503 Service Unavailable")
        );
    }
    tokio::fs::write(root.join("manifest.json"), serde_json::to_vec(&base).expect("manifest"))
        .await
        .expect("restore valid manifest");
    tokio::fs::remove_file(root.join("assets/console-a.js")).await.expect("remove owned fixture");
    tokio::fs::create_dir(root.join("assets/console-a.js")).await.expect("non-file fixture");
    assert_eq!(load(&root).await.err(), Some("asset is not a file"));
    tokio::fs::write(root.join("manifest.json"), vec![b' '; MAX_MANIFEST_BYTES + 1])
        .await
        .expect("large manifest");
    assert_eq!(load(&root).await.err(), Some("asset exceeds size limit"));
    assert!(
        get(default_router(&root, false).await, "/").await.starts_with("HTTP/1.1 404 Not Found")
    );
    tokio::fs::remove_dir_all(root).await.expect("remove owned assets");
}

#[test]
fn actual_console_webcrypto_proofs_interoperate_with_shared_server_verifier() {
    #[derive(Deserialize)]
    struct Fixture {
        origin: String,
        path: String,
        access_token: String,
        now: u64,
        authentication: String,
        protected_request: String,
    }
    let fixture: Fixture =
        serde_json::from_str(include_str!("dpop-webcrypto.json")).expect("WebCrypto fixture");
    let auth =
        DpopProof::parse(&fixture.authentication).expect("actual console authentication proof");
    let auth_target =
        DpopTarget::new("POST", &fixture.origin, "/api/v1/auth/operator/login/options")
            .expect("target");
    let key = auth
        .verify_presented_key(&auth_target, DpopToken::Refresh, fixture.now, None)
        .expect("shared verifier accepts WebCrypto signature")
        .jkt;
    let protected =
        DpopProof::parse(&fixture.protected_request).expect("actual console protected proof");
    let target = DpopTarget::new("POST", &fixture.origin, &fixture.path).expect("target");
    protected
        .verify(&target, DpopToken::Protected(&fixture.access_token), &key, fixture.now, None)
        .expect("original access-token hash and browser key match");
    assert!(
        protected
            .verify(
                &target,
                DpopToken::Protected("different-access-token"),
                &key,
                fixture.now,
                None
            )
            .is_err()
    );
    assert!(
        protected
            .verify(
                &target,
                DpopToken::Protected(&fixture.access_token),
                "wrong-thumbprint",
                fixture.now,
                None
            )
            .is_err()
    );
    assert!(
        protected
            .verify(
                &auth_target,
                DpopToken::Protected(&fixture.access_token),
                &key,
                fixture.now,
                None
            )
            .is_err()
    );
}
