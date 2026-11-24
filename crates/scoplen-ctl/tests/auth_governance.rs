// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    fs,
    io::Write as _,
    path::Path,
    process::{Command, Output, Stdio},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use axum::{
    Json, Router,
    body::Body,
    http::{HeaderMap, Response, StatusCode, header},
    response::IntoResponse as _,
    routing::{get, post},
};
use serde_json::json;

#[path = "common/https.rs"]
mod https;

const KEY: &str = "ply_sk_fixture.private-marker";
const CLIENT: &str = "client-under-review";
const SPACE: &str = "spc_Selected";

async fn check(origin: &str, ca: &Path, input: &'static str) -> Output {
    run_check(origin, ca, input, &[]).await
}

async fn run_check(origin: &str, ca: &Path, input: &'static str, hosts: &[&'static str]) -> Output {
    let origin = origin.to_owned();
    let ca = ca.to_owned();
    let hosts = hosts.to_vec();
    tokio::task::spawn_blocking(move || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_splctl"));
        command
            .args([
                "auth",
                "check-governance",
                "--server-origin",
                &origin,
                "--client-id",
                CLIENT,
                "--space-id",
                SPACE,
                "--ca-certificate",
            ])
            .arg(ca);
        for host in hosts {
            command.args(["--probe-host", host]);
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("governance CLI");
        // Usage errors can close stdin before reading it.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        child.wait_with_output().expect("governance CLI result")
    })
    .await
    .expect("CLI task")
}

fn check_server_plane_headers(headers: &HeaderMap) {
    let expected = format!("Bearer {KEY}");
    assert!(headers.get(header::AUTHORIZATION).is_some_and(|value| value == expected.as_str()));
    assert!(!headers.contains_key(header::ORIGIN));
    assert!(!headers.contains_key(header::COOKIE));
}

#[tokio::test]
async fn preflight_requires_exact_application_key_and_active_space_installation() {
    let directory = std::env::temp_dir().join(format!("spl-governance-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&directory).expect("fixture directory");
    let mode = Arc::new(AtomicUsize::new(0));
    let reads = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0)]);
    let fixture_mode = Arc::clone(&mode);
    let fixture_reads = Arc::clone(&reads);
    let (port, server) = https::start(&directory, false, move |_| {
        let key_mode = Arc::clone(&fixture_mode);
        let key_reads = Arc::clone(&fixture_reads);
        let installations_mode = fixture_mode;
        let installations_reads = Arc::clone(&fixture_reads);
        Router::new()
            .route("/server/v1/key", get(move |headers: HeaderMap| {
                check_server_plane_headers(&headers);
                key_reads[0].fetch_add(1, Ordering::SeqCst);
                let mode = key_mode.load(Ordering::SeqCst);
                async move {
                    if mode == 7 {
                        return Response::builder().status(StatusCode::FOUND)
                            .header(header::LOCATION, "/capture").body(Body::empty()).unwrap();
                    }
                    let client = if mode == 1 { "foreign-client" } else { CLIENT };
                    let grants = if mode == 2 { json!(["auth.authz:check", "auth.audit:write"]) } else { json!(["auth.authz:check"]) };
                    Json(json!({"data":{
                        "application_id":"app_Reviewed","client_id":client,"space_id":"spc_Publisher",
                        "grants":grants,"restrict_to":[{"space_id":SPACE,"include_descendants":mode == 3}],
                        "allow_subject_assertion": mode != 4
                    }})).into_response()
                }
            }))
            .route("/server/v1/installations", get(move |headers: HeaderMap| {
                check_server_plane_headers(&headers);
                installations_reads[1].fetch_add(1, Ordering::SeqCst);
                let mode = installations_mode.load(Ordering::SeqCst);
                async move {
                    let space = if mode == 5 { "spc_Foreign" } else { SPACE };
                    let installation = json!({
                        "id":"ins_Selected", "application_id":"app_Reviewed","space_id":space,
                        "scope":if mode == 8 { "group" } else { "space" },"status":"active",
                        "approved_permissions":["auth.authz:check"]
                    });
                    let mut response = json!({"data":[installation]});
                    if mode == 6 {
                        response["next_cursor"] = json!("private-cursor-marker");
                    }
                    if mode == 9 {
                        response["data"] = json!([]);
                    }
                    Json(response)
                }
            }))
            .route("/capture", get(move || {
                fixture_reads[2].fetch_add(1, Ordering::SeqCst);
                async { StatusCode::NO_CONTENT }
            }))
    }).await;
    let origin = format!("https://127.0.0.1:{port}");
    let ca = directory.join("ca.pem");
    let key = concat!("ply_sk_fixture.private-marker", "\r\n");
    let ok = check(&origin, &ca, key).await;
    assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&ok.stdout).unwrap(),
        json!({
            "application_id":"app_Reviewed", "installation_id":"ins_Selected", "space_id":SPACE,
        })
    );
    for (index, reason) in [
        (1, "reviewed OIDC application"),
        (2, "only auth.authz:check"),
        (3, "without descendants"),
        (4, "with by-ID assertions"),
        (5, "selected Space"),
        (6, "complete installation"),
        (7, "did not accept"),
        (8, "does not approve"),
        (9, "one current installation"),
    ] {
        mode.store(index, Ordering::SeqCst);
        let out = check(&origin, &ca, key).await;
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(!out.status.success() && out.stdout.is_empty());
        assert!(stderr.contains(reason), "scenario {index} gave {stderr}");
        assert!(!stderr.contains("private-marker") && !stderr.contains("private-cursor-marker"));
    }
    assert_eq!(reads[0].load(Ordering::SeqCst), 10);
    assert_eq!(reads[1].load(Ordering::SeqCst), 5);
    assert_eq!(reads[2].load(Ordering::SeqCst), 0);
    for (target, input) in [(format!("{origin}/alternate"), key), (origin, "invalid\nkey\n")] {
        let out = check(&target, &ca, input).await;
        assert!(!out.status.success() && out.stdout.is_empty());
    }
    assert_eq!(reads[0].load(Ordering::SeqCst), 10);
    server.abort();
    fs::remove_file(ca).expect("remove fixture CA");
    fs::remove_dir(directory).expect("remove fixture directory");
}

#[tokio::test]
async fn host_probe_requires_fresh_explicit_allow_and_hides_provider_data() {
    const HOST: &str = "01939234-5678-7abc-9def-0123456789ab";
    const SUBJECT: &str = "usr_TestHuman";
    const INPUT: &str = "ply_sk_fixture.private-marker\r\nusr_TestHuman\r\n";
    let directory = std::env::temp_dir().join(format!("spl-host-probe-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&directory).expect("fixture directory");
    let exchange_count = Arc::new(AtomicUsize::new(0));
    let fixture_count = Arc::clone(&exchange_count);
    let (port, server) = https::start(&directory, false, move |_| {
        Router::new()
            .route("/server/v1/key", get(|headers: HeaderMap| async move {
                check_server_plane_headers(&headers);
                Json(json!({"data": {
                    "application_id": "app_Reviewed", "client_id": CLIENT,
                    "grants": ["auth.authz:check"], "allow_subject_assertion": true,
                    "restrict_to": [{"space_id": SPACE, "include_descendants": false}],
                }}))
            }))
            .route("/server/v1/installations", get(|headers: HeaderMap| async move {
                check_server_plane_headers(&headers);
                Json(json!({"data": [{
                    "id": "ins_Selected", "application_id": "app_Reviewed", "space_id": SPACE,
                    "scope": "space", "status": "active", "approved_permissions": ["auth.authz:check"],
                }]}))
            }))
            .route("/server/v1/authz/check", post(move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
                check_server_plane_headers(&headers);
                assert_eq!(body, json!({
                    "subject": {"user_id": SUBJECT}, "action": "scoplen.ssh:issue_certificate",
                    "resource": {"type": "scoplen_host", "id": HOST, "space_id": SPACE},
                }));
                let attempt = fixture_count.fetch_add(1, Ordering::SeqCst);
                async move {
                    match attempt {
                        0 => Json(json!({"data": {"decision": "allow", "decision_id": "dec_Reviewed"}})).into_response(),
                        1 => Json(json!({"data": {
                            "decision": "deny", "decision_id": "dec_Denied", "deny_code": "private-marker",
                        }})).into_response(),
                        2 => (StatusCode::NOT_FOUND, "private-marker").into_response(),
                        3 => (StatusCode::SERVICE_UNAVAILABLE, "private-marker").into_response(),
                        4 => Json(json!({"data": {"decision": "allow", "decision_id": "private-marker"}})).into_response(),
                        5 => Json(json!({"data": {
                            "decision": "allow", "decision_id": "dec_Wrong", "deny_code": "private-marker",
                        }})).into_response(),
                        _ => panic!("unexpected probe"),
                    }
                }
            }))
    }).await;
    let origin = format!("https://127.0.0.1:{port}");
    let ca = directory.join("ca.pem");
    let success = run_check(&origin, &ca, INPUT, &[HOST]).await;
    assert!(success.status.success(), "{}", String::from_utf8_lossy(&success.stderr));
    let report: serde_json::Value = serde_json::from_slice(&success.stdout).unwrap();
    assert_eq!(
        report,
        json!({
            "application_id":"app_Reviewed", "installation_id":"ins_Selected", "space_id":SPACE,
            "decision_id":"dec_Reviewed",
        })
    );
    for diagnostic in
        ["Auth denied", "did not accept", "did not accept", "invalid decision", "invalid decision"]
    {
        let failed = run_check(&origin, &ca, INPUT, &[HOST]).await;
        let stderr = String::from_utf8(failed.stderr).unwrap();
        assert!(!failed.status.success() && failed.stdout.is_empty());
        assert!(stderr.contains(diagnostic), "{stderr}");
        assert!(!stderr.contains(SUBJECT) && !stderr.contains("private-marker"));
    }
    for (input, host) in [
        (INPUT, "01939234-5678-4abc-9def-0123456789ab"),
        (KEY, HOST),
        ("ply_sk_fixture.private-marker\nagt_Unexpected\n", HOST),
    ] {
        let rejected = run_check(&origin, &ca, input, &[host]).await;
        assert!(!rejected.status.success() && rejected.stdout.is_empty());
    }
    assert_eq!(exchange_count.load(Ordering::SeqCst), 6);
    server.abort();
    fs::remove_file(ca).expect("remove fixture CA");
    fs::remove_dir(directory).expect("remove fixture directory");
}

#[tokio::test]
async fn batch_probe_requires_one_distinct_allow_per_host_in_order() {
    const FIRST: &str = "01939234-5678-7abc-9def-0123456789ab";
    const SECOND: &str = "01939234-5678-7abc-9def-0123456789ac";
    const INPUT: &str = "ply_sk_fixture.private-marker\nusr_TestHuman\n";
    let directory = std::env::temp_dir().join(format!("spl-batch-probe-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&directory).expect("fixture directory");
    let reads = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
    let observed = Arc::clone(&reads);
    let (port, server) = https::start(&directory, false, move |_| {
        let key_reads = Arc::clone(&observed);
        Router::new()
            .route("/server/v1/key", get(move |headers: HeaderMap| {
                check_server_plane_headers(&headers);
                key_reads[0].fetch_add(1, Ordering::SeqCst);
                async move {
                    Json(json!({"data": {
                        "application_id": "app_Reviewed", "client_id": CLIENT,
                        "grants": ["auth.authz:check"], "allow_subject_assertion": true,
                        "restrict_to": [{"space_id": SPACE, "include_descendants": false}],
                    }}))
                }
            }))
            .route("/server/v1/installations", get(|headers: HeaderMap| async move {
                check_server_plane_headers(&headers);
                Json(json!({"data": [{
                    "id": "ins_Selected", "application_id": "app_Reviewed", "space_id": SPACE,
                    "scope": "space", "status": "active", "approved_permissions": ["auth.authz:check"],
                }]}))
            }))
            .route("/server/v1/authz/batch-check", post(move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
                check_server_plane_headers(&headers);
                let item = |host| json!({
                    "subject": {"user_id": "usr_TestHuman"}, "action": "scoplen.ssh:issue_certificate",
                    "resource": {"type": "scoplen_host", "id": host, "space_id": SPACE},
                });
                assert_eq!(body, json!({"requests": [item(SECOND), item(FIRST)]}));
                let attempt = observed[1].fetch_add(1, Ordering::SeqCst);
                async move {
                    let allow = |id| json!({"decision": "allow", "decision_id": id});
                    let first = allow("dec_A");
                    let second = allow("dec_B");
                    let denied = json!({"decision":"deny", "decision_id":"dec_Denied", "deny_code":"private-marker"});
                    match attempt {
                        0 => Json(json!({"data": [first, second]})).into_response(),
                        1 => Json(json!({"data": [first]})).into_response(),
                        2 => Json(json!({"data": [first.clone(), first]})).into_response(),
                        3 => Json(json!({"data": [first, denied]})).into_response(),
                        4 => Json(json!({"data": [first, second], "next_cursor": "private-marker"})).into_response(),
                        5 => (StatusCode::SERVICE_UNAVAILABLE, "private-marker").into_response(),
                        _ => panic!("unexpected batch"),
                    }
                }
            }))
    }).await;
    let origin = format!("https://127.0.0.1:{port}");
    let ca = directory.join("ca.pem");
    let success = run_check(&origin, &ca, INPUT, &[SECOND, FIRST]).await;
    assert!(success.status.success(), "{}", String::from_utf8_lossy(&success.stderr));
    let report: serde_json::Value = serde_json::from_slice(&success.stdout).unwrap();
    assert_eq!(
        report["decisions"],
        json!([
            {"host_id": SECOND, "decision_id": "dec_A"}, {"host_id": FIRST, "decision_id": "dec_B"}
        ])
    );
    for expected in [
        "invalid decision",
        "invalid decision",
        "Auth denied",
        "invalid decision",
        "did not accept",
    ] {
        let failure = run_check(&origin, &ca, INPUT, &[SECOND, FIRST]).await;
        assert!(!failure.status.success() && failure.stdout.is_empty());
        let stderr = String::from_utf8(failure.stderr).unwrap();
        assert!(stderr.contains(expected));
        assert!(!stderr.contains("usr_TestHuman") && !stderr.contains("private-marker"));
    }
    let duplicate = run_check(&origin, &ca, INPUT, &[FIRST, FIRST]).await;
    assert!(!duplicate.status.success() && duplicate.stdout.is_empty());
    assert_eq!(reads[0].load(Ordering::SeqCst), 6);
    assert_eq!(reads[1].load(Ordering::SeqCst), 6);
    server.abort();
    fs::remove_file(ca).expect("remove fixture CA");
    fs::remove_dir(directory).expect("remove fixture directory");
}
