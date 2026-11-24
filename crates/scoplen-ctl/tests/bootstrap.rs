// SPDX-License-Identifier: AGPL-3.0-only

use std::{fs, process::Command};

use scoplen_server::{Config, ServerError, bootstrap, deployment_lease::DeploymentLease};

#[test]
fn local_pending_reissue_requires_explicit_flag_and_discloses_only_stdout() {
    let directory = std::env::temp_dir().join(format!(
        "scoplen-ctl-setup-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir(&directory).expect("fixture directory");
    let config = directory.join("server.toml");
    let data = directory.join("data");
    fs::write(
        &config,
        format!(
            "[server]\npublic_host = 'setup.example.com'\ndata_dir = '{}'\n",
            data.to_str().expect("fixture path").replace('\\', "/")
        ),
    )
    .expect("local fixture configuration");
    let missing_flag = Command::new(env!("CARGO_BIN_EXE_splctl"))
        .args(["bootstrap", "--config"])
        .arg(&config)
        .output()
        .expect("run CLI");
    assert!(!missing_flag.status.success());
    assert!(!data.exists(), "missing explicit flag cannot mutate deployment state");
    let first = reissue(&config);
    let second = reissue(&config);
    assert!(first != second, "explicit pending reissue returns a new secret");
    assert!(!data.join("setup-link.txt").exists());
    for file in ["deployment.key", "audit-signing.key", "scoplen.sqlite"] {
        assert!(data.join(file).is_file(), "configured deployment material exists");
    }
    fs::remove_dir_all(directory).expect("remove owned CLI fixture");
}

#[test]
fn exclusive_deployment_lease_rejects_local_reissue_without_creating_storage() {
    let directory = std::env::temp_dir().join(format!(
        "scoplen-ctl-lease-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir(&directory).expect("owned fixture directory");
    let config_file = directory.join("server.toml");
    let mut config = Config::default();
    config.server.public_host = "setup.example.com".into();
    config.server.data_dir = directory.join("data");
    fs::write(
        &config_file,
        format!(
            "[server]\npublic_host = 'setup.example.com'\ndata_dir = '{}'\n",
            config.server.data_dir.to_string_lossy().replace('\\', "/")
        ),
    )
    .expect("local fixture configuration");
    bootstrap(&config).expect("private fixture material");
    let exclusive = DeploymentLease::try_exclusive(&config.server.data_dir)
        .expect("offline operation owns deployment");
    let output = Command::new(env!("CARGO_BIN_EXE_splctl"))
        .args(["bootstrap", "--reissue-pending", "--config"])
        .arg(&config_file)
        .output()
        .expect("run local reissue while occupied");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty(), "occupied state cannot disclose a setup link");
    assert!(
        matches!(
            DeploymentLease::try_shared(&config.server.data_dir),
            Err(ServerError::DeploymentLeaseOccupied)
        ),
        "exclusive holder remains intact after rejected command"
    );
    assert!(!config.server.data_dir.join("scoplen.sqlite").exists());
    drop(exclusive);
    reissue(&config_file);
    fs::remove_dir_all(directory).expect("remove owned CLI fixture");
}

#[test]
fn malformed_bootstrap_configuration_uses_safe_display_before_local_admission() {
    let directory = std::env::temp_dir().join(format!(
        "scoplen-ctl-invalid-config-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir(&directory).expect("owned configuration fixture");
    let config = directory.join("invalid.toml");
    let data = directory.join("data");
    let marker = "scoplen-test-credential-marker";
    fs::write(&config, format!("[storage]\ndatabase_url = 'postgres://{marker}\n"))
        .expect("malformed configuration fixture");
    let output = Command::new(env!("CARGO_BIN_EXE_splctl"))
        .args(["bootstrap", "--reissue-pending", "--config"])
        .arg(&config)
        .env("SPL_SERVER_DATA_DIR", &data)
        .output()
        .expect("public bootstrap CLI");
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout.as_slice(), b"");
    let diagnostic = String::from_utf8(output.stderr).expect("UTF-8 CLI diagnostic");
    assert!(diagnostic.contains("could not parse configuration file"));
    assert!(diagnostic.contains("check TOML syntax and value types"));
    assert!(!diagnostic.contains(marker));
    assert!(!diagnostic.contains("postgres://"));
    assert!(!data.exists());
    fs::remove_dir_all(directory).expect("remove owned configuration fixture");
}

#[test]
fn audit_verification_key_exports_only_the_configured_public_key_without_storage() {
    const ORIGIN: &str = "https://sharing.example.test:8443";
    // RFC 8032 test vector 1, used only as disposable fixture material.
    const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    let directory = std::env::temp_dir().join(format!("spl-audit-key-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&directory).unwrap();
    let config = directory.join("server.toml");
    let data = directory.join("unused-data");
    let key = directory.join("audit-private.key");
    fs::write(
        &config,
        format!(
            "[server]\npublic_host = 'sharing.example.test'\npublic_port = 8443\ndata_dir = '{}'\n\
             [storage]\nbackend = 'postgres'\ndatabase_url = 'postgres://fixture@127.0.0.1:1/fixture'\n\
             [storage.kms]\naudit_key_file = '{}'\n",
            data.to_string_lossy().replace('\\', "/"),
            key.to_string_lossy().replace('\\', "/"),
        ),
    )
    .unwrap();
    let run = |origin: &str| {
        Command::new(env!("CARGO_BIN_EXE_splctl"))
            .args(["audit", "verification-key", "--config"])
            .arg(&config)
            .args(["--origin", origin])
            .output()
            .expect("run public CLI")
    };
    let mismatch = run("https://sharing.example.test");
    assert_eq!(mismatch.status.code(), Some(1));
    assert_eq!(mismatch.stdout.as_slice(), b"");
    assert!(String::from_utf8_lossy(&mismatch.stderr).contains("does not match the configured"));
    for invalid in [None, Some("private-malformed-key")] {
        if let Some(invalid) = invalid {
            fs::write(&key, invalid).unwrap();
        }
        let failed = run(ORIGIN);
        assert_eq!(failed.status.code(), Some(1));
        assert_eq!(failed.stdout.as_slice(), b"");
        assert!(!String::from_utf8_lossy(&failed.stderr).contains("private-malformed-key"));
    }
    fs::write(&key, SEED).unwrap();
    let exported = run(ORIGIN);
    assert!(exported.status.success());
    assert_eq!(exported.stderr.as_slice(), b"");
    assert_eq!(exported.stdout, format!("{PUBLIC}\n").as_bytes());
    assert!(!data.exists(), "reading an existing signer must leave storage absent");
    assert!(fs::read_to_string(&key).unwrap() == SEED, "the signer file must be unchanged");
    fs::remove_dir_all(directory).unwrap();
}

fn reissue(config: &std::path::Path) -> Vec<u8> {
    let output = Command::new(env!("CARGO_BIN_EXE_splctl"))
        .args(["bootstrap", "--reissue-pending", "--config"])
        .arg(config)
        .output()
        .expect("run local reissue");
    assert!(output.status.success(), "local reissue must succeed");
    assert!(output.stderr.is_empty(), "bootstrap secrets never enter diagnostics");
    let text = std::str::from_utf8(&output.stdout).expect("UTF-8 local output");
    assert_eq!(text.lines().count(), 1);
    let secret = text
        .trim_end()
        .split("https://setup.example.com/setup#token=")
        .nth(1)
        .expect("one-time local fragment link");
    assert_eq!(secret.len(), 43);
    assert!(secret.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')));
    output.stdout
}
