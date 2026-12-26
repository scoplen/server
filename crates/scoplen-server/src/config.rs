// SPDX-License-Identifier: AGPL-3.0-only
//! Deployment configuration and validation.

use std::{
    fmt,
    net::{IpAddr, Ipv6Addr},
    path::{Path, PathBuf},
};

use scoplen_api::hosted_personal_registration::parse_hosted_personal_digest;
use scoplen_crypto::{SecretBytes, validate_server_origin};
use scoplen_store::{
    ObjectStorageConfig, S3ObjectStorageConfig,
    hosted_personal_registration::HostedPersonalService,
    organizations::hosted_team_binding::{HostedTeamBindingProfile, HostedTeamBindingService},
    sync::SyncCardinalityLimits,
};
use scoplen_sync::http::{ReadBodyLimits, WriteBodyLimits, WriteRateLimits};
use serde::{Deserialize, Deserializer};
use thiserror::Error;

use crate::roles::resolve_roles;

mod enterprise_identity;
pub use enterprise_identity::{
    EnterpriseIdentitySettings, TrustedIssuerSettings, TrustedServerPlaneSettings,
};
pub(crate) use enterprise_identity::{IssuerCa, networks, read_ca};

/// Server configuration loaded from TOML and environment overrides.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Public listener and data-directory settings.
    pub server: ServerSettings,
    /// TLS and reverse-proxy settings.
    pub tls: TlsSettings,
    /// Roles to run in this process.
    pub roles: RoleSettings,
    /// Storage profile selected for the process.
    pub storage: StorageSettings,
    /// Sync cardinality and per-device write-rate limits.
    pub sync: SyncSettings,
    /// Native Account registration and deployment-lifetime identity retention.
    pub accounts: AccountSettings,
    /// Optional grant-required first Personal registration.
    pub hosted_personal: Option<HostedPersonalSettings>,
    /// Optional registered services for this isolated hosted Team allocation.
    pub hosted_team: Option<HostedTeamSettings>,
    /// Explicit deployment policy for Account self-service team creation.
    pub organizations: OrganizationSettings,
    /// Operator-controlled trust policy for optional Organization login tests.
    pub enterprise_identity: EnterpriseIdentitySettings,
    /// API-role browser console assets.
    pub console: ConsoleSettings,
    /// Optional daily encrypted local SQLite archives run by Worker.
    pub backup: BackupSettings,
}

impl Config {
    /// Load a TOML file, using Personal-profile defaults when it does not exist.
    ///
    /// # Errors
    ///
    /// Returns an error when the file cannot be read, the TOML is invalid, or an environment
    /// override cannot be parsed.
    pub fn load(path: &std::path::Path) -> Result<Self, ConfigError> {
        let mut config = if path.exists() {
            let source = std::fs::read_to_string(path)
                .map_err(|source| ConfigError::Read { path: path.to_path_buf(), source })?;
            toml::from_str(&source).map_err(|source| ConfigError::Parse {
                path: path.to_path_buf(),
                source: Box::new(source),
            })?
        } else {
            Self::default()
        };
        config.apply_environment()?;
        Ok(config)
    }

    /// Apply documented `SPL_` environment overrides.
    ///
    /// The names use underscores to keep them usable in shells and process managers. Role lists
    /// are comma-separated; empty variables are treated as absent so a deployment cannot
    /// accidentally erase a working value with an empty environment entry.
    fn apply_environment(&mut self) -> Result<(), ConfigError> {
        if let Some(value) = env_value("SPL_SERVER_LISTEN_ADDR") {
            self.server.listen_addr = value;
        }
        if let Some(value) = env_value("SPL_SERVER_LISTEN_PORT") {
            self.server.listen_port = value.parse().map_err(|_| {
                ConfigError::Invalid("SPL_SERVER_LISTEN_PORT must be an integer port".into())
            })?;
        }
        if let Some(value) = env_value("SPL_SERVER_PUBLIC_HOST") {
            self.server.public_host = value;
        }
        if let Some(value) = env_value("SPL_SERVER_PUBLIC_PORT") {
            self.server.public_port = value.parse().map_err(|_| {
                ConfigError::Invalid("SPL_SERVER_PUBLIC_PORT must be an integer port".into())
            })?;
        }
        if let Some(value) = env_value("SPL_SERVER_DATA_DIR") {
            self.server.data_dir = PathBuf::from(value);
        }
        self.console.apply_environment()?;
        if let Some(value) = env_value("SPL_TLS_MODE") {
            self.tls.mode = value.parse().map_err(|()| {
                ConfigError::Invalid("SPL_TLS_MODE must be plain, files, or acme".into())
            })?;
        }
        if let Some(value) = env_value("SPL_TLS_CERT_FILE") {
            self.tls.cert_file = Some(PathBuf::from(value));
        }
        if let Some(value) = env_value("SPL_TLS_KEY_FILE") {
            self.tls.key_file = Some(PathBuf::from(value));
        }
        if let Some(value) = env_value("SPL_TLS_ACME_EMAIL") {
            self.tls.acme_email = Some(value);
        }
        if let Some(value) = env_value("SPL_TLS_ACME_PRODUCTION") {
            self.tls.acme_production = value.parse().map_err(|_| {
                ConfigError::Invalid("SPL_TLS_ACME_PRODUCTION must be true or false".into())
            })?;
        }
        if let Some(value) = env_value("SPL_STORAGE_BACKEND") {
            self.storage.backend = value;
        }
        if let Some(value) = env_value("SPL_STORAGE_DATABASE_URL") {
            self.storage.database_url = Some(SecretValue(value));
        }
        if let Some(value) = env_value("SPL_STORAGE_OBJECT_BACKEND") {
            self.storage.object.backend = value;
        }
        if let Some(value) = env_value("SPL_STORAGE_OBJECT_DIRECTORY") {
            self.storage.object.directory = Some(PathBuf::from(value));
        }
        if let Some(value) = env_value("SPL_STORAGE_OBJECT_S3_BUCKET") {
            self.storage.object.s3_bucket = Some(value);
        }
        if let Some(value) = env_value("SPL_STORAGE_OBJECT_S3_REGION") {
            self.storage.object.s3_region = value;
        }
        if let Some(value) = env_value("SPL_STORAGE_OBJECT_S3_ENDPOINT") {
            self.storage.object.s3_endpoint = Some(value);
        }
        if let Some(value) = env_value("SPL_STORAGE_OBJECT_S3_ACCESS_KEY_ID") {
            self.storage.object.s3_access_key_id = Some(SecretValue(value));
        }
        if let Some(value) = env_value("SPL_STORAGE_OBJECT_S3_SECRET_ACCESS_KEY") {
            self.storage.object.s3_secret_access_key = Some(SecretValue(value));
        }
        if let Some(value) = env_value("SPL_STORAGE_OBJECT_S3_ALLOW_HTTP") {
            self.storage.object.s3_allow_http = value.parse().map_err(|_| {
                ConfigError::Invalid(
                    "SPL_STORAGE_OBJECT_S3_ALLOW_HTTP must be true or false".into(),
                )
            })?;
        }
        if let Some(value) = env_value("SPL_STORAGE_KMS_BACKEND") {
            self.storage.kms.backend = value;
        }
        if let Some(value) = env_value("SPL_STORAGE_KMS_KEY_FILE") {
            self.storage.kms.key_file = Some(PathBuf::from(value));
        }
        if let Some(value) = env_value("SPL_STORAGE_KMS_AUDIT_KEY_FILE") {
            self.storage.kms.audit_key_file = Some(PathBuf::from(value));
        }
        self.sync.apply_environment()?;
        self.accounts.apply_environment()?;
        self.organizations.apply_environment()?;
        self.backup.apply_environment()?;
        if let Some(value) = env_value("SPL_ROLES_NAMES") {
            self.roles.names = value
                .split(',')
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
                .collect();
        }
        Ok(())
    }

    /// Validate all values that can be checked without contacting external services.
    ///
    /// # Errors
    ///
    /// Returns an error when a listener, role, TLS, or ACME value violates a local
    /// deployment invariant.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.server.listen_port == 0 {
            return Err(ConfigError::Invalid(
                "server.listen_port must be between 1 and 65535".into(),
            ));
        }
        let origin = self.public_origin()?;
        self.hosted_personal_services()?;
        self.hosted_team_profile(&origin)?;
        self.organizations.validate()?;
        if self.server.data_dir.as_os_str().is_empty() {
            return Err(ConfigError::Invalid("server.data_dir must not be empty".into()));
        }
        if self.console.assets_dir.as_os_str().is_empty() {
            return Err(ConfigError::Invalid("console.assets_dir must not be empty".into()));
        }
        resolve_roles(&self.roles.names)
            .map_err(|error| ConfigError::Invalid(error.to_string()))?;
        match self.tls.mode {
            TlsMode::Files => {
                if self.tls.cert_file.is_none() || self.tls.key_file.is_none() {
                    return Err(ConfigError::Invalid(
                        "tls.mode = files requires tls.cert_file and tls.key_file".into(),
                    ));
                }
            }
            TlsMode::Acme => {
                if self.server.public_port != 443 {
                    return Err(ConfigError::Invalid(
                        "tls.mode = acme requires server.public_port = 443 for TLS-ALPN-01".into(),
                    ));
                }
                if self.tls.acme_email.as_deref().unwrap_or_default().trim().is_empty() {
                    return Err(ConfigError::Invalid(
                        "tls.mode = acme requires tls.acme_email".into(),
                    ));
                }
                if self.server.public_host.parse::<IpAddr>().is_ok()
                    || self.server.public_host.eq_ignore_ascii_case("localhost")
                    || self.server.public_host.ends_with(".localhost")
                {
                    return Err(ConfigError::Invalid(
                        "tls.mode = acme requires a DNS name in server.public_host".into(),
                    ));
                }
            }
            TlsMode::Plain => {}
        }
        self.storage.object.validate()?;
        self.storage.kms.validate()?;
        self.sync.cardinality_limits().validate().map_err(ConfigError::Invalid)?;
        self.sync.write_rate_limits()?;
        self.sync.write_body_limits()?;
        self.sync.read_body_limits()?;
        self.accounts.validate()?;
        self.enterprise_identity.validate()?;
        self.backup.validate()?;
        if self.backup.enabled {
            crate::backup::validate_schedule(self)
                .map_err(|error| ConfigError::Invalid(error.to_string()))?;
        }
        Ok(())
    }

    pub(crate) fn hosted_personal_services(
        &self,
    ) -> Result<Option<Vec<HostedPersonalService>>, ConfigError> {
        let Some(profile) = self.hosted_personal.as_ref() else {
            return Ok(None);
        };
        if profile.services.is_empty() {
            return Err(ConfigError::Invalid(
                "hosted_personal requires at least one service".into(),
            ));
        }
        let mut origins = std::collections::HashSet::new();
        let mut digests = std::collections::HashSet::new();
        let mut services = Vec::with_capacity(profile.services.len());
        for item in &profile.services {
            if item.hosting_origin.len() > 253
                || !url::Url::parse(&item.hosting_origin).is_ok_and(|value| {
                    value.scheme() == "https"
                        && value.origin().ascii_serialization() == item.hosting_origin
                })
                || !origins.insert(item.hosting_origin.as_str())
                || item.generation <= 0
                || item.enabled != item.credential_digest.is_some()
            {
                return Err(ConfigError::Invalid(
                    "invalid hosted_personal service configuration".into(),
                ));
            }
            let credential_digest = if let Some(digest) = &item.credential_digest {
                let digest = parse_hosted_personal_digest(&digest.0).map_err(|_| {
                    ConfigError::Invalid("invalid hosted_personal credential digest".into())
                })?;
                if !digests.insert(digest) {
                    return Err(ConfigError::Invalid(
                        "duplicate hosted_personal credential digest".into(),
                    ));
                }
                Some(SecretBytes::new(digest))
            } else {
                None
            };
            services.push(HostedPersonalService {
                hosting_origin: item.hosting_origin.clone(),
                generation: item.generation,
                credential_digest,
            });
        }
        Ok(Some(services))
    }

    pub(crate) fn hosted_team_profile(
        &self,
        origin: &str,
    ) -> Result<Option<HostedTeamBindingProfile>, ConfigError> {
        let Some(settings) = &self.hosted_team else { return Ok(None) };
        let mut services = Vec::with_capacity(settings.services.len());
        for item in &settings.services {
            if item.enabled != item.credential_digest.is_some() {
                return Err(ConfigError::Invalid(
                    "hosted_team requires a credential digest on each enabled service only".into(),
                ));
            }
            let credential_digest = item
                .credential_digest
                .as_ref()
                .map(|digest| {
                    parse_hosted_personal_digest(&digest.0).map(SecretBytes::new).map_err(|_| {
                        ConfigError::Invalid("invalid hosted_team credential digest".into())
                    })
                })
                .transpose()?;
            services.push(HostedTeamBindingService {
                hosting_origin: item.hosting_origin.clone(),
                generation: item.generation,
                credential_digest,
            });
        }
        let profile =
            HostedTeamBindingProfile { allocation_id: settings.allocation_id.clone(), services };
        profile.validate(origin).map_err(|_| {
            ConfigError::Invalid("invalid hosted_team allocation or service registry".into())
        })?;
        Ok(Some(profile))
    }

    /// Validate settings required by the selected roles, including the database backend.
    ///
    /// # Errors
    ///
    /// Returns an error if any selected role cannot run with the configured storage backend.
    pub fn validate_for_roles(&self, roles: &[crate::Role]) -> Result<(), ConfigError> {
        self.validate()?;
        if roles.iter().any(|role| role.requires_store()) {
            match self.storage.backend.trim().to_ascii_lowercase().as_str() {
                "sqlite" => {}
                "postgres" => {
                    if self.storage.database_url.as_ref().is_none_or(|url| url.0.trim().is_empty())
                    {
                        return Err(ConfigError::Invalid(
                            "storage.database_url is required when storage.backend = postgres"
                                .into(),
                        ));
                    }
                }
                backend => {
                    return Err(ConfigError::Invalid(format!(
                        "storage.backend must be sqlite or postgres, got {backend:?}"
                    )));
                }
            }
        }
        Ok(())
    }

    /// The address used by the public listener.
    #[must_use]
    pub fn listen_address(&self) -> String {
        format!("{}:{}", self.server.listen_addr, self.server.listen_port)
    }

    /// The trusted canonical HTTPS origin used for public links and signatures.
    ///
    /// # Errors
    ///
    /// Returns an error when the public host or port cannot form a canonical HTTPS origin.
    pub fn public_origin(&self) -> Result<String, ConfigError> {
        if self.server.public_port == 0 {
            return Err(ConfigError::Invalid(
                "server.public_port must be between 1 and 65535".into(),
            ));
        }
        let host = &self.server.public_host;
        let authority_host = if let Ok(ip) = host.parse::<Ipv6Addr>() {
            if *host != ip.to_string() {
                return Err(invalid_public_host());
            }
            format!("[{host}]")
        } else {
            if host.contains([':', '[', ']']) {
                return Err(invalid_public_host());
            }
            host.clone()
        };
        let origin = if self.server.public_port == 443 {
            format!("https://{authority_host}")
        } else {
            format!("https://{authority_host}:{}", self.server.public_port)
        };
        validate_server_origin(&origin).map_err(|_| invalid_public_host())?;
        Ok(origin)
    }
}

fn invalid_public_host() -> ConfigError {
    ConfigError::Invalid(
        "server.public_host must be a canonical lowercase DNS name, IPv4 address, or unbracketed IPv6 address".into(),
    )
}

fn env_value(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.trim().is_empty())
}

/// Daily encrypted local archive settings; changes take effect after restart.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct BackupSettings {
    /// Enable scheduling in processes that actually select Worker.
    pub enabled: bool,
    /// Daily UTC time in exact `HH:MM` form.
    pub daily_utc: String,
    /// Existing private directory dedicated to this deployment's archives.
    pub directory: Option<PathBuf>,
    /// File containing exact UTF-8 passphrase bytes, reread on each attempt.
    pub passphrase_file: Option<PathBuf>,
}

impl Default for BackupSettings {
    fn default() -> Self {
        Self { enabled: false, daily_utc: "03:00".into(), directory: None, passphrase_file: None }
    }
}

impl BackupSettings {
    fn apply_environment(&mut self) -> Result<(), ConfigError> {
        if let Some(value) = env_value("SPL_BACKUP_ENABLED") {
            self.enabled = value.parse().map_err(|_| {
                ConfigError::Invalid("SPL_BACKUP_ENABLED must be true or false".into())
            })?;
        }
        if let Some(value) = env_value("SPL_BACKUP_DAILY_UTC") {
            self.daily_utc = value;
        }
        if let Some(value) = env_value("SPL_BACKUP_DIRECTORY") {
            self.directory = Some(value.into());
        }
        if let Some(value) = env_value("SPL_BACKUP_PASSPHRASE_FILE") {
            self.passphrase_file = Some(value.into());
        }
        Ok(())
    }

    pub(crate) fn minute_of_day(&self) -> Result<i64, ConfigError> {
        let bytes = self.daily_utc.as_bytes();
        if bytes.len() == 5
            && bytes[2] == b':'
            && [bytes[0], bytes[1], bytes[3], bytes[4]].iter().all(u8::is_ascii_digit)
        {
            let hour = (bytes[0] - b'0') * 10 + bytes[1] - b'0';
            let minute = (bytes[3] - b'0') * 10 + bytes[4] - b'0';
            if hour < 24 && minute < 60 {
                return Ok(i64::from(hour) * 60 + i64::from(minute));
            }
        }
        Err(ConfigError::Invalid(
            "backup.daily_utc must be UTC HH:MM between 00:00 and 23:59".into(),
        ))
    }

    fn validate(&self) -> Result<(), ConfigError> {
        self.minute_of_day()?;
        if self.enabled
            && [self.directory.as_ref(), self.passphrase_file.as_ref()]
                .iter()
                .any(|path| path.is_none_or(|path| path.as_os_str().is_empty()))
        {
            return Err(ConfigError::Invalid(
                "backup.enabled requires backup.directory and backup.passphrase_file".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod backup_settings_tests {
    use super::*;

    #[test]
    fn daily_backup_is_disabled_and_utc_time_is_exact() {
        let mut settings = BackupSettings::default();
        assert!(!settings.enabled);
        assert_eq!(settings.minute_of_day().expect("default UTC time"), 180);
        for (value, expected) in [("00:00", 0), ("03:00", 180), ("23:59", 1_439)] {
            settings.daily_utc = value.into();
            assert_eq!(settings.minute_of_day().expect("valid UTC time"), expected);
        }
        for value in [
            "3:00",
            "03:0",
            "24:00",
            "23:60",
            "03:00Z",
            " 03:00",
            "03:00 ",
            "* * * * *",
            "\u{ff10}3:00",
        ] {
            settings.daily_utc = value.into();
            assert!(settings.validate().is_err(), "{value}");
        }
    }

    #[test]
    fn enabled_backup_requires_both_paths() {
        let mut config: Config =
            toml::from_str("[backup]\nenabled = true\ndaily_utc = '04:15'\n").expect("backup TOML");
        assert_eq!(config.backup.minute_of_day().expect("TOML time"), 255);
        assert!(config.backup.validate().is_err());
        config.backup.directory = Some("archives".into());
        assert!(config.backup.validate().is_err());
        config.backup.passphrase_file = Some("passphrase".into());
        config.backup.validate().expect("complete settings");
        config.backup.directory = Some(PathBuf::new());
        assert!(config.backup.validate().is_err());
    }
}

/// Native Account entry policy, independent of Operator and Organization authority.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default)]
pub struct AccountSettings {
    /// Permit new registration submits; exact historical confirmation remains available.
    pub registration_enabled: bool,
    /// Deployment-lifetime Account-id digest capacity, equal on every API replica.
    pub used_account_id_limit: u64,
}

/// Optional first Account registration policy for a shared native deployment.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostedPersonalSettings {
    services: Vec<HostedServiceSettings>,
}

/// Hosted Team configuration scoped to one runtime and external allocation.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostedTeamSettings {
    allocation_id: String,
    services: Vec<HostedServiceSettings>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostedServiceSettings {
    hosting_origin: String,
    generation: i64,
    enabled: bool,
    credential_digest: Option<SecretValue>,
}

impl Default for AccountSettings {
    fn default() -> Self {
        Self {
            registration_enabled: true,
            used_account_id_limit: scoplen_store::account_used_ids::DEFAULT_ACCOUNT_ID_CEILING,
        }
    }
}

impl AccountSettings {
    fn apply_environment(&mut self) -> Result<(), ConfigError> {
        if let Some(value) = env_value("SPL_ACCOUNTS_REGISTRATION_ENABLED") {
            self.registration_enabled = value.parse().map_err(|_| {
                ConfigError::Invalid(
                    "SPL_ACCOUNTS_REGISTRATION_ENABLED must be true or false".into(),
                )
            })?;
        }
        if let Some(value) = env_value("SPL_ACCOUNTS_USED_ACCOUNT_ID_LIMIT") {
            self.used_account_id_limit = value.parse().map_err(|_| {
                ConfigError::Invalid(
                    "SPL_ACCOUNTS_USED_ACCOUNT_ID_LIMIT must be a positive integer".into(),
                )
            })?;
        }
        Ok(())
    }

    fn validate(self) -> Result<(), ConfigError> {
        if self.used_account_id_limit == 0 || self.used_account_id_limit.checked_mul(32).is_none() {
            return Err(ConfigError::Invalid(
                "accounts.used_account_id_limit must be positive and its retained byte size must fit uint64".into(),
            ));
        }
        Ok(())
    }
}

/// Organization capability and Account self-service team creation policy.
#[derive(Debug, Clone, Copy)]
pub struct OrganizationSettings {
    /// Whether organization and team functionality is available on this deployment.
    pub enabled: bool,
    /// Permit new teams; existing memberships and creation confirmations remain available.
    pub allow_creation: bool,
}

impl Default for OrganizationSettings {
    fn default() -> Self {
        Self { enabled: true, allow_creation: false }
    }
}

impl<'de> Deserialize<'de> for OrganizationSettings {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize, Default)]
        #[serde(default)]
        struct RawOrganizationSettings {
            enabled: Option<bool>,
            allow_creation: bool,
        }

        let raw = RawOrganizationSettings::deserialize(deserializer)?;
        // Configurations written before the explicit capability flag had no way to disable
        // existing team discovery. Keep those deployments available by default, while allowing
        // a new config to explicitly disable the feature.
        Ok(Self { enabled: raw.enabled.unwrap_or(true), allow_creation: raw.allow_creation })
    }
}

impl OrganizationSettings {
    fn apply_environment(&mut self) -> Result<(), ConfigError> {
        if let Some(value) = env_value("SPL_ORGANIZATIONS_ENABLED") {
            self.enabled = value.parse().map_err(|_| {
                ConfigError::Invalid("SPL_ORGANIZATIONS_ENABLED must be true or false".into())
            })?;
        }
        if let Some(value) = env_value("SPL_ORGANIZATIONS_ALLOW_CREATION") {
            self.allow_creation = value.parse().map_err(|_| {
                ConfigError::Invalid(
                    "SPL_ORGANIZATIONS_ALLOW_CREATION must be true or false".into(),
                )
            })?;
        }
        Ok(())
    }

    fn validate(self) -> Result<(), ConfigError> {
        if self.allow_creation && !self.enabled {
            return Err(ConfigError::Invalid(
                "organizations.allow_creation requires organizations.enabled = true".into(),
            ));
        }
        Ok(())
    }
}

/// Public listener and local data settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ServerSettings {
    /// Address to bind. The default is local-only for a safe first run.
    pub listen_addr: String,
    /// Public port. `8443` avoids a privileged bind during development.
    pub listen_port: u16,
    /// Canonical public DNS name, IPv4 address, or unbracketed IPv6 address.
    pub public_host: String,
    /// Externally reachable HTTPS port, independent of the local listener port.
    pub public_port: u16,
    /// Directory for deployment keys and generated first-run material.
    pub data_dir: PathBuf,
}

impl Default for ServerSettings {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1".into(),
            listen_port: 8443,
            public_host: "localhost".into(),
            public_port: 443,
            data_dir: PathBuf::from("./data"),
        }
    }
}

/// TLS mode for the shared public listener.
#[derive(Debug, Clone, Copy, Deserialize, Default, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    /// Plain HTTP for a trusted TLS-terminating reverse proxy.
    Plain,
    /// Load a certificate and private key from files.
    #[default]
    Files,
    /// Obtain a certificate through TLS-ALPN-01 ACME.
    Acme,
}

/// TLS, ACME, and proxy configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct TlsSettings {
    /// Selected TLS mode.
    pub mode: TlsMode,
    /// PEM certificate chain for `files` mode.
    pub cert_file: Option<PathBuf>,
    /// PEM private key for `files` mode.
    pub key_file: Option<PathBuf>,
    /// Contact address for ACME registration.
    pub acme_email: Option<String>,
    /// Whether ACME requests use the Let's Encrypt production directory.
    ///
    /// Set this to `false` when testing against the staging directory. Production is the
    /// default so a Personal deployment obtains a browser-trusted certificate without an
    /// additional setting.
    pub acme_production: bool,
    /// Proxies trusted to supply forwarded client metadata in `plain` mode.
    pub trusted_proxies: Vec<String>,
}

impl Default for TlsSettings {
    fn default() -> Self {
        Self {
            mode: TlsMode::Plain,
            cert_file: None,
            key_file: None,
            acme_email: None,
            acme_production: true,
            trusted_proxies: Vec::new(),
        }
    }
}

impl std::str::FromStr for TlsMode {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "plain" => Ok(Self::Plain),
            "files" => Ok(Self::Files),
            "acme" => Ok(Self::Acme),
            _ => Err(()),
        }
    }
}

/// Built browser assets served by the API role.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ConsoleSettings {
    /// Serve the standalone Console. Hosted Team Owner approval can still run in its host.
    pub enabled: bool,
    /// Manifest directory, relative to the process working directory when not absolute.
    pub assets_dir: PathBuf,
}

impl Default for ConsoleSettings {
    fn default() -> Self {
        Self { enabled: true, assets_dir: PathBuf::from("web/console/dist") }
    }
}

impl ConsoleSettings {
    fn apply_environment(&mut self) -> Result<(), ConfigError> {
        if let Some(value) = env_value("SPL_CONSOLE_ENABLED") {
            self.enabled = value.parse().map_err(|_| {
                ConfigError::Invalid("SPL_CONSOLE_ENABLED must be true or false".into())
            })?;
        }
        if let Some(value) = env_value("SPL_CONSOLE_ASSETS_DIR") {
            self.assets_dir = PathBuf::from(value);
        }
        Ok(())
    }
}

/// Role names configured for a process.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct RoleSettings {
    /// Names accepted by [`crate::resolve_roles`].
    pub names: Vec<String>,
}

impl Default for RoleSettings {
    fn default() -> Self {
        Self { names: vec!["all".into()] }
    }
}

/// Sync cardinality, object-write body, and per-device write-rate limits.
#[allow(clippy::struct_field_names)]
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct SyncSettings {
    /// Maximum current object identifiers, including tombstones, in one vault.
    pub max_objects_per_vault: u64,
    /// Maximum shared vault memberships visible to one account.
    pub max_shared_vaults_per_account: u64,
    /// Maximum current members in one shared vault.
    pub max_members_per_shared_vault: u64,
    /// Authenticated object-write tokens added to each device bucket per second.
    pub write_requests_per_second: u64,
    /// Maximum object-write tokens held by one device bucket.
    pub write_burst: u64,
    /// Maximum opaque envelope bytes in one object write.
    pub max_envelope_bytes: u64,
    /// Maximum objects in one write batch.
    pub max_batch_objects: u64,
    /// Maximum encoded CBOR bytes in one write batch.
    pub max_batch_bytes: u64,
    /// Maximum stored payload bytes accepted by change, snapshot and history reads.
    pub max_read_envelope_bytes: u64,
    /// Maximum complete encoded read-response bytes, independent of current write limits.
    pub max_read_body_bytes: u64,
}

impl Default for SyncSettings {
    fn default() -> Self {
        let limits = SyncCardinalityLimits::default();
        let write_rate = WriteRateLimits::default();
        let write_body = WriteBodyLimits::default();
        let read_body = ReadBodyLimits::default();
        Self {
            max_objects_per_vault: limits.max_objects_per_vault,
            max_shared_vaults_per_account: limits.max_shared_vaults_per_account,
            max_members_per_shared_vault: limits.max_members_per_shared_vault,
            write_requests_per_second: write_rate.requests_per_second(),
            write_burst: write_rate.burst(),
            max_envelope_bytes: write_body.max_envelope_bytes(),
            max_batch_objects: write_body.max_batch_objects(),
            max_batch_bytes: write_body.max_batch_bytes(),
            max_read_envelope_bytes: read_body.max_envelope_bytes(),
            max_read_body_bytes: read_body.max_body_bytes(),
        }
    }
}

impl SyncSettings {
    fn apply_environment(&mut self) -> Result<(), ConfigError> {
        if let Some(value) = env_value("SPL_SYNC_MAX_OBJECTS_PER_VAULT") {
            self.max_objects_per_vault = value.parse().map_err(|_| {
                ConfigError::Invalid(
                    "SPL_SYNC_MAX_OBJECTS_PER_VAULT must be an unsigned integer".into(),
                )
            })?;
        }
        if let Some(value) = env_value("SPL_SYNC_MAX_SHARED_VAULTS_PER_ACCOUNT") {
            self.max_shared_vaults_per_account = value.parse().map_err(|_| {
                ConfigError::Invalid(
                    "SPL_SYNC_MAX_SHARED_VAULTS_PER_ACCOUNT must be an unsigned integer".into(),
                )
            })?;
        }
        if let Some(value) = env_value("SPL_SYNC_MAX_MEMBERS_PER_SHARED_VAULT") {
            self.max_members_per_shared_vault = value.parse().map_err(|_| {
                ConfigError::Invalid(
                    "SPL_SYNC_MAX_MEMBERS_PER_SHARED_VAULT must be an unsigned integer".into(),
                )
            })?;
        }
        if let Some(value) = env_value("SPL_SYNC_WRITE_REQUESTS_PER_SECOND") {
            self.write_requests_per_second = value.parse().map_err(|_| {
                ConfigError::Invalid(
                    "SPL_SYNC_WRITE_REQUESTS_PER_SECOND must be an unsigned integer".into(),
                )
            })?;
        }
        if let Some(value) = env_value("SPL_SYNC_WRITE_BURST") {
            self.write_burst = value.parse().map_err(|_| {
                ConfigError::Invalid("SPL_SYNC_WRITE_BURST must be an unsigned integer".into())
            })?;
        }
        if let Some(value) = env_value("SPL_SYNC_MAX_ENVELOPE_BYTES") {
            self.max_envelope_bytes = value.parse().map_err(|_| {
                ConfigError::Invalid(
                    "SPL_SYNC_MAX_ENVELOPE_BYTES must be an unsigned integer".into(),
                )
            })?;
        }
        if let Some(value) = env_value("SPL_SYNC_MAX_BATCH_OBJECTS") {
            self.max_batch_objects = value.parse().map_err(|_| {
                ConfigError::Invalid(
                    "SPL_SYNC_MAX_BATCH_OBJECTS must be an unsigned integer".into(),
                )
            })?;
        }
        if let Some(value) = env_value("SPL_SYNC_MAX_BATCH_BYTES") {
            self.max_batch_bytes = value.parse().map_err(|_| {
                ConfigError::Invalid("SPL_SYNC_MAX_BATCH_BYTES must be an unsigned integer".into())
            })?;
        }
        if let Some(value) = env_value("SPL_SYNC_MAX_READ_ENVELOPE_BYTES") {
            self.max_read_envelope_bytes = value.parse().map_err(|_| {
                ConfigError::Invalid(
                    "SPL_SYNC_MAX_READ_ENVELOPE_BYTES must be an unsigned integer".into(),
                )
            })?;
        }
        if let Some(value) = env_value("SPL_SYNC_MAX_READ_BODY_BYTES") {
            self.max_read_body_bytes = value.parse().map_err(|_| {
                ConfigError::Invalid(
                    "SPL_SYNC_MAX_READ_BODY_BYTES must be an unsigned integer".into(),
                )
            })?;
        }
        Ok(())
    }

    pub(crate) fn cardinality_limits(&self) -> SyncCardinalityLimits {
        SyncCardinalityLimits {
            max_objects_per_vault: self.max_objects_per_vault,
            max_shared_vaults_per_account: self.max_shared_vaults_per_account,
            max_members_per_shared_vault: self.max_members_per_shared_vault,
        }
    }

    /// Return validated rate limits for the authenticated sync router.
    pub(crate) fn write_rate_limits(&self) -> Result<WriteRateLimits, ConfigError> {
        WriteRateLimits::new(self.write_requests_per_second, self.write_burst)
            .map_err(ConfigError::Invalid)
    }

    /// Return validated write bounds for the authenticated sync router.
    pub(crate) fn write_body_limits(&self) -> Result<WriteBodyLimits, ConfigError> {
        WriteBodyLimits::new(self.max_envelope_bytes, self.max_batch_objects, self.max_batch_bytes)
            .map_err(ConfigError::Invalid)
    }

    /// Return independent validated budgets for retained sync data.
    pub(crate) fn read_body_limits(&self) -> Result<ReadBodyLimits, ConfigError> {
        ReadBodyLimits::new(self.max_read_envelope_bytes, self.max_read_body_bytes)
            .map_err(ConfigError::Invalid)
    }
}

/// Storage profile selected by a deployment.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct StorageSettings {
    /// `sqlite` is the Personal and Team default; `postgres` is available to database-backed roles.
    pub backend: String,
    /// PostgreSQL connection URL, required when `backend = "postgres"`.
    pub database_url: Option<SecretValue>,
    /// Object storage backend used by recordings, exports, large envelopes, and backups.
    pub object: ObjectStorageSettings,
    /// Key-management backend used for deployment and application data keys.
    pub kms: KmsSettings,
}

impl Default for StorageSettings {
    fn default() -> Self {
        Self {
            backend: "sqlite".into(),
            database_url: None,
            object: ObjectStorageSettings::default(),
            kms: KmsSettings::default(),
        }
    }
}

impl StorageSettings {
    /// Resolve object storage settings against the deployment data directory.
    ///
    /// # Errors
    ///
    /// Returns a configuration error when object storage settings are invalid.
    pub fn object_storage_config(
        &self,
        data_dir: &Path,
    ) -> Result<ObjectStorageConfig, ConfigError> {
        self.object.validate()?;
        match self.object.backend.trim().to_ascii_lowercase().as_str() {
            "filesystem" => Ok(ObjectStorageConfig::Filesystem {
                root: self.object.directory.clone().unwrap_or_else(|| data_dir.join("objects")),
            }),
            "s3" => Ok(ObjectStorageConfig::S3(S3ObjectStorageConfig {
                bucket: self.object.s3_bucket.clone().unwrap_or_default(),
                region: self.object.s3_region.clone(),
                endpoint: self.object.s3_endpoint.clone(),
                access_key_id: self.object.s3_access_key_id.as_ref().map(SecretValue::expose),
                secret_access_key: self
                    .object
                    .s3_secret_access_key
                    .as_ref()
                    .map(SecretValue::expose),
                allow_http: self.object.s3_allow_http,
            })),
            backend => Err(ConfigError::Invalid(format!(
                "storage.object.backend must be filesystem or s3, got {backend:?}"
            ))),
        }
    }

    /// Resolve the local KMS key-file path against the deployment data directory.
    ///
    /// # Errors
    ///
    /// Returns a configuration error when a non-local backend is selected or the path is empty.
    pub fn kms_key_file(&self, data_dir: &Path) -> Result<PathBuf, ConfigError> {
        self.kms.validate()?;
        Ok(self.kms.key_file.clone().unwrap_or_else(|| data_dir.join("deployment.key")))
    }

    /// Resolve the local audit signing-key path against the deployment data directory.
    ///
    /// # Errors
    ///
    /// Returns a configuration error when the KMS backend or configured path is invalid.
    pub fn kms_audit_key_file(&self, data_dir: &Path) -> Result<PathBuf, ConfigError> {
        self.kms.validate()?;
        Ok(self.kms.audit_key_file.clone().unwrap_or_else(|| data_dir.join("audit-signing.key")))
    }
}

/// Key-management backend settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct KmsSettings {
    /// Backend name. Only `local` is supported.
    pub backend: String,
    /// Optional local deployment-key file path.
    pub key_file: Option<PathBuf>,
    /// Optional local audit signing-key file path.
    pub audit_key_file: Option<PathBuf>,
}

impl Default for KmsSettings {
    fn default() -> Self {
        Self { backend: "local".into(), key_file: None, audit_key_file: None }
    }
}

impl KmsSettings {
    fn validate(&self) -> Result<(), ConfigError> {
        if !self.backend.eq_ignore_ascii_case("local") {
            return Err(ConfigError::Invalid(
                "storage.kms.backend must be local until cloud and PKCS#11 adapters are implemented".into(),
            ));
        }
        if self.key_file.as_ref().is_some_and(|path| path.as_os_str().is_empty()) {
            return Err(ConfigError::Invalid("storage.kms.key_file must not be empty".into()));
        }
        if self.audit_key_file.as_ref().is_some_and(|path| path.as_os_str().is_empty()) {
            return Err(ConfigError::Invalid(
                "storage.kms.audit_key_file must not be empty".into(),
            ));
        }
        Ok(())
    }
}

/// Redacted string used for static object-storage credentials.
#[derive(Clone, Deserialize)]
#[serde(transparent)]
pub struct SecretValue(String);

impl SecretValue {
    pub(crate) fn expose(&self) -> String {
        self.0.clone()
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

/// Object storage settings selected independently from the relational backend.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ObjectStorageSettings {
    /// `filesystem` stores objects below `storage.object.directory` or `data_dir/objects`.
    pub backend: String,
    /// Local root directory for the filesystem backend.
    pub directory: Option<PathBuf>,
    /// S3-compatible bucket name.
    pub s3_bucket: Option<String>,
    /// S3 signing region.
    pub s3_region: String,
    /// Optional S3-compatible endpoint.
    pub s3_endpoint: Option<String>,
    /// Optional static S3 access key.
    pub s3_access_key_id: Option<SecretValue>,
    /// Optional static S3 secret key.
    pub s3_secret_access_key: Option<SecretValue>,
    /// Permit HTTP S3 endpoints for local emulators.
    pub s3_allow_http: bool,
}

impl Default for ObjectStorageSettings {
    fn default() -> Self {
        Self {
            backend: "filesystem".into(),
            directory: None,
            s3_bucket: None,
            s3_region: "us-east-1".into(),
            s3_endpoint: None,
            s3_access_key_id: None,
            s3_secret_access_key: None,
            s3_allow_http: false,
        }
    }
}

impl ObjectStorageSettings {
    fn validate(&self) -> Result<(), ConfigError> {
        match self.backend.trim().to_ascii_lowercase().as_str() {
            "filesystem" => {
                if self.directory.as_ref().is_some_and(|directory| directory.as_os_str().is_empty())
                {
                    return Err(ConfigError::Invalid(
                        "storage.object.directory must not be empty".into(),
                    ));
                }
            }
            "s3" => {
                if self.s3_bucket.as_deref().unwrap_or_default().trim().is_empty() {
                    return Err(ConfigError::Invalid(
                        "storage.object.s3_bucket is required for the s3 backend".into(),
                    ));
                }
                if self.s3_region.trim().is_empty() {
                    return Err(ConfigError::Invalid(
                        "storage.object.s3_region must not be empty".into(),
                    ));
                }
                if self.s3_access_key_id.is_some() != self.s3_secret_access_key.is_some() {
                    return Err(ConfigError::Invalid(
                        "storage.object.s3_access_key_id and storage.object.s3_secret_access_key must be supplied together".into(),
                    ));
                }
                if self.s3_access_key_id.as_ref().is_some_and(|value| value.0.is_empty())
                    || self.s3_secret_access_key.as_ref().is_some_and(|value| value.0.is_empty())
                {
                    return Err(ConfigError::Invalid(
                        "storage.object S3 static credentials must not be empty".into(),
                    ));
                }
                if self.s3_endpoint.as_deref().is_some_and(|endpoint| endpoint.trim().is_empty()) {
                    return Err(ConfigError::Invalid(
                        "storage.object.s3_endpoint must not be empty when configured".into(),
                    ));
                }
            }
            backend => {
                return Err(ConfigError::Invalid(format!(
                    "storage.object.backend must be filesystem or s3, got {backend:?}"
                )));
            }
        }
        Ok(())
    }
}

/// Configuration failures with actionable paths.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Configuration file read error.
    #[error("could not read {path}: {source}")]
    Read { path: PathBuf, source: std::io::Error },
    /// Configuration file parse error.
    #[error("could not parse configuration file {path}; check TOML syntax and value types")]
    Parse { path: PathBuf, source: Box<toml::de::Error> },
    /// A value violates a deployment invariant.
    #[error("{0}")]
    Invalid(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_safe_for_local_validation() {
        let config = Config::default();
        config.validate().expect("defaults are valid");
        assert_eq!(config.listen_address(), "127.0.0.1:8443");
        assert_eq!(config.public_origin().expect("public origin"), "https://localhost");
        assert_eq!(config.console.assets_dir, PathBuf::from("web/console/dist"));
        assert!(config.accounts.registration_enabled);
        assert_eq!(config.accounts.used_account_id_limit, 1_048_576);
        assert!(config.organizations.enabled);
        assert!(!config.organizations.allow_creation);
    }

    #[test]
    fn organization_creation_requires_an_explicit_boolean_setting() {
        let config: Config =
            toml::from_str("[organizations]\nenabled = true\nallow_creation = true\n")
                .expect("organization creation policy");
        config.validate().expect("creation policy is valid");
        assert!(config.organizations.enabled);
        assert!(config.organizations.allow_creation);
        let legacy: Config = toml::from_str("[organizations]\nallow_creation = true\n")
            .expect("legacy organization creation policy");
        assert!(legacy.organizations.enabled);
        assert!(legacy.organizations.allow_creation);
        let legacy_closed: Config = toml::from_str("[organizations]\nallow_creation = false\n")
            .expect("legacy organization discovery policy");
        assert!(legacy_closed.organizations.enabled);
        assert!(!legacy_closed.organizations.allow_creation);
        let disabled: Config =
            toml::from_str("[organizations]\nenabled = false\nallow_creation = true\n")
                .expect("disabled organization policy parses");
        assert!(disabled.validate().is_err());
        assert!(toml::from_str::<Config>("[organizations]\nallow_creation = 'true'\n").is_err());
    }

    #[test]
    fn account_settings_preserve_closed_registration_and_validate_retention_capacity() {
        let mut config: Config = toml::from_str(
            "[accounts]\nregistration_enabled = false\nused_account_id_limit = 25\n",
        )
        .expect("Account settings");
        config.validate().expect("closed registration with an admitted capacity");
        assert!(!config.accounts.registration_enabled);
        assert_eq!(config.accounts.used_account_id_limit, 25);
        for invalid in [0, u64::MAX, u64::MAX / 32 + 1] {
            config.accounts.used_account_id_limit = invalid;
            assert!(
                config
                    .validate()
                    .expect_err("invalid retention capacity")
                    .to_string()
                    .contains("accounts.used_account_id_limit")
            );
        }
    }

    #[test]
    fn standalone_console_is_opt_out() {
        assert!(Config::default().console.enabled);
        let config: Config = toml::from_str("[console]\nenabled = false").expect("console TOML");
        assert!(!config.console.enabled);
        assert!(toml::from_str::<Config>("[console]\nenabled = 'no'").is_err());
    }

    #[test]
    fn console_directory_can_be_configured_without_requiring_a_frontend_build() {
        let mut config: Config = toml::from_str("[console]\nassets_dir = 'not-built-yet'\n")
            .expect("parse console settings");
        config.validate().expect("assets are checked independently of API startup");
        assert!(config.console.enabled);
        assert_eq!(config.console.assets_dir, PathBuf::from("not-built-yet"));
        config.console.assets_dir = PathBuf::new();
        assert!(
            config.validate().expect_err("empty path").to_string().contains("console.assets_dir")
        );
    }

    #[test]
    fn public_origin_uses_canonical_host_and_external_port() {
        let mut config = Config::default();
        for (host, port, expected) in [
            ("example.com", 443, "https://example.com"),
            ("example.com", 9443, "https://example.com:9443"),
            ("192.0.2.1", 443, "https://192.0.2.1"),
            ("192.0.2.1", 9443, "https://192.0.2.1:9443"),
            ("2001:db8::1", 443, "https://[2001:db8::1]"),
            ("2001:db8::1", 9443, "https://[2001:db8::1]:9443"),
        ] {
            config.server.public_host = host.into();
            config.server.public_port = port;
            config.server.listen_port = 8443;
            config.validate().expect("canonical public origin");
            assert_eq!(config.public_origin().expect("public origin"), expected);
            config.server.listen_port = 10443;
            assert_eq!(config.public_origin().expect("origin ignores listener"), expected);
        }
    }

    #[test]
    fn public_origin_rejects_invalid_host_and_port() {
        let mut config = Config::default();
        for host in [
            "",
            "EXAMPLE.com",
            "example.com.",
            "https://example.com",
            "example.com:9443",
            "[2001:db8::1]",
            "2001:0db8::1",
            "edge.0x",
            "192.000.2.1",
            "user@example.com",
        ] {
            config.server.public_host = host.into();
            let error = config.validate().expect_err("invalid public host");
            assert!(error.to_string().contains("server.public_host"), "{host}: {error}");
        }
        config.server.public_host = "example.com".into();
        config.server.public_port = 0;
        let error = config.validate().expect_err("zero public port");
        assert!(error.to_string().contains("server.public_port"));
    }

    #[test]
    fn public_origin_settings_parse_from_toml() {
        let config: Config = toml::from_str(
            "[server]\nlisten_port = 8443\npublic_host = '::1'\npublic_port = 9443\n",
        )
        .expect("parse server settings");
        assert_eq!(config.public_origin().expect("public origin"), "https://[::1]:9443");
        assert_eq!(config.listen_address(), "127.0.0.1:8443");
    }

    #[test]
    fn sync_cardinality_settings_validate_below_and_above_defaults() {
        let config: Config = toml::from_str(
            "[sync]\nmax_objects_per_vault = 100001\nmax_shared_vaults_per_account = 1001\nmax_members_per_shared_vault = 2\n",
        )
        .expect("parse sync settings");
        config.validate().expect("supported limits");
        assert_eq!(config.sync.cardinality_limits().max_objects_per_vault, 100_001);
        assert_eq!(config.sync.cardinality_limits().max_shared_vaults_per_account, 1_001);
        assert_eq!(config.sync.cardinality_limits().max_members_per_shared_vault, 2);

        let mut invalid = config.clone();
        invalid.sync.max_objects_per_vault = 0;
        assert!(
            invalid
                .validate()
                .expect_err("zero object limit")
                .to_string()
                .contains("sync.max_objects_per_vault")
        );
        invalid.sync = config.sync.clone();
        invalid.sync.max_shared_vaults_per_account = i64::MAX as u64 + 1;
        assert!(
            invalid
                .validate()
                .expect_err("unrepresentable account limit")
                .to_string()
                .contains("sync.max_shared_vaults_per_account")
        );
        invalid.sync = config.sync.clone();
        invalid.sync.max_members_per_shared_vault = 1_001;
        assert!(
            invalid
                .validate()
                .expect_err("unusable member limit")
                .to_string()
                .contains("epoch publication")
        );
    }

    #[test]
    fn sync_write_rate_settings_validate_and_reach_router_settings() {
        let mut config: Config =
            toml::from_str("[sync]\nwrite_requests_per_second = 1\nwrite_burst = 2\n")
                .expect("parse write rate settings");
        config.validate().expect("minimum write rate");
        let limits = config.sync.write_rate_limits().expect("router settings");
        assert_eq!(limits.requests_per_second(), 1);
        assert_eq!(limits.burst(), 2);

        config.sync.write_requests_per_second = 51;
        config.sync.write_burst = 201;
        config.validate().expect("above-default write rate");
        assert_eq!(config.sync.write_rate_limits().unwrap().requests_per_second(), 51);
        assert_eq!(config.sync.write_rate_limits().unwrap().burst(), 201);

        config.sync.write_requests_per_second = u64::MAX;
        config.sync.write_burst = u64::MAX;
        config.validate().expect("unsigned write rate boundaries");
        config.sync.write_requests_per_second = 0;
        assert!(
            config
                .validate()
                .expect_err("zero refill rate")
                .to_string()
                .contains("sync.write_requests_per_second")
        );
        config.sync.write_requests_per_second = 1;
        config.sync.write_burst = 0;
        assert!(
            config.validate().expect_err("zero burst").to_string().contains("sync.write_burst")
        );
    }

    #[test]
    fn sync_write_body_settings_validate_and_reach_router_settings() {
        let mut config: Config = toml::from_str(
            "[sync]\nmax_envelope_bytes = 2\nmax_batch_objects = 1\nmax_batch_bytes = 100\n",
        )
        .expect("parse write body settings");
        config.validate().expect("lower write bounds");
        let limits = config.sync.write_body_limits().expect("router settings");
        assert_eq!(limits.max_envelope_bytes(), 2);
        assert_eq!(limits.max_batch_objects(), 1);
        assert_eq!(limits.max_batch_bytes(), 100);

        for (name, invalid) in [
            ("max_envelope_bytes", [0, 1, 100]),
            ("max_batch_objects", [2, 0, 100]),
            ("max_batch_bytes", [2, 1, 0]),
            ("max_batch_objects", [2, u64::MAX, 100]),
        ] {
            config.sync.max_envelope_bytes = invalid[0];
            config.sync.max_batch_objects = invalid[1];
            config.sync.max_batch_bytes = invalid[2];
            assert!(config.validate().expect_err("invalid write bound").to_string().contains(name));
        }
        config.sync.max_envelope_bytes = scoplen_sync::MAX_ENVELOPE_BYTES as u64 + 1;
        config.sync.max_batch_objects = scoplen_sync::MAX_BATCH_OBJECTS as u64 + 1;
        config.sync.max_batch_bytes = scoplen_sync::MAX_BATCH_BYTES as u64 + 1;
        config.validate().expect("raised deployment write bounds");
        Config::default().validate().expect("default write bounds");
    }

    #[test]
    fn sync_read_budgets_are_independent_of_write_limits() {
        let mut config: Config = toml::from_str(
            "[sync]\nmax_envelope_bytes = 1\nmax_read_envelope_bytes = 300000\nmax_read_body_bytes = 900000\n",
        ).expect("parse independent read budgets");
        config.validate().expect("retained objects can predate lower write limits");
        let limits = config.sync.read_body_limits().expect("read limits");
        assert_eq!(limits.max_envelope_bytes(), 300_000);
        assert_eq!(limits.max_body_bytes(), 900_000);
        config.sync.max_read_envelope_bytes = 0;
        assert!(config.validate().is_err());
        config.sync.max_read_envelope_bytes = 300_000;
        config.sync.max_read_body_bytes = 0;
        assert!(config.validate().is_err());
        config.sync.max_read_body_bytes = 900_000;
        config.sync.max_read_envelope_bytes = u64::MAX;
        assert!(config.validate().is_err());
    }

    #[test]
    fn acme_requires_a_contact_and_dns_name() {
        let mut config = Config::default();
        config.tls.mode = TlsMode::Acme;
        assert!(config.validate().is_err());
        config.tls.acme_email = Some("operator@example.com".into());
        assert!(config.validate().is_err());
        config.server.public_host = "scoplen.example.com".into();
        config.validate().expect("ACME values are now present");
        config.server.public_port = 9443;
        assert!(
            config
                .validate()
                .expect_err("ACME requires the standard public port")
                .to_string()
                .contains("server.public_port")
        );
    }

    #[test]
    fn certificate_file_mode_requires_both_files() {
        let mut config = Config::default();
        config.tls.mode = TlsMode::Files;
        let error = config.validate().expect_err("missing files must be rejected");
        assert!(error.to_string().contains("cert_file and tls.key_file"));
    }

    #[test]
    fn acme_production_defaults_to_lets_encrypt_production() {
        let config = Config::default();
        assert!(config.tls.acme_production);
    }

    #[test]
    fn unsupported_storage_backends_are_rejected() {
        let mut config = Config::default();
        config.storage.backend = "unknown".into();
        assert!(config.validate_for_roles(&[crate::Role::Worker]).is_err());
        config
            .validate_for_roles(&[crate::Role::Ca, crate::Role::Gateway])
            .expect("database-free roles ignore storage backend");
    }

    #[test]
    fn postgres_backend_requires_a_url_for_every_database_role() {
        let mut config = Config::default();
        config.storage.backend = " PoStGrEs ".into();
        for role in [crate::Role::Api, crate::Role::Edge, crate::Role::Worker] {
            let missing = config
                .validate_for_roles(&[role])
                .expect_err("PostgreSQL requires a connection URL");
            assert!(missing.to_string().contains("storage.database_url"));
        }
        config.storage.database_url = Some(SecretValue("postgres://localhost/scoplen".into()));
        config
            .validate_for_roles(&[crate::Role::Api, crate::Role::Edge, crate::Role::Worker])
            .expect("PostgreSQL database-role configuration is valid");
    }

    #[test]
    fn default_object_storage_uses_a_private_data_subdirectory() {
        let config = Config::default();
        let data_dir = PathBuf::from("/var/lib/scoplen");
        let object = config
            .storage
            .object_storage_config(&data_dir)
            .expect("default filesystem object storage is valid");
        assert!(matches!(
            object,
            scoplen_store::ObjectStorageConfig::Filesystem { root }
                if root == data_dir.join("objects")
        ));
    }

    #[test]
    fn local_kms_defaults_to_the_deployment_key_and_rejects_other_backends() {
        let config = Config::default();
        let data_dir = PathBuf::from("/var/lib/scoplen");
        assert_eq!(
            config.storage.kms_key_file(&data_dir).expect("default local KMS"),
            data_dir.join("deployment.key")
        );
        assert_eq!(
            config.storage.kms_audit_key_file(&data_dir).expect("default audit signer"),
            data_dir.join("audit-signing.key")
        );
        let mut unsupported = config;
        unsupported.storage.kms.backend = "aws-kms".into();
        assert!(unsupported.validate().is_err());
    }

    #[test]
    fn s3_object_storage_configuration_is_validated_and_redacted() {
        let mut config = Config::default();
        config.storage.object.backend = "s3".into();
        config.storage.object.s3_bucket = Some("scoplen-test".into());
        config.storage.object.s3_access_key_id = Some(SecretValue("visible-id".into()));
        config.storage.object.s3_secret_access_key = Some(SecretValue("visible-secret".into()));
        config.storage.object.s3_endpoint = Some("http://127.0.0.1:9000".into());
        config.storage.object.s3_allow_http = true;
        config.validate().expect("complete S3 configuration is valid");
        let debug = format!("{config:?}");
        assert!(!debug.contains("visible-id"));
        assert!(!debug.contains("visible-secret"));

        config.storage.object.s3_secret_access_key = None;
        assert!(config.validate().is_err(), "partial S3 credentials must fail closed");
    }

    #[test]
    fn unknown_object_storage_backend_is_rejected() {
        let mut config = Config::default();
        config.storage.object.backend = "unknown".into();
        let error = config.validate().expect_err("unknown object backend must fail");
        assert!(error.to_string().contains("storage.object.backend"));
    }
}
