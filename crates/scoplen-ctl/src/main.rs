// SPDX-License-Identifier: AGPL-3.0-only
//! Deployment diagnostics and explicit local administration operations.

mod auth;
mod backup;
mod diagnostic_http;
mod doctor;

use clap::{Parser, Subcommand};
use std::{path::PathBuf, process::ExitCode, sync::OnceLock};

static PROCESS_LEASE: OnceLock<scoplen_server::deployment_lease::DeploymentLease> = OnceLock::new();

#[derive(Parser)]
#[command(name = "splctl", about = "Scoplen deployment administration")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Export audit verification material for a deployment you operate.
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    #[command(about = "Inspect an existing EvenRel instance before connecting an Organization.")]
    Auth {
        #[command(subcommand)]
        command: auth::Command,
    },
    /// Create, verify or restore an encrypted deployment archive.
    Backup {
        #[command(subcommand)]
        command: backup::Command,
    },
    /// Check configuration and public HTTPS health/readiness without changing deployment state.
    Doctor {
        /// Existing local server configuration, with normal SPL_ environment overrides.
        #[arg(long, default_value = "spl-server.toml", env = "SPL_CONFIG")]
        config: PathBuf,
        /// Add trusted PEM CA certificates to system trust (at most 64 KiB and 16 certificates).
        #[arg(long)]
        ca_certificate: Option<PathBuf>,
    },
    /// Replace a lost or expired first-operator link on this server host.
    Bootstrap {
        /// Explicitly replace only the pending entitlement; completed setup cannot reopen.
        #[arg(long, required = true)]
        reissue_pending: bool,
        /// Local server configuration, including database and key-management settings.
        #[arg(long, default_value = "spl-server.toml", env = "SPL_CONFIG")]
        config: PathBuf,
    },
}

#[derive(Subcommand)]
enum AuditCommand {
    /// Print the existing public Ed25519 audit key.
    VerificationKey {
        /// Existing server configuration.
        #[arg(long, default_value = "spl-server.toml", env = "SPL_CONFIG")]
        config: PathBuf,
        /// The exact public HTTPS origin of the deployment.
        #[arg(long)]
        origin: String,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Audit { command: AuditCommand::VerificationKey { config, origin } } => {
            print_audit_key(&config, &origin)
        }
        Command::Auth { command } => return auth::run(command).await,
        Command::Backup { command } => return backup::run(command).await,
        Command::Doctor { config, ca_certificate } => {
            return if doctor::run(&config, ca_certificate.as_deref()).await {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
        }
        Command::Bootstrap { config, reissue_pending: _ } => run(&config).await,
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("splctl: {error}");
            ExitCode::FAILURE
        }
    }
}

fn print_audit_key(
    path: &std::path::Path,
    origin: &str,
) -> Result<(), scoplen_server::ServerError> {
    use std::io::Write;

    let config = scoplen_server::Config::load(path)?;
    let key = scoplen_server::export_audit_verification_key(&config, origin)?;
    writeln!(std::io::stdout().lock(), "{key}")?;
    Ok(())
}

async fn run(path: &std::path::Path) -> Result<(), scoplen_server::ServerError> {
    let config = scoplen_server::Config::load(path)?;
    let lease = scoplen_server::admit_local_deployment(&config)?;
    PROCESS_LEASE.get_or_init(|| lease);
    let disclosure = scoplen_server::reissue_operator_setup(&config).await?;
    println!("one-time operator setup link (keep private): {}", disclosure.expose_link().as_str());
    Ok(())
}
