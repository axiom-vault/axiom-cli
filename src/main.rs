//! AxiomVault CLI - Command line interface for vault operations.
//!
//! This tool provides a command-line interface for creating, managing,
//! and operating on encrypted vaults.

mod cli;
mod commands;
mod completions;
mod conversions;
mod dispatch;
mod password;
mod private_file;

use anyhow::{anyhow, bail, Result};
use clap::Parser;
use cli::{Cli, Commands};
use std::ffi::OsString;
use tracing::Level;
use tracing_subscriber::FmtSubscriber;

fn main() -> Result<()> {
    let cli = Cli::parse();
    // `axiom agent` builds its own Tokio runtime and tracing subscriber, so it
    // must run before either exists here.
    if matches!(cli.command, Commands::Agent { .. }) {
        return run_agent(agent_args(cli)?);
    }

    if let Some(path) = &cli.password_file {
        password::set_password_file(path.clone());
    }
    // Read before the runtime or any child process exists, so the descriptors
    // are closed again before anything else could inherit them.
    let fd_password_wipe = password::FdPasswordWipe;
    password::read_fd_passwords(cli.password_fd, new_password_fd(&cli.command))?;
    #[cfg(feature = "fuse")]
    let gui_mount = matches!(
        &cli.command,
        Commands::Mount {
            command: cli::MountCommands::Fuse {
                gui_password: true,
                ..
            }
        }
    );

    let level = if cli.verbose {
        Level::DEBUG
    } else {
        Level::INFO
    };

    let subscriber = FmtSubscriber::builder()
        .with_max_level(level)
        .with_target(false)
        .compact()
        .finish();
    tracing::subscriber::set_global_default(subscriber)?;

    let result = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(dispatch::dispatch(cli))
        .map_err(legacy_config_guidance);
    // Explicitly, because the exits below skip destructors.
    drop(fd_password_wipe);
    #[cfg(feature = "fuse")]
    if result
        .as_ref()
        .is_err_and(|error| error.is::<commands::fuse::GuiPasswordCancelled>())
    {
        // The desktop unit must not open another password dialog after Cancel.
        eprintln!("Unlock cancelled; start the desktop service to try again");
        std::process::exit(77);
    }
    #[cfg(feature = "fuse")]
    if gui_mount {
        if let Err(error) = &result {
            // Wrong password, revoked credentials, or configuration errors need
            // attention, not another dialog every time the service retries.
            eprintln!("Desktop mount stopped: {error:#}");
            std::process::exit(78);
        }
    }
    result
}

/// Replace core's refusal of a vault config that embeds OAuth tokens with
/// what the user has to do about it (axiom-cli#22).
fn legacy_config_guidance(error: anyhow::Error) -> anyhow::Error {
    match error.downcast_ref::<axiomvault_common::Error>() {
        Some(axiomvault_common::Error::LegacyConfigCredentials(detail)) => anyhow!(
            "this vault's config still embeds OAuth tokens from an older format, which axiom 2.0 refuses.\n\
             \n\
             Those tokens were stored in the vault config on the storage backend, so revoke or rotate\n\
             them at the provider (Google Drive or Dropbox), then authenticate again with\n\
             `axiom remote gdrive auth` or `axiom remote dropbox auth`.\n\
             \n\
             This version of axiom cannot open, upgrade or migrate this vault. Create a new one with\n\
             `axiom remote gdrive create` or `axiom remote dropbox create` and add your files to it\n\
             from a copy you still have.\n\
             \n\
             Details: {detail}"
        ),
        _ => error,
    }
}

/// The `--new-password-fd` value of the two commands that accept it.
fn new_password_fd(command: &Commands) -> Option<i32> {
    match command {
        Commands::Vault {
            command: cli::VaultCommands::Create {
                new_password_fd, ..
            },
        }
        | Commands::Password {
            command:
                cli::PasswordCommands::Change {
                    new_password_fd, ..
                },
        } => *new_password_fd,
        _ => None,
    }
}

/// The arguments after `axiom agent`. Refuses `--password-file` and
/// `--password-fd`: the agent takes the vault password only from the terminal.
fn agent_args(cli: Cli) -> Result<Vec<OsString>> {
    if cli.password_file.is_some() {
        bail!("`axiom agent` reads the password only from the terminal; --password-file is not accepted");
    }
    if cli.password_fd.is_some() {
        bail!("`axiom agent` reads the password only from the terminal; --password-fd is not accepted");
    }
    match cli.command {
        Commands::Agent { args } => Ok(args),
        _ => bail!("internal error: not an `axiom agent` command"),
    }
}

#[cfg(unix)]
fn run_agent(args: Vec<OsString>) -> Result<()> {
    axiomvault_agent::cli::run("axiom agent", args)
}

#[cfg(not(unix))]
fn run_agent(_args: Vec<OsString>) -> Result<()> {
    bail!("`axiom agent` is supported only on Unix")
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context;

    #[test]
    fn agent_rejects_password_file() {
        let cli = Cli::try_parse_from(["axiom", "--password-file", "f", "agent", "unlock"])
            .expect("should parse");
        let err = agent_args(cli).unwrap_err();
        assert!(err.to_string().contains("--password-file"), "{err}");

        let cli = Cli::try_parse_from(["axiom", "--password-fd", "0", "agent", "unlock"])
            .expect("should parse");
        let err = agent_args(cli).unwrap_err();
        assert!(err.to_string().contains("--password-fd"), "{err}");

        let cli = Cli::try_parse_from(["axiom", "agent", "unlock"]).expect("should parse");
        assert_eq!(agent_args(cli).unwrap(), ["unlock"]);
    }

    #[test]
    fn legacy_config_credentials_give_rotation_guidance() {
        // Shaped like the open paths: core's error under the command's context.
        let refused = Err::<(), _>(axiomvault_common::Error::LegacyConfigCredentials(
            "vault.config embeds OAuth credentials".to_string(),
        ))
        .context("Failed to open vault");
        let err = legacy_config_guidance(refused.unwrap_err());
        let message = err.to_string();
        for expected in [
            "embeds OAuth tokens from an older format",
            "revoke or rotate",
            "`axiom remote gdrive auth`",
            "`axiom remote dropbox auth`",
            "cannot open, upgrade or migrate",
            "Details: vault.config embeds OAuth credentials",
        ] {
            assert!(message.contains(expected), "{message}");
        }

        let other = legacy_config_guidance(anyhow!("Failed to open vault"));
        assert_eq!(other.to_string(), "Failed to open vault");
    }
}
