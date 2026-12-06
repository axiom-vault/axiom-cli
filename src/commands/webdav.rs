#![allow(unused_imports)]
use crate::cli::{ConflictStrategyArg, KdfStrength, RaidModeArg, SyncModeArg};
use crate::conversions::{conflict_strategy_from, sync_mode_from};
use crate::password::{
    display_recovery_words, kdf_params_from, prompt_password, validate_password_strength,
    vault_password,
};
use anyhow::{Context, Result};
use axiomvault_common::{VaultId, VaultPath};
use axiomvault_crypto::recovery::RecoveryKey;
use axiomvault_crypto::KdfParams;
use axiomvault_storage::gdrive::{AuthConfig, AuthManager, GDriveConfig, Tokens};
use axiomvault_storage::{
    create_default_registry, CompositeConfig, CompositeStorageProvider, HealthStatus, RaidMode,
    RaidRebuilder, RebuildConfig, RebuildResult,
};
use axiomvault_sync::{ConflictStrategy, SyncConfig, SyncEngine, SyncMode, SyncState};
use axiomvault_vault::{
    check_migration_needed, check_vault_health, check_vault_structure, MigrationRegistry,
    MigrationStatus, VaultConfig, VaultManager, VaultOperations, VaultVersion,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::info;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

/// Text shown once at startup; stderr only, never routed through tracing or files.
fn credential_notice(username: &str, password: &str) -> String {
    format!("WebDAV username: {username}\nWebDAV password (shown once, not stored): {password}")
}

pub(crate) async fn cmd_webdav(path: &Path, port: u16) -> Result<()> {
    info!("Starting WebDAV server for vault at: {}", path.display());

    let password = vault_password("Enter password: ")?;
    let vault_path = path.to_string_lossy().to_string();

    let manager = VaultManager::new();
    let provider_config = serde_json::json!({
        "root": vault_path
    });

    let session = manager
        .open_vault("local", provider_config, &password)
        .await
        .context("Failed to open vault")?;

    let session = Arc::new(session);

    let config = axiomvault_webdav::WebDavConfig {
        bind_address: "127.0.0.1".to_string(),
        port,
        ..Default::default()
    };

    let server = axiomvault_webdav::WebDavServer::new(session, config);
    let url = server.url();

    // Install the handlers before announcing the server, so a signal sent as
    // soon as the address is printed is not lost.
    #[cfg(unix)]
    let (mut sigint, mut sigterm, mut sighup) = {
        use tokio::signal::unix::{signal, SignalKind};
        (
            signal(SignalKind::interrupt()).context("Failed to install SIGINT handler")?,
            signal(SignalKind::terminate()).context("Failed to install SIGTERM handler")?,
            signal(SignalKind::hangup()).context("Failed to install SIGHUP handler")?,
        )
    };
    let stop = async {
        #[cfg(unix)]
        tokio::select! {
            _ = sigint.recv() => {}
            _ = sigterm.recv() => {}
            _ = sighup.recv() => {}
        }
        #[cfg(not(unix))]
        tokio::signal::ctrl_c()
            .await
            .context("Failed to wait for Ctrl+C")?;
        anyhow::Ok(())
    };

    println!("WebDAV server running at {}/", url);
    let credential = server.credential();
    eprintln!(
        "{}",
        credential_notice(credential.username(), credential.password())
    );
    println!("Press Ctrl+C to stop.");

    // Returning drops the server and, as the runtime shuts down, its
    // connections, which releases the vault session before the process exits.
    tokio::select! {
        res = server.start() => res.map_err(|e| anyhow::anyhow!("WebDAV server error: {}", e)),
        res = stop => {
            res?;
            println!("Stopping WebDAV server");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::credential_notice;

    #[test]
    fn notice_contains_password_once_and_username() {
        let notice = credential_notice("axiomvault", "s3cr3t-pw");
        assert_eq!(notice.matches("s3cr3t-pw").count(), 1);
        assert!(notice.contains("WebDAV password (shown once, not stored): s3cr3t-pw"));
        assert!(notice.contains("axiomvault"));
    }
}
