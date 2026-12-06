use clap::{Parser, Subcommand, ValueEnum};
use clap_complete::Shell;
use std::ffi::OsString;
use std::path::PathBuf;

/// KDF strength level for key derivation.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum KdfStrength {
    /// Fast key derivation, lower security margin.
    Interactive,
    /// Balanced key derivation (default).
    Moderate,
    /// Slow key derivation, maximum security margin.
    Sensitive,
}

/// Conflict resolution strategy for sync operations.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum ConflictStrategyArg {
    /// Keep both local and remote versions.
    KeepBoth,
    /// Prefer the local version.
    PreferLocal,
    /// Prefer the remote version.
    PreferRemote,
}

/// Sync mode for vault synchronisation.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum SyncModeArg {
    /// Sync only when explicitly triggered.
    Manual,
    /// Sync on file changes.
    OnDemand,
    /// Sync at a fixed interval.
    Periodic,
    /// Combine on-demand and periodic sync.
    Hybrid,
}

/// RAID mode for CLI configuration.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum RaidModeArg {
    /// Mirror (RAID 1): replicate to all backends.
    Mirror,
    /// Erasure coding (RAID 5/6): Reed-Solomon sharding.
    Erasure,
}

#[derive(Parser)]
#[command(name = "axiom")]
#[command(about = "AxiomVault - Encrypted vault management")]
#[command(
    version = option_env!("AXIOM_VERSION")
        .or(option_env!("AXIOMVAULT_VERSION"))
        .unwrap_or(env!("CARGO_PKG_VERSION"))
)]
pub(crate) struct Cli {
    /// Enable verbose logging.
    #[arg(short, long)]
    pub(crate) verbose: bool,
    /// Read the password that opens an existing vault from PATH instead of
    /// prompting. PATH must be a regular file with no group or other
    /// permissions (`chmod 600`); one trailing newline is stripped. Unix only.
    /// New passwords are prompted, or read with --new-password-fd where offered.
    #[arg(long, global = true, value_name = "PATH")]
    pub(crate) password_file: Option<PathBuf>,
    /// Read the password that opens an existing vault from the inherited
    /// file descriptor FD (0 is standard input) instead of prompting. Read to
    /// end of input; one trailing newline is stripped. Unix only.
    #[arg(
        long,
        global = true,
        value_name = "FD",
        conflicts_with = "password_file",
        value_parser = clap::value_parser!(i32).range(0..)
    )]
    pub(crate) password_fd: Option<i32>,
    #[command(subcommand)]
    pub(crate) command: Commands,
}

#[derive(Subcommand)]
pub(crate) enum Commands {
    /// Vault lifecycle and maintenance commands.
    Vault {
        #[command(subcommand)]
        command: VaultCommands,
    },
    /// File and directory operations inside a vault.
    File {
        #[command(subcommand)]
        command: FileCommands,
    },
    /// Password management commands.
    Password {
        #[command(subcommand)]
        command: PasswordCommands,
    },
    /// Recovery key commands.
    Recovery {
        #[command(subcommand)]
        command: RecoveryCommands,
    },
    /// Hardware-key commands backed by YubiKey challenge-response bytes.
    HardwareKey {
        #[command(subcommand)]
        command: HardwareKeyCommands,
    },
    /// Remote provider commands.
    Remote {
        #[command(subcommand)]
        command: RemoteCommands,
    },
    /// Vault synchronisation commands.
    Sync {
        #[command(subcommand)]
        command: SyncCommands,
    },
    /// RAID backend and redundancy commands.
    Raid {
        #[command(subcommand)]
        command: RaidCommands,
    },
    /// Mount the vault through supported access methods.
    Mount {
        #[command(subcommand)]
        command: MountCommands,
    },
    /// Run the key-holding agent for MCP/LLM access (serve, unlock, lock, status).
    ///
    /// Everything after `agent` is passed to the agent unchanged; see
    /// `axiom agent --help`.
    #[command(disable_help_flag = true)]
    Agent {
        /// Agent command and its arguments.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<OsString>,
    },
    /// Generate shell completions.
    Completions {
        /// Shell to generate completions for.
        #[arg(value_enum)]
        shell: Shell,
        /// Install completions to the standard location for the shell.
        #[arg(long)]
        install: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum VaultCommands {
    /// Create a new vault.
    Create {
        /// Vault name. The vault ID is this name plus a random suffix.
        #[arg(short, long)]
        name: String,
        /// Path to store the vault.
        #[arg(short, long)]
        path: PathBuf,
        /// KDF strength level.
        #[arg(short, long, value_enum, default_value_t = KdfStrength::Moderate)]
        strength: KdfStrength,
        /// Write the recovery key to this new file (mode 0600) instead of
        /// printing it. An existing file is never overwritten.
        #[arg(long, value_name = "FILE")]
        recovery_out: Option<PathBuf>,
        /// Read the new vault's password from the inherited file descriptor
        /// FD (0 is standard input) instead of prompting twice. Read to end
        /// of input; one trailing newline is stripped. Unix only.
        #[arg(long, value_name = "FD", value_parser = clap::value_parser!(i32).range(0..))]
        new_password_fd: Option<i32>,
    },
    /// Open an existing vault and start interactive session.
    Open {
        /// Path to the vault.
        #[arg(short, long)]
        path: PathBuf,
    },
    /// Show vault information.
    Info {
        /// Path to the vault.
        #[arg(short, long)]
        path: PathBuf,
    },
    /// Check vault health and integrity.
    Check {
        /// Path to the vault.
        #[arg(short, long)]
        path: PathBuf,
        /// Run shallow check only (no password required).
        #[arg(long)]
        shallow: bool,
    },
    /// Find vaults under a directory and show their unverified plaintext
    /// header (id, version, provider). No password is needed: the values are
    /// not authenticated and a crafted vault.config can show anything.
    List {
        /// Directory to search (repeatable).
        #[arg(long, value_name = "DIR", required = true)]
        root: Vec<PathBuf>,
        /// Maximum directory depth below each root (the root is depth 0).
        #[arg(long, default_value_t = 3)]
        depth: usize,
        /// Print JSON instead of a tab-separated table.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum FileCommands {
    /// List contents of a vault directory.
    List {
        /// Path to the vault.
        #[arg(short = 'p', long)]
        vault_path: PathBuf,
        /// Directory within vault (default: root).
        #[arg(short, long, default_value = "/")]
        dir: String,
    },
    /// Add a file or directory tree to the vault.
    Add {
        /// Path to the vault.
        #[arg(short = 'p', long)]
        vault_path: PathBuf,
        /// Source file or directory to add.
        #[arg(short, long)]
        source: PathBuf,
        /// Destination path in vault. When the source is a directory this is
        /// the destination directory and relative source paths are appended.
        #[arg(short, long)]
        dest: String,
    },
    /// Extract a file from the vault.
    Extract {
        /// Path to the vault.
        #[arg(short = 'p', long)]
        vault_path: PathBuf,
        /// Source path in vault.
        #[arg(short, long)]
        source: String,
        /// Destination file path.
        #[arg(short, long)]
        dest: PathBuf,
    },
    /// Create a directory in the vault.
    Mkdir {
        /// Path to the vault.
        #[arg(short = 'p', long)]
        vault_path: PathBuf,
        /// Directory path to create.
        #[arg(short, long)]
        dir: String,
    },
    /// Remove a file from the vault.
    Remove {
        /// Path to the vault.
        #[arg(short = 'p', long)]
        vault_path: PathBuf,
        /// Path to remove.
        #[arg(short = 'f', long)]
        file: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum PasswordCommands {
    /// Change vault password.
    Change {
        /// Path to the vault.
        #[arg(short, long)]
        path: PathBuf,
        /// Read the new password from the inherited file descriptor FD (0 is
        /// standard input) instead of prompting twice. Read to end of input;
        /// one trailing newline is stripped. Unix only.
        #[arg(long, value_name = "FD", value_parser = clap::value_parser!(i32).range(0..))]
        new_password_fd: Option<i32>,
    },
    /// Reset vault password using recovery key words.
    Reset {
        /// Path to the vault.
        #[arg(short, long)]
        path: PathBuf,
    },
}

#[derive(Subcommand)]
pub(crate) enum RecoveryCommands {
    /// Show recovery key for a vault (requires password).
    ShowKey {
        /// Path to the vault.
        #[arg(short, long)]
        path: PathBuf,
    },
}

#[derive(Subcommand)]
pub(crate) enum HardwareKeyCommands {
    /// Enroll a YubiKey challenge-response for a local vault (prompted, hex:..., at least 16 bytes).
    Enroll {
        /// Path to the vault.
        #[arg(short, long)]
        path: PathBuf,
        /// Optional human-readable label for the enrolled device.
        #[arg(long)]
        label: Option<String>,
        /// Optional device identifier or slot hint.
        #[arg(long)]
        key_id: Option<String>,
    },
    /// Show whether a local vault has a hardware key enrolled.
    Status {
        /// Path to the vault.
        #[arg(short, long)]
        path: PathBuf,
    },
    /// Remove the enrolled hardware key from a local vault.
    Remove {
        /// Path to the vault.
        #[arg(short, long)]
        path: PathBuf,
    },
    /// Verify a prompted hardware-key response (hex:..., at least 16 bytes) against a local vault.
    Test {
        /// Path to the vault.
        #[arg(short, long)]
        path: PathBuf,
    },
    /// Open a local vault with a prompted hardware-key response (hex:..., at least 16 bytes) instead of a password.
    Open {
        /// Path to the vault.
        #[arg(short, long)]
        path: PathBuf,
    },
}

#[derive(Subcommand)]
pub(crate) enum RemoteCommands {
    /// Google Drive remote commands.
    Gdrive {
        #[command(subcommand)]
        command: GdriveCommands,
    },
    /// Dropbox remote commands.
    Dropbox {
        #[command(subcommand)]
        command: DropboxCommands,
    },
    /// iCloud Drive remote commands.
    Icloud {
        #[command(subcommand)]
        command: IcloudCommands,
    },
}

#[derive(Subcommand)]
pub(crate) enum GdriveCommands {
    /// Authenticate with Google Drive and get tokens.
    Auth {
        /// Optional custom client ID.
        #[arg(long)]
        client_id: Option<String>,
        /// Optional custom client secret.
        #[arg(long)]
        client_secret: Option<String>,
        /// Path to save tokens (JSON file) (default: `<config dir>/axiomvault/gdrive-tokens.json`).
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Create a vault on Google Drive.
    Create {
        /// Vault name. The vault ID is this name plus a random suffix.
        #[arg(short, long)]
        name: String,
        /// Google Drive folder ID where vault will be stored.
        #[arg(short, long)]
        folder_id: String,
        /// Path to tokens file (default: `<config dir>/axiomvault/gdrive-tokens.json`).
        #[arg(short, long)]
        tokens: Option<PathBuf>,
        /// Client ID for refreshing tokens from a token file that does not hold one.
        #[arg(long)]
        client_id: Option<String>,
        /// KDF strength level.
        #[arg(short, long, value_enum, default_value_t = KdfStrength::Moderate)]
        strength: KdfStrength,
    },
    /// Open a vault on Google Drive.
    Open {
        /// Google Drive folder ID where vault is stored.
        #[arg(short, long)]
        folder_id: String,
        /// Path to tokens file (default: `<config dir>/axiomvault/gdrive-tokens.json`).
        #[arg(short, long)]
        tokens: Option<PathBuf>,
        /// Client ID for refreshing tokens from a token file that does not hold one.
        #[arg(long)]
        client_id: Option<String>,
    },
}

#[derive(Subcommand)]
pub(crate) enum DropboxCommands {
    /// Authenticate with Dropbox and get tokens.
    Auth {
        #[arg(long)]
        app_key: Option<String>,
        #[arg(long)]
        app_secret: Option<String>,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Create a vault on Dropbox.
    Create {
        #[arg(short, long)]
        name: String,
        #[arg(short = 'r', long)]
        root_path: String,
        #[arg(short, long)]
        tokens: PathBuf,
        #[arg(short, long, value_enum, default_value_t = KdfStrength::Moderate)]
        strength: KdfStrength,
    },
    /// Open a vault on Dropbox.
    Open {
        #[arg(short = 'r', long)]
        root_path: String,
        #[arg(short, long)]
        tokens: PathBuf,
    },
}

#[derive(Subcommand)]
pub(crate) enum IcloudCommands {
    /// Create a vault on iCloud Drive.
    Create {
        /// Vault name/identifier.
        #[arg(short, long)]
        name: String,
        /// Optional custom iCloud Drive root path override.
        #[arg(short = 'r', long)]
        root_path: Option<PathBuf>,
        /// Optional subfolder within iCloud Drive for the vault.
        #[arg(long)]
        subfolder: Option<String>,
        /// KDF strength level.
        #[arg(short, long, value_enum, default_value_t = KdfStrength::Moderate)]
        strength: KdfStrength,
    },
    /// Open a vault on iCloud Drive.
    Open {
        /// Optional custom iCloud Drive root path override.
        #[arg(short = 'r', long)]
        root_path: Option<PathBuf>,
        /// Optional subfolder within iCloud Drive for the vault.
        #[arg(long)]
        subfolder: Option<String>,
    },
}

#[derive(Subcommand)]
pub(crate) enum SyncCommands {
    /// Sync vault with remote storage.
    Run {
        /// Path to the vault.
        #[arg(short = 'p', long)]
        vault_path: PathBuf,
        /// Conflict resolution strategy.
        #[arg(short, long, value_enum, default_value_t = ConflictStrategyArg::KeepBoth)]
        strategy: ConflictStrategyArg,
    },
    /// Show sync status for the vault.
    Status {
        /// Path to the vault.
        #[arg(short = 'p', long)]
        vault_path: PathBuf,
    },
    /// List sync conflicts.
    Conflicts {
        /// Path to the vault.
        #[arg(short = 'p', long)]
        vault_path: PathBuf,
    },
    /// Resolve a sync conflict for a specific file.
    Resolve {
        /// Path to the vault.
        #[arg(short = 'p', long)]
        vault_path: PathBuf,
        /// File path in vault to resolve.
        #[arg(short, long)]
        file: String,
        /// Resolution strategy.
        #[arg(short, long, value_enum)]
        strategy: ConflictStrategyArg,
    },
    /// Configure sync mode for the vault.
    Configure {
        /// Path to the vault.
        #[arg(short = 'p', long)]
        vault_path: PathBuf,
        /// Sync mode.
        #[arg(short, long, value_enum)]
        mode: SyncModeArg,
        /// Interval in seconds for periodic sync (required for periodic/hybrid modes).
        #[arg(short, long)]
        interval: Option<u64>,
    },
}

#[derive(Subcommand)]
pub(crate) enum RaidCommands {
    /// Add a storage backend to the RAID pool.
    AddBackend {
        /// Path to the vault.
        #[arg(short = 'p', long)]
        vault_path: PathBuf,
        /// Provider type (local, gdrive, dropbox, onedrive, icloud).
        #[arg(short = 't', long)]
        provider: String,
        /// Provider configuration as a JSON string.
        #[arg(short, long)]
        config: String,
    },
    /// Remove a storage backend from the RAID pool.
    RemoveBackend {
        /// Path to the vault.
        #[arg(short = 'p', long)]
        vault_path: PathBuf,
        /// Index of the backend to remove (shown in raid status).
        #[arg(short, long)]
        index: usize,
    },
    /// Show RAID status: mode, backends, health, and shard distribution.
    Status {
        /// Path to the vault.
        #[arg(short = 'p', long)]
        vault_path: PathBuf,
    },
    /// Rebuild missing shards on a target backend.
    Rebuild {
        /// Path to the vault.
        #[arg(short = 'p', long)]
        vault_path: PathBuf,
        /// Target backend index to rebuild (defaults to first degraded backend).
        #[arg(short = 't', long)]
        target: Option<usize>,
    },
    /// Configure or change the RAID mode.
    Configure {
        /// Path to the vault.
        #[arg(short = 'p', long)]
        vault_path: PathBuf,
        /// RAID mode.
        #[arg(long, value_enum)]
        mode: RaidModeArg,
        /// Number of data shards (required for erasure mode).
        #[arg(short = 'k', long)]
        data_shards: Option<usize>,
        /// Number of parity shards (required for erasure mode).
        #[arg(short = 'm', long)]
        parity_shards: Option<usize>,
    },
}

#[cfg(feature = "fuse")]
#[derive(clap::Args)]
pub(crate) struct FuseSource {
    /// Local vault directory (mutually exclusive with --folder-id).
    #[arg(
        short,
        long,
        required_unless_present = "folder_id",
        conflicts_with = "folder_id"
    )]
    pub(crate) path: Option<PathBuf>,
    /// Google Drive folder containing the encrypted vault.
    #[arg(long, required_unless_present = "path")]
    pub(crate) folder_id: Option<String>,
    /// OAuth token file (defaults to the existing Google Drive CLI token file).
    #[arg(long, requires = "folder_id", conflicts_with = "path")]
    pub(crate) tokens: Option<PathBuf>,
    /// OAuth client ID for legacy token files without a saved client ID.
    #[arg(long, requires = "folder_id", conflicts_with = "path")]
    pub(crate) client_id: Option<String>,
}

#[derive(Subcommand)]
pub(crate) enum MountCommands {
    /// Serve vault contents over WebDAV on the loopback interface.
    Webdav {
        /// Path to the vault.
        #[arg(short, long)]
        path: PathBuf,
        /// Port to listen on (default: 8080).
        #[arg(long, default_value_t = 8080)]
        port: u16,
    },
    /// List the current user's running WebDAV servers and FUSE mounts (Linux, macOS).
    List {
        /// Print JSON instead of a tab-separated table.
        #[arg(long)]
        json: bool,
    },
    #[cfg(feature = "fuse")]
    /// Mount vault contents as a FUSE filesystem.
    Fuse {
        #[command(flatten)]
        source: FuseSource,
        /// Ask for the password with KDE's kdialog (Linux desktop only).
        /// The password is never saved; cancellation suppresses service restart.
        #[arg(long, conflicts_with_all = ["password_file", "password_fd"])]
        gui_password: bool,
        /// Directory where the vault should be mounted.
        #[arg(value_name = "MOUNT_POINT")]
        mount_point: PathBuf,
        /// Allow users other than the owner to access the mount.
        #[arg(long)]
        allow_other: bool,
        /// Mount the vault read-only.
        #[arg(long)]
        read_only: bool,
        /// Disable kernel default permission checks.
        #[arg(long)]
        no_default_permissions: bool,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_fd_flags_parse_only_where_they_apply() {
        for args in [
            vec![
                "axiom",
                "--password-fd",
                "0",
                "vault",
                "open",
                "--path",
                "/v",
            ],
            vec![
                "axiom",
                "vault",
                "open",
                "--path",
                "/v",
                "--password-fd",
                "3",
            ],
            vec![
                "axiom",
                "vault",
                "create",
                "--name",
                "n",
                "--path",
                "/v",
                "--new-password-fd",
                "0",
            ],
            vec![
                "axiom",
                "password",
                "change",
                "--path",
                "/v",
                "--password-fd",
                "0",
                "--new-password-fd",
                "3",
            ],
        ] {
            assert!(Cli::try_parse_from(&args).is_ok(), "{args:?}");
        }
        for args in [
            // One source for the existing password.
            vec![
                "axiom",
                "--password-fd",
                "0",
                "--password-file",
                "/f",
                "vault",
                "open",
                "--path",
                "/v",
            ],
            vec![
                "axiom",
                "--password-fd",
                "-1",
                "vault",
                "open",
                "--path",
                "/v",
            ],
            vec![
                "axiom",
                "--password-fd",
                "x",
                "vault",
                "open",
                "--path",
                "/v",
            ],
            // New passwords for a reset and for cloud vaults stay interactive.
            vec![
                "axiom",
                "password",
                "reset",
                "--path",
                "/v",
                "--new-password-fd",
                "0",
            ],
            vec![
                "axiom",
                "vault",
                "open",
                "--path",
                "/v",
                "--new-password-fd",
                "0",
            ],
            vec![
                "axiom",
                "--new-password-fd",
                "0",
                "vault",
                "create",
                "--name",
                "n",
                "--path",
                "/v",
            ],
        ] {
            assert!(Cli::try_parse_from(&args).is_err(), "{args:?}");
        }
    }

    #[cfg(feature = "fuse")]
    #[test]
    fn fuse_gui_password_conflicts_with_password_fd() {
        let args = [
            "axiom",
            "mount",
            "fuse",
            "--path",
            "/fixture",
            "--gui-password",
            "--password-fd",
            "0",
            "/mount",
        ];
        assert!(Cli::try_parse_from(args).is_err());
    }

    #[cfg(feature = "fuse")]
    #[test]
    fn fuse_accepts_local_or_gdrive_and_rejects_ambiguous_sources() {
        for args in [
            vec!["axiom", "mount", "fuse", "--path", "/fixture", "/mount"],
            vec![
                "axiom",
                "mount",
                "fuse",
                "--folder-id",
                "fixture",
                "--tokens",
                "/fixture-tokens",
                "--gui-password",
                "/mount",
            ],
        ] {
            assert!(Cli::try_parse_from(&args).is_ok(), "{args:?}");
        }
        for args in [
            vec!["axiom", "mount", "fuse", "/mount"],
            vec![
                "axiom",
                "mount",
                "fuse",
                "--path",
                "/fixture",
                "--folder-id",
                "fixture",
                "/mount",
            ],
            vec![
                "axiom",
                "mount",
                "fuse",
                "--path",
                "/fixture",
                "--tokens",
                "/fixture-tokens",
                "/mount",
            ],
            vec![
                "axiom",
                "mount",
                "fuse",
                "--path",
                "/fixture",
                "--gui-password",
                "--password-file",
                "/fixture-password",
                "/mount",
            ],
        ] {
            assert!(Cli::try_parse_from(&args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn parses_grouped_vault_create_command() {
        let cli = Cli::try_parse_from([
            "axiom", "vault", "create", "--name", "MyVault", "--path", "./vault",
        ])
        .expect("vault create should parse");

        match cli.command {
            Commands::Vault {
                command: VaultCommands::Create { name, path, .. },
            } => {
                assert_eq!(name, "MyVault");
                assert_eq!(path, PathBuf::from("./vault"));
            }
            _ => panic!("unexpected command tree"),
        }
    }

    #[test]
    fn parses_grouped_remote_gdrive_auth_command() {
        let cli = Cli::try_parse_from([
            "axiom",
            "remote",
            "gdrive",
            "auth",
            "--output",
            "tokens.json",
        ])
        .expect("remote gdrive auth should parse");

        match cli.command {
            Commands::Remote {
                command:
                    RemoteCommands::Gdrive {
                        command: GdriveCommands::Auth { output, .. },
                    },
            } => assert_eq!(output, Some(PathBuf::from("tokens.json"))),
            _ => panic!("unexpected command tree"),
        }
    }

    #[test]
    fn parses_grouped_remote_dropbox_auth_command() {
        let cli = Cli::try_parse_from([
            "axiom",
            "remote",
            "dropbox",
            "auth",
            "--output",
            "dropbox-tokens.json",
        ])
        .expect("remote dropbox auth should parse");

        match cli.command {
            Commands::Remote {
                command:
                    RemoteCommands::Dropbox {
                        command: DropboxCommands::Auth { output, .. },
                    },
            } => assert_eq!(output, PathBuf::from("dropbox-tokens.json")),
            _ => panic!("unexpected command tree"),
        }
    }

    #[test]
    fn parses_grouped_remote_dropbox_create_command() {
        let cli = Cli::try_parse_from([
            "axiom",
            "remote",
            "dropbox",
            "create",
            "--name",
            "CloudVault",
            "--root-path",
            "/AxiomVault",
            "--tokens",
            "dropbox-tokens.json",
        ])
        .expect("remote dropbox create should parse");

        match cli.command {
            Commands::Remote {
                command:
                    RemoteCommands::Dropbox {
                        command:
                            DropboxCommands::Create {
                                name,
                                root_path,
                                tokens,
                                strength: KdfStrength::Moderate,
                            },
                    },
            } => {
                assert_eq!(name, "CloudVault");
                assert_eq!(root_path, "/AxiomVault");
                assert_eq!(tokens, PathBuf::from("dropbox-tokens.json"));
            }
            _ => panic!("unexpected command tree"),
        }
    }

    #[test]
    fn parses_grouped_remote_dropbox_open_command() {
        let cli = Cli::try_parse_from([
            "axiom",
            "remote",
            "dropbox",
            "open",
            "--root-path",
            "/AxiomVault",
            "--tokens",
            "dropbox-tokens.json",
        ])
        .expect("remote dropbox open should parse");

        match cli.command {
            Commands::Remote {
                command:
                    RemoteCommands::Dropbox {
                        command: DropboxCommands::Open { root_path, tokens },
                    },
            } => {
                assert_eq!(root_path, "/AxiomVault");
                assert_eq!(tokens, PathBuf::from("dropbox-tokens.json"));
            }
            _ => panic!("unexpected command tree"),
        }
    }

    #[test]
    fn parses_grouped_remote_icloud_create_command() {
        let cli = Cli::try_parse_from([
            "axiom",
            "remote",
            "icloud",
            "create",
            "--name",
            "CloudVault",
            "--root-path",
            "./icloud-root",
            "--subfolder",
            "AxiomVault",
        ])
        .expect("remote icloud create should parse");

        match cli.command {
            Commands::Remote {
                command:
                    RemoteCommands::Icloud {
                        command:
                            IcloudCommands::Create {
                                name,
                                root_path,
                                subfolder,
                                strength: KdfStrength::Moderate,
                            },
                    },
            } => {
                assert_eq!(name, "CloudVault");
                assert_eq!(root_path, Some(PathBuf::from("./icloud-root")));
                assert_eq!(subfolder.as_deref(), Some("AxiomVault"));
            }
            _ => panic!("unexpected command tree"),
        }
    }

    #[test]
    fn parses_grouped_remote_icloud_open_command() {
        let cli = Cli::try_parse_from([
            "axiom",
            "remote",
            "icloud",
            "open",
            "--subfolder",
            "AxiomVault",
        ])
        .expect("remote icloud open should parse");

        match cli.command {
            Commands::Remote {
                command:
                    RemoteCommands::Icloud {
                        command:
                            IcloudCommands::Open {
                                root_path,
                                subfolder,
                            },
                    },
            } => {
                assert_eq!(root_path, None);
                assert_eq!(subfolder.as_deref(), Some("AxiomVault"));
            }
            _ => panic!("unexpected command tree"),
        }
    }

    #[test]
    fn parses_grouped_mount_webdav_command() {
        let cli = Cli::try_parse_from([
            "axiom", "mount", "webdav", "--path", "./vault", "--port", "9090",
        ])
        .expect("mount webdav should parse");

        match cli.command {
            Commands::Mount {
                command: MountCommands::Webdav { path, port },
            } => {
                assert_eq!(path, PathBuf::from("./vault"));
                assert_eq!(port, 9090);
            }
            _ => panic!("unexpected command tree"),
        }
    }

    #[test]
    fn parses_grouped_hardware_key_enroll_command() {
        let cli = Cli::try_parse_from([
            "axiom",
            "hardware-key",
            "enroll",
            "--path",
            "./vault",
            "--label",
            "desk-key",
            "--key-id",
            "slot-2",
        ])
        .expect("hardware-key enroll should parse");

        match cli.command {
            Commands::HardwareKey {
                command:
                    HardwareKeyCommands::Enroll {
                        path,
                        label,
                        key_id,
                    },
            } => {
                assert_eq!(path, PathBuf::from("./vault"));
                assert_eq!(label.as_deref(), Some("desk-key"));
                assert_eq!(key_id.as_deref(), Some("slot-2"));
            }
            _ => panic!("unexpected command tree"),
        }
    }

    #[test]
    fn parses_grouped_hardware_key_open_command() {
        let cli = Cli::try_parse_from(["axiom", "hardware-key", "open", "--path", "./vault"])
            .expect("hardware-key open should parse");

        match cli.command {
            Commands::HardwareKey {
                command: HardwareKeyCommands::Open { path },
            } => assert_eq!(path, PathBuf::from("./vault")),
            _ => panic!("unexpected command tree"),
        }
    }

    #[test]
    fn vault_list_requires_root() {
        let err = Cli::try_parse_from(["axiom", "vault", "list"])
            .err()
            .expect("vault list without --root must fail");
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
        assert!(err.to_string().contains("--root <DIR>"));
    }

    #[test]
    fn parses_vault_list_and_mount_list() {
        let cli = Cli::try_parse_from([
            "axiom", "vault", "list", "--root", "/a", "--root", "/b", "--json",
        ])
        .expect("vault list should parse");
        match cli.command {
            Commands::Vault {
                command: VaultCommands::List { root, depth, json },
            } => {
                assert_eq!(root, vec![PathBuf::from("/a"), PathBuf::from("/b")]);
                assert_eq!(depth, 3);
                assert!(json);
            }
            _ => panic!("unexpected command tree"),
        }

        let cli = Cli::try_parse_from(["axiom", "mount", "list"]).expect("mount list should parse");
        assert!(matches!(
            cli.command,
            Commands::Mount {
                command: MountCommands::List { json: false }
            }
        ));
    }

    fn agent_args(argv: &[&str]) -> Vec<OsString> {
        match Cli::try_parse_from(argv)
            .expect("agent command should parse")
            .command
        {
            Commands::Agent { args } => args,
            _ => panic!("unexpected command tree"),
        }
    }

    #[test]
    fn agent_passes_arguments_through_verbatim() {
        assert_eq!(
            agent_args(&["axiom", "agent", "unlock", "--expect-uid", "1000"]),
            ["unlock", "--expect-uid", "1000"]
        );
        assert_eq!(
            agent_args(&["axiom", "agent", "serve", "--vault", "/v", "--allow-writes"]),
            ["serve", "--vault", "/v", "--allow-writes"]
        );
        assert!(agent_args(&["axiom", "agent"]).is_empty());
    }

    #[test]
    fn agent_help_reaches_the_agent() {
        assert_eq!(agent_args(&["axiom", "agent", "--help"]), ["--help"]);
        assert_eq!(agent_args(&["axiom", "agent", "-h"]), ["-h"]);
        assert_eq!(
            agent_args(&["axiom", "agent", "unlock", "--help"]),
            ["unlock", "--help"]
        );
    }
}
