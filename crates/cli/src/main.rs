use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use qrcode::QrCode;
use qrcode::render::unicode;
use std::io::{self, Write};
use std::path::PathBuf;
use std::time::Duration;
use tele2drive_app::Tele2DriveApp;
use tele2drive_core::VirtualPath;
use tele2drive_core::traits::{ChunkCipher, CredentialStore};
use tele2drive_fs::VirtualFs;
use tele2drive_telegram::QrLoginStep;
use tokio_util::sync::CancellationToken;

#[derive(Parser)]
#[command(
    name = "tele2drive",
    version,
    about = "Cross-platform Telegram-backed virtual drive (Rust / FUSE 3 / WinFsp)"
)]
struct Cli {
    /// Custom path to config.toml
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize default config file and directories
    Init,
    /// Show account, channel, storage, encryption, and cache status
    Status,
    /// Telegram account authentication
    Auth {
        #[command(subcommand)]
        action: AuthAction,
    },
    /// Manage private Telegram storage channels
    Channel {
        #[command(subcommand)]
        action: ChannelAction,
    },
    /// List directory contents
    Ls {
        #[arg(default_value = "/")]
        path: String,
    },
    /// Show metadata for a file or folder
    Stat { path: String },
    /// Create a folder
    Mkdir { path: String },
    /// Upload a local file to Telegram storage
    Upload {
        local: PathBuf,
        remote: String,
        #[arg(long)]
        encrypt: Option<bool>,
    },
    /// Download a file from Telegram storage
    Download { remote: String, local: PathBuf },
    /// Delete a file or empty folder
    Rm {
        path: String,
        #[arg(long)]
        delete_remote: bool,
    },
    /// Move or rename a file or folder
    Mv { from: String, to: String },
    /// Logically copy a file (copy-on-write, zero redundant upload)
    Cp { from: String, to: String },
    /// Verify SHA-256 and decryption integrity of a remote file
    Verify { path: String },
    /// List or import existing documents in the storage channel
    Import {
        #[arg(long)]
        message_id: Option<i32>,
        #[arg(long)]
        remote: Option<String>,
        #[arg(long, default_value_t = 30)]
        limit: usize,
    },
    /// Client-side AES-256-GCM + Argon2id encryption commands
    Crypto {
        #[command(subcommand)]
        action: CryptoAction,
    },
    /// Local disk cache management
    Cache {
        #[command(subcommand)]
        action: CacheAction,
    },
    /// Metadata index synchronization across installations
    Sync {
        #[command(subcommand)]
        action: SyncAction,
    },
    /// Export local metadata snapshot backup (JSON)
    Backup { out: PathBuf },
    /// Restore metadata snapshot backup (JSON)
    Restore { file: PathBuf },
    /// List recent uploads/downloads
    Transfers {
        #[arg(long, default_value_t = 25)]
        limit: i64,
    },
    /// Mount virtual drive (Linux FUSE 3 / Windows WinFsp)
    Mount {
        mount_point: Option<PathBuf>,
        #[arg(long)]
        read_only: bool,
    },
    /// Start localhost-only authenticated HTTP/WebDAV bridge
    Serve {
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        print_token: bool,
    },
}

#[derive(Subcommand)]
enum AuthAction {
    /// Login with phone number and verification code
    Login {
        #[arg(long, env = "TG_API_ID")]
        api_id: i32,
        #[arg(long, env = "TG_API_HASH")]
        api_hash: Option<String>,
        #[arg(long)]
        phone: String,
    },
    /// Login by scanning a QR code in the Telegram mobile app
    Qr {
        #[arg(long, env = "TG_API_ID")]
        api_id: i32,
        #[arg(long, env = "TG_API_HASH")]
        api_hash: Option<String>,
    },
    /// Sign out and securely wipe local Telegram session
    Logout,
}

#[derive(Subcommand)]
enum ChannelAction {
    /// Create a new private broadcast storage channel
    Create { title: String },
    /// List accessible Telegram channels
    List,
    /// Select an existing channel by numeric Telegram channel ID
    Select { telegram_channel_id: i64 },
    /// Verify account still has access to the active storage channel
    Verify,
}

#[derive(Subcommand)]
enum CryptoAction {
    /// Initialize Argon2id + AES-256-GCM Master Key for the active account
    Init {
        #[arg(long, default_value = "default")]
        label: String,
        #[arg(long)]
        hint: Option<String>,
    },
    /// Export an offline Recovery Kit JSON and print the one-time paper recovery key
    ExportRecovery { out: PathBuf },
    /// Import a Recovery Kit JSON on a new device
    ImportRecovery {
        file: PathBuf,
        #[arg(long)]
        use_recovery_key: bool,
    },
}

#[derive(Subcommand)]
enum CacheAction {
    Stats,
    Clear,
}

#[derive(Subcommand)]
enum SyncAction {
    Push,
    Pull {
        #[arg(long)]
        pointer_message_id: Option<i32>,
        #[arg(long)]
        force: bool,
    },
}

fn prompt_line(label: &str) -> Result<String> {
    print!("{label}");
    io::stdout().flush()?;
    let mut s = String::new();
    io::stdin().read_line(&mut s)?;
    Ok(s.trim().to_string())
}

fn prompt_secret(label: &str) -> Result<String> {
    rpassword::prompt_password(label).context("failed to read secret from terminal")
}

async fn unlock_encryption_if_needed(app: &Tele2DriveApp) -> Result<()> {
    let (acc, _, _) = app.require_account_and_channel().await?;
    let has_enc = app
        .db
        .get_active_encryption_metadata(&acc.id)
        .await?
        .is_some();
    if (app.config.crypto.encrypt_by_default || has_enc) && !app.crypto.is_unlocked() {
        let pw = prompt_secret("Encryption passphrase: ")?;
        app.unlock_encryption(&pw).await?;
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    tele2drive_core::logging::init_logging("info");

    let mut app = Tele2DriveApp::open(cli.config)
        .await
        .context("failed to initialize Tele2Drive-RS")?;

    match cli.command {
        Commands::Init => {
            app.save_config()?;
            println!("Initialized config at {}", app.config_path.display());
            println!("Data dir: {}", app.config.data_dir.display());
            println!("Cache dir: {}", app.config.cache_dir.display());
            println!("Credential backend: {}", app.credentials.backend_name());
        }
        Commands::Status => {
            let st = app.status().await?;
            println!("{}", serde_json::to_string_pretty(&st)?);
        }
        Commands::Auth { action } => match action {
            AuthAction::Login {
                api_id,
                api_hash,
                phone,
            } => {
                let hash = match api_hash {
                    Some(h) => h,
                    None => prompt_secret("Telegram API Hash: ")?,
                };
                let tg = app.connect_telegram_with_creds(api_id, &hash).await?;
                let code_hash = tg.send_login_code_raw(&phone).await?;
                let code = prompt_line("Verification code: ")?;
                let user = match tg.sign_in_with_code(&phone, &code, &code_hash).await? {
                    Some(u) => u,
                    None => {
                        let pwd = prompt_secret("2FA password: ")?;
                        tg.check_2fa_password(&pwd).await?
                    }
                };
                let acc = app.record_authorized_user(api_id, &user).await?;
                println!(
                    "Authenticated as {} ({})",
                    acc.display_name.as_deref().unwrap_or("unknown"),
                    acc.username.as_deref().unwrap_or("-")
                );
            }
            AuthAction::Qr { api_id, api_hash } => {
                let hash = match api_hash {
                    Some(h) => h,
                    None => prompt_secret("Telegram API Hash: ")?,
                };
                let tg = app.connect_telegram_with_creds(api_id, &hash).await?;
                let mut last_url: Option<String> = None;
                loop {
                    let step = match app.poll_qr_once(&tg).await {
                        Ok(s) => s,
                        Err(e) if e.to_string().contains("AUTH_TOKEN_EXPIRED") => {
                            println!("QR code expired, generating a fresh one...");
                            last_url = None;
                            continue;
                        }
                        Err(e) => return Err(e.into()),
                    };
                    match step {
                        QrLoginStep::Pending { login_url, .. } => {
                            if last_url.as_deref() != Some(login_url.as_str()) {
                                let code = QrCode::new(login_url.as_bytes())?;
                                let rendered = code
                                    .render::<unicode::Dense1x2>()
                                    .dark_color(unicode::Dense1x2::Light)
                                    .light_color(unicode::Dense1x2::Dark)
                                    .build();
                                println!(
                                    "\nScan with Telegram (Settings -> Devices -> Link Desktop Device):\n{rendered}\nURL: {login_url}\nWaiting for scan..."
                                );
                                last_url = Some(login_url);
                            }
                            tokio::time::sleep(Duration::from_secs(2)).await;
                        }
                        QrLoginStep::PasswordRequired => {
                            let pwd = prompt_secret("2FA password: ")?;
                            let user = tg.check_2fa_password(&pwd).await?;
                            let acc = app.record_authorized_user(api_id, &user).await?;
                            println!("Authenticated via QR + 2FA as {:?}", acc.display_name);
                            break;
                        }
                        QrLoginStep::Authorized(user) => {
                            let acc = app.record_authorized_user(api_id, &user).await?;
                            println!("Authenticated via QR as {:?}", acc.display_name);
                            break;
                        }
                    }
                }
            }
            AuthAction::Logout => {
                app.logout().await?;
                println!("Logged out and wiped local Telegram session.");
            }
        },
        Commands::Channel { action } => match action {
            ChannelAction::Create { title } => {
                let ch = app.create_storage_channel(&title).await?;
                println!(
                    "Created & selected private channel '{}' (ID: {})",
                    ch.title, ch.telegram_channel_id
                );
            }
            ChannelAction::List => {
                let tg = app.connect_telegram().await?;
                for c in tg.list_channels().await? {
                    println!(
                        "{}\t{}\t{}",
                        c.telegram_channel_id,
                        if c.is_broadcast { "broadcast" } else { "group" },
                        c.title
                    );
                }
            }
            ChannelAction::Select {
                telegram_channel_id,
            } => {
                let ch = app.select_storage_channel(telegram_channel_id).await?;
                println!(
                    "Selected channel '{}' (ID: {})",
                    ch.title, ch.telegram_channel_id
                );
            }
            ChannelAction::Verify => {
                let (_, ch, info) = app.require_account_and_channel().await?;
                let tg = app.connect_telegram().await?;
                use tele2drive_core::traits::BlobTransport;
                let ok = tg.verify_channel(&info).await?;
                if ok {
                    app.db.mark_channel_verified(&ch.id).await?;
                    println!("Channel '{}' is accessible.", ch.title);
                } else {
                    anyhow::bail!("channel '{}' is no longer accessible", ch.title);
                }
            }
        },
        Commands::Ls { path } => {
            let (_, ch, _) = app.require_account_and_channel().await?;
            let vp = VirtualPath::parse(&path)?;
            for e in app.db.list_dir(&ch.id, &vp).await? {
                let kind = if e.kind == tele2drive_core::EntryKind::Directory {
                    "DIR "
                } else {
                    "FILE"
                };
                let enc = if e.is_encrypted { "ENC" } else { "   " };
                println!("{kind} {enc} {:>12}  {}", e.size, e.name);
            }
        }
        Commands::Stat { path } => {
            let (_, ch, _) = app.require_account_and_channel().await?;
            let vp = VirtualPath::parse(&path)?;
            if let Some(f) = app.db.get_file_by_path(&ch.id, vp.as_str()).await? {
                println!("{}", serde_json::to_string_pretty(&f)?);
            } else if let Some(d) = app.db.get_folder_by_path(&ch.id, vp.as_str()).await? {
                println!("{}", serde_json::to_string_pretty(&d)?);
            } else {
                anyhow::bail!("not found: {path}");
            }
        }
        Commands::Mkdir { path } => {
            let (_, ch, _) = app.require_account_and_channel().await?;
            let vp = VirtualPath::parse(&path)?;
            app.db.ensure_folder(&ch.id, &vp).await?;
            app.db.bump_local_revision(&ch.id).await?;
            println!("Created folder {vp}");
        }
        Commands::Upload {
            local,
            remote,
            encrypt,
        } => {
            let should_enc = encrypt.unwrap_or(app.config.crypto.encrypt_by_default);
            if should_enc && !app.crypto.is_unlocked() {
                let pw = prompt_secret("Encryption passphrase: ")?;
                app.unlock_encryption(&pw).await?;
            }
            let vp = VirtualPath::parse(&remote)?;
            let rec = app
                .upload_local(&local, &vp, encrypt, CancellationToken::new())
                .await?;
            println!(
                "Uploaded {} ({} bytes, {} chunks, encrypted={})",
                rec.virtual_path, rec.plain_size_bytes, rec.chunk_count, rec.is_encrypted
            );
        }
        Commands::Download { remote, local } => {
            let (_, ch, _) = app.require_account_and_channel().await?;
            let vp = VirtualPath::parse(&remote)?;
            if let Some(f) = app.db.get_file_by_path(&ch.id, vp.as_str()).await?
                && f.is_encrypted
                && !app.crypto.is_unlocked()
            {
                let pw = prompt_secret("Encryption passphrase: ")?;
                app.unlock_encryption(&pw).await?;
            }
            let n = app
                .download_remote(&vp, &local, CancellationToken::new())
                .await?;
            println!("Downloaded {n} bytes to {}", local.display());
        }
        Commands::Rm {
            path,
            delete_remote,
        } => {
            let vp = VirtualPath::parse(&path)?;
            let fs = app.build_vfs().await?;
            let attr = fs.getattr(&vp).await?;
            if attr.kind == tele2drive_core::EntryKind::Directory {
                fs.rmdir(&vp).await?;
            } else {
                fs.unlink(&vp, delete_remote).await?;
            }
            println!("Removed {vp}");
        }
        Commands::Mv { from, to } => {
            let (_, ch, _) = app.require_account_and_channel().await?;
            let f = VirtualPath::parse(&from)?;
            let t = VirtualPath::parse(&to)?;
            app.db.rename_entry(&ch.id, &f, &t).await?;
            println!("Moved {f} -> {t}");
        }
        Commands::Cp { from, to } => {
            let (_, ch, _) = app.require_account_and_channel().await?;
            let f = VirtualPath::parse(&from)?;
            let t = VirtualPath::parse(&to)?;
            app.db.copy_file(&ch.id, &f, &t).await?;
            println!("Copied {f} -> {t}");
        }
        Commands::Verify { path } => {
            let (_, ch, _) = app.require_account_and_channel().await?;
            let vp = VirtualPath::parse(&path)?;
            if let Some(f) = app.db.get_file_by_path(&ch.id, vp.as_str()).await?
                && f.is_encrypted
                && !app.crypto.is_unlocked()
            {
                let pw = prompt_secret("Encryption passphrase: ")?;
                app.unlock_encryption(&pw).await?;
            }
            app.verify_remote(&vp).await?;
            println!("Integrity verified: {vp}");
        }
        Commands::Import {
            message_id,
            remote,
            limit,
        } => match (message_id, remote) {
            (Some(mid), Some(rp)) => {
                let vp = VirtualPath::parse(&rp)?;
                let rec = app.import_channel_message(mid, &vp).await?;
                println!("Imported message {mid} as {}", rec.virtual_path);
            }
            _ => {
                let (_, _, info) = app.require_account_and_channel().await?;
                let tg = app.connect_telegram().await?;
                use tele2drive_core::traits::BlobTransport;
                for d in tg.list_documents(&info, limit).await? {
                    println!("{}\t{:>12}\t{}", d.message_id, d.size_bytes, d.file_name);
                }
            }
        },
        Commands::Crypto { action } => match action {
            CryptoAction::Init { label, hint } => {
                let p1 = prompt_secret("New encryption passphrase: ")?;
                let p2 = prompt_secret("Confirm passphrase: ")?;
                if p1 != p2 {
                    anyhow::bail!("passphrases do not match");
                }
                let meta = app.init_encryption(&p1, &label, hint).await?;
                println!("Initialized AES-256-GCM + Argon2id key '{}'.", meta.label);
                println!(
                    "Recommended: run `tele2drive crypto export-recovery recovery.json` and store the printed key offline."
                );
            }
            CryptoAction::ExportRecovery { out } => {
                let pw = prompt_secret("Encryption passphrase: ")?;
                app.unlock_encryption(&pw).await?;
                let rec_key = app.export_recovery_kit(&out).await?;
                println!("Recovery kit written to {}", out.display());
                println!(
                    "Store this recovery key separately OFFLINE (never next to the JSON file):"
                );
                println!("  {}", rec_key.as_str());
            }
            CryptoAction::ImportRecovery {
                file,
                use_recovery_key,
            } => {
                let rk = if use_recovery_key {
                    Some(prompt_secret("Recovery key (64 hex chars): ")?)
                } else {
                    None
                };
                app.import_recovery_kit(&file, rk.as_deref()).await?;
                println!("Imported encryption metadata from {}", file.display());
            }
        },
        Commands::Cache { action } => match action {
            CacheAction::Stats => {
                println!("{}", serde_json::to_string_pretty(&app.cache.stats())?);
            }
            CacheAction::Clear => {
                let freed = app.cache.clear()?;
                println!("Cleared cache (freed {freed} bytes).");
            }
        },
        Commands::Sync { action } => match action {
            SyncAction::Push => {
                let (ptr, msg_id) = app.sync_push().await?;
                println!(
                    "Pushed index rev {} (pointer msg ID: {})",
                    ptr.revision, msg_id
                );
            }
            SyncAction::Pull {
                pointer_message_id,
                force,
            } => {
                let report = app.sync_pull(pointer_message_id, force).await?;
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
        },
        Commands::Backup { out } => {
            app.backup_index(&out).await?;
            println!("Exported metadata backup to {}", out.display());
        }
        Commands::Restore { file } => {
            let n = app.restore_index(&file).await?;
            println!("Restored metadata backup ({n} file records).");
        }
        Commands::Transfers { limit } => {
            let list = app.db.list_transfers(limit).await?;
            println!("{}", serde_json::to_string_pretty(&list)?);
        }
        Commands::Mount {
            mount_point,
            read_only,
        } => {
            if read_only {
                app.config.mount.read_only = true;
            }
            unlock_encryption_if_needed(&app).await?;
            let mp = mount_point.unwrap_or_else(|| app.config.mount.default_mount_point.clone());
            let fs = app.build_vfs().await?;
            let cfg = app.config.mount.clone();
            let rt = tokio::runtime::Handle::current();
            tokio::task::spawn_blocking(move || {
                tele2drive_platform::mount_blocking(fs, &mp, &cfg, rt)
            })
            .await??;
        }
        Commands::Serve { port, print_token } => {
            unlock_encryption_if_needed(&app).await?;
            if print_token {
                let tok = app.get_or_create_api_token().await?;
                println!("Bearer token (keep secret): {}", tok.as_str());
            }
            app.serve_local_api(port).await?;
        }
    }

    Ok(())
}
