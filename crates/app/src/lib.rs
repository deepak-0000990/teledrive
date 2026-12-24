use chrono::Utc;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tele2drive_cache::ChunkCache;
use tele2drive_core::hash::mask_phone;
use tele2drive_core::traits::{BlobTransport, ChunkCipher, CredentialStore};
use tele2drive_core::{
    Account, AppConfig, CacheStats, ChannelInfo, Error, Result, StorageChannel, VirtualPath,
};
use tele2drive_crypto::{CryptoContext, KdfParams, MasterKeyManager, RecoveryKit};
use tele2drive_fs::Tele2DriveFs;
use tele2drive_security::{PlatformCredentialStore, generate_auth_token, open_credential_store};
use tele2drive_storage::Database;
use tele2drive_sync::{SyncEngine, SyncReport};
use tele2drive_telegram::{QrLoginStep, TelegramClient, TelegramUserInfo};
use tele2drive_transfer::TransferEngine;
use tokio_util::sync::CancellationToken;
use tracing::info;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Central application orchestrator shared by the CLI and Tauri 2 desktop backend.
pub struct Tele2DriveApp {
    pub config: AppConfig,
    pub config_path: PathBuf,
    pub db: Database,
    pub cache: Arc<ChunkCache>,
    pub crypto: CryptoContext,
    pub credentials: Arc<PlatformCredentialStore>,
}

#[derive(Debug, serde::Serialize)]
pub struct AppStatus {
    pub config_path: String,
    pub data_dir: String,
    pub platform_fs: String,
    pub credential_backend: String,
    pub active_account: Option<Account>,
    pub default_channel: Option<StorageChannel>,
    pub file_count: u64,
    pub folder_count: u64,
    pub total_plain_bytes: u64,
    pub encryption_configured: bool,
    pub encryption_unlocked: bool,
    pub cache: CacheStats,
}

impl Tele2DriveApp {
    pub async fn open(config_path: Option<PathBuf>) -> Result<Self> {
        let config_path = config_path.unwrap_or_else(AppConfig::default_config_path);
        let config = AppConfig::load_or_default(&config_path)?;
        config.ensure_dirs()?;

        let db = Database::open(&config.database_path).await?;
        let cache = Arc::new(ChunkCache::open(
            &config.cache_dir,
            config.cache.max_size_bytes,
            config.cache.enabled,
        )?);
        let credentials = Arc::new(open_credential_store(&config.data_dir));
        let crypto = CryptoContext::new_locked();

        Ok(Self {
            config,
            config_path,
            db,
            cache,
            crypto,
            credentials,
        })
    }

    pub fn save_config(&self) -> Result<()> {
        self.config.save_to(&self.config_path)
    }

    pub async fn status(&self) -> Result<AppStatus> {
        let active_account = self.db.get_active_account().await?;
        let (default_channel, file_count, folder_count, total_plain_bytes, encryption_configured) =
            if let Some(ref acc) = active_account {
                let ch = self.db.get_default_channel(&acc.id).await?;
                let (fc, dc, tb) = if let Some(ref c) = ch {
                    self.db.storage_summary(&c.id).await?
                } else {
                    (0, 0, 0)
                };
                let enc = self
                    .db
                    .get_active_encryption_metadata(&acc.id)
                    .await?
                    .is_some();
                (ch, fc, dc, tb, enc)
            } else {
                (None, 0, 0, 0, false)
            };

        Ok(AppStatus {
            config_path: self.config_path.display().to_string(),
            data_dir: self.config.data_dir.display().to_string(),
            platform_fs: tele2drive_platform::platform_backend_name().to_string(),
            credential_backend: self.credentials.backend_name().to_string(),
            active_account,
            default_channel,
            file_count,
            folder_count,
            total_plain_bytes,
            encryption_configured,
            encryption_unlocked: self.crypto.is_unlocked(),
            cache: self.cache.stats(),
        })
    }

    pub fn store_api_credentials(&mut self, api_id: i32, api_hash: &str) -> Result<()> {
        self.config.telegram.api_id = Some(api_id);
        self.credentials
            .set_secret(&self.config.telegram.api_hash_ref, api_hash)?;
        self.save_config()
    }

    pub fn load_api_credentials(&self) -> Result<(i32, Zeroizing<String>)> {
        let api_id = self
            .config
            .telegram
            .api_id
            .ok_or_else(|| Error::AuthRequired("Telegram API ID not configured".into()))?;
        let api_hash = self
            .credentials
            .get_secret(&self.config.telegram.api_hash_ref)?
            .ok_or_else(|| {
                Error::AuthRequired("Telegram API hash missing from OS credential store".into())
            })?;
        Ok((api_id, api_hash))
    }

    pub async fn connect_telegram(&self) -> Result<Arc<TelegramClient>> {
        let (api_id, api_hash) = self.load_api_credentials()?;
        let client =
            TelegramClient::connect(api_id, api_hash.to_string(), &self.config.session_path)
                .await?;
        Ok(Arc::new(client))
    }

    pub async fn connect_telegram_with_creds(
        &mut self,
        api_id: i32,
        api_hash: &str,
    ) -> Result<Arc<TelegramClient>> {
        self.store_api_credentials(api_id, api_hash)?;
        let client =
            TelegramClient::connect(api_id, api_hash.to_string(), &self.config.session_path)
                .await?;
        Ok(Arc::new(client))
    }

    pub async fn record_authorized_user(
        &mut self,
        api_id: i32,
        user: &TelegramUserInfo,
    ) -> Result<Account> {
        let now = Utc::now();
        let id = self
            .db
            .get_active_account()
            .await?
            .map(|a| a.id)
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        let display_name = match &user.last_name {
            Some(ln) if !ln.is_empty() => format!("{} {ln}", user.first_name),
            _ => user.first_name.clone(),
        };
        let acc = Account {
            id: id.clone(),
            telegram_user_id: Some(user.user_id),
            phone_masked: user.phone.as_deref().map(mask_phone),
            username: user.username.clone(),
            display_name: Some(display_name),
            api_id,
            session_ref: self.config.session_path.to_string_lossy().to_string(),
            active: true,
            created_at: now,
            updated_at: now,
        };
        self.db.upsert_account(&acc).await?;
        self.config.telegram.active_account_id = Some(id);
        self.save_config()?;
        Ok(acc)
    }

    pub async fn poll_qr_once(&self, tg: &TelegramClient) -> Result<QrLoginStep> {
        tg.poll_qr_login().await
    }

    pub async fn logout(&mut self) -> Result<()> {
        if let Ok(tg) = self.connect_telegram().await {
            let _ = tg.sign_out().await;
        } else {
            let _ = tele2drive_security::secure_delete_file(&self.config.session_path);
        }
        if let Some(acc) = self.db.get_active_account().await? {
            self.db.deactivate_account(&acc.id).await?;
        }
        let _ = self
            .credentials
            .delete_secret(&self.config.telegram.api_hash_ref);
        self.crypto.lock();
        self.config.telegram.active_account_id = None;
        self.save_config()?;
        info!("logged out and removed local session and credentials");
        Ok(())
    }

    pub async fn require_account_and_channel(
        &self,
    ) -> Result<(Account, StorageChannel, ChannelInfo)> {
        let acc = self.db.get_active_account().await?.ok_or_else(|| {
            Error::AuthRequired("no active Telegram account; run `tele2drive auth login`".into())
        })?;
        let ch = self.db.get_default_channel(&acc.id).await?.ok_or_else(|| {
            Error::Config("no storage channel configured; run `tele2drive channel create`".into())
        })?;
        let info = ChannelInfo {
            telegram_channel_id: ch.telegram_channel_id,
            access_hash: ch.access_hash,
            title: ch.title.clone(),
            is_broadcast: true,
        };
        Ok((acc, ch, info))
    }

    pub async fn create_storage_channel(&mut self, title: &str) -> Result<StorageChannel> {
        let acc = self
            .db
            .get_active_account()
            .await?
            .ok_or_else(|| Error::AuthRequired("authenticate with Telegram first".into()))?;
        let tg = self.connect_telegram().await?;
        let info = tg
            .create_private_channel(title, "Tele2Drive-RS private encrypted storage vault")
            .await?;
        let ch = StorageChannel {
            id: Uuid::new_v4().to_string(),
            account_id: acc.id,
            telegram_channel_id: info.telegram_channel_id,
            access_hash: info.access_hash,
            title: info.title,
            index_message_id: None,
            is_default: true,
            last_verified_at: Some(Utc::now()),
            created_at: Utc::now(),
        };
        self.db.upsert_channel(&ch).await?;
        self.config.telegram.default_channel_id = Some(ch.telegram_channel_id);
        self.save_config()?;
        Ok(ch)
    }

    pub async fn select_storage_channel(&mut self, tg_channel_id: i64) -> Result<StorageChannel> {
        let acc = self
            .db
            .get_active_account()
            .await?
            .ok_or_else(|| Error::AuthRequired("authenticate with Telegram first".into()))?;
        let tg = self.connect_telegram().await?;
        let channels = tg.list_channels().await?;
        let found = channels
            .into_iter()
            .find(|c| c.telegram_channel_id == tg_channel_id)
            .ok_or_else(|| Error::NotFound(format!("channel {tg_channel_id} not accessible")))?;
        let ch = StorageChannel {
            id: Uuid::new_v4().to_string(),
            account_id: acc.id,
            telegram_channel_id: found.telegram_channel_id,
            access_hash: found.access_hash,
            title: found.title,
            index_message_id: None,
            is_default: true,
            last_verified_at: Some(Utc::now()),
            created_at: Utc::now(),
        };
        self.db.upsert_channel(&ch).await?;
        self.config.telegram.default_channel_id = Some(ch.telegram_channel_id);
        self.save_config()?;
        Ok(ch)
    }

    pub fn build_transfer_engine(&self, transport: Arc<dyn BlobTransport>) -> TransferEngine {
        TransferEngine::new(
            self.db.clone(),
            transport,
            Arc::new(self.crypto.clone()),
            self.cache.clone(),
            self.config.transfer.clone(),
            self.config.telegram.max_flood_wait_secs,
        )
    }

    pub async fn build_vfs(&self) -> Result<Arc<Tele2DriveFs>> {
        let (acc, ch, info) = self.require_account_and_channel().await?;
        let tg: Arc<dyn BlobTransport> = self.connect_telegram().await?;
        let transfer = self.build_transfer_engine(tg.clone());
        let fs = Tele2DriveFs::new(
            self.db.clone(),
            tg,
            transfer,
            self.cache.clone(),
            self.config.staging_dir.clone(),
            acc.id,
            ch.id,
            info,
            self.config.crypto.encrypt_by_default,
            self.config.mount.read_only,
        )?;
        Ok(Arc::new(fs))
    }

    pub async fn init_encryption(
        &mut self,
        passphrase: &str,
        label: &str,
        hint: Option<String>,
    ) -> Result<tele2drive_core::EncryptionMetadata> {
        let acc = self
            .db
            .get_active_account()
            .await?
            .ok_or_else(|| Error::AuthRequired("authenticate with Telegram first".into()))?;
        let params = KdfParams {
            memory_kib: self.config.crypto.argon2_memory_kib,
            iterations: self.config.crypto.argon2_iterations,
            parallelism: self.config.crypto.argon2_parallelism,
        };
        let (meta, mk) = MasterKeyManager::initialize(&acc.id, label, passphrase, params, hint)?;
        self.db.upsert_encryption_metadata(&meta).await?;
        self.crypto.set_unlocked(meta.id.clone(), mk);
        self.config.crypto.encrypt_by_default = true;
        self.save_config()?;
        Ok(meta)
    }

    pub async fn unlock_encryption(&self, passphrase: &str) -> Result<()> {
        let acc = self
            .db
            .get_active_account()
            .await?
            .ok_or_else(|| Error::AuthRequired("no active account".into()))?;
        let meta = self
            .db
            .get_active_encryption_metadata(&acc.id)
            .await?
            .ok_or_else(|| Error::Crypto("encryption not initialized for this account".into()))?;
        let mk = MasterKeyManager::unlock(&meta, passphrase)?;
        self.crypto.set_unlocked(meta.id, mk);
        Ok(())
    }

    pub async fn export_recovery_kit(&self, out_path: &Path) -> Result<Zeroizing<String>> {
        let acc = self
            .db
            .get_active_account()
            .await?
            .ok_or_else(|| Error::AuthRequired("no active account".into()))?;
        let meta = self
            .db
            .get_active_encryption_metadata(&acc.id)
            .await?
            .ok_or_else(|| Error::Crypto("encryption not initialized".into()))?;
        let (_, mk) = self.crypto.export_master_key()?;
        let (kit, rec_hex) = RecoveryKit::export(&meta, &mk)?;
        kit.save_to(out_path)?;
        Ok(rec_hex)
    }

    pub async fn import_recovery_kit(
        &self,
        kit_path: &Path,
        recovery_key_hex: Option<&str>,
    ) -> Result<()> {
        let kit = RecoveryKit::load_from(kit_path)?;
        self.db.upsert_encryption_metadata(&kit.metadata).await?;
        if let Some(hex) = recovery_key_hex {
            let mk = kit.recover_master_key(hex)?;
            self.crypto.set_unlocked(kit.metadata.id, mk);
        }
        Ok(())
    }

    pub async fn sync_push(&self) -> Result<(tele2drive_sync::IndexPointer, i32)> {
        let (acc, ch, info) = self.require_account_and_channel().await?;
        let tg: Arc<dyn BlobTransport> = self.connect_telegram().await?;
        let engine = SyncEngine::new(
            self.db.clone(),
            tg,
            self.crypto.clone(),
            self.config.device_id.clone(),
            self.config.sync.conflict_policy,
            self.config.sync.encrypt_index,
        );
        engine
            .push(&acc.id, &ch.id, &info, ch.index_message_id)
            .await
    }

    pub async fn sync_pull(&self, pointer_msg_id: Option<i32>, force: bool) -> Result<SyncReport> {
        let (acc, ch, info) = self.require_account_and_channel().await?;
        let ptr_id = pointer_msg_id
            .or(ch.index_message_id)
            .ok_or_else(|| Error::Sync("no index pointer message ID known yet".into()))?;
        let tg: Arc<dyn BlobTransport> = self.connect_telegram().await?;
        let engine = SyncEngine::new(
            self.db.clone(),
            tg,
            self.crypto.clone(),
            self.config.device_id.clone(),
            self.config.sync.conflict_policy,
            self.config.sync.encrypt_index,
        );
        engine.pull(&acc.id, &ch.id, &info, ptr_id, force).await
    }

    pub async fn backup_index(&self, dest: &Path) -> Result<()> {
        let (acc, ch, _) = self.require_account_and_channel().await?;
        let snap = self
            .db
            .export_snapshot(&acc.id, &ch.id, &self.config.device_id)
            .await?;
        let json =
            serde_json::to_string_pretty(&snap).map_err(|e| Error::Serialization(e.to_string()))?;
        tele2drive_security::secure_write_file(dest, json.as_bytes())
    }

    pub async fn restore_index(&self, src: &Path) -> Result<usize> {
        let raw = std::fs::read_to_string(src)?;
        let snap: tele2drive_core::IndexSnapshot =
            serde_json::from_str(&raw).map_err(|e| Error::Serialization(e.to_string()))?;
        let count = snap.files.len();
        self.db.restore_snapshot(&snap).await?;
        Ok(count)
    }

    /// Import an existing document message already present in the storage channel.
    pub async fn import_channel_message(
        &self,
        message_id: i32,
        remote_path: &VirtualPath,
    ) -> Result<tele2drive_core::FileRecord> {
        let (_acc, ch, info) = self.require_account_and_channel().await?;
        let tg = self.connect_telegram().await?;
        let docs = tg.list_documents(&info, 100).await?;
        let doc = docs
            .into_iter()
            .find(|d| d.message_id == message_id)
            .ok_or_else(|| Error::NotFound(format!("document message {message_id} not found")))?;

        let parent = remote_path.parent().unwrap_or_else(VirtualPath::root);
        let folder = self.db.ensure_folder(&ch.id, &parent).await?;
        let now = Utc::now();
        let file_id = Uuid::new_v4().to_string();
        let rec = tele2drive_core::FileRecord {
            id: file_id.clone(),
            channel_id: ch.id.clone(),
            folder_id: folder.map(|f| f.id),
            name: remote_path
                .file_name()
                .unwrap_or(&doc.file_name)
                .to_string(),
            virtual_path: remote_path.to_string(),
            size_bytes: doc.size_bytes,
            plain_size_bytes: doc.size_bytes,
            mime_type: doc.mime_type,
            sha256: String::new(),
            chunk_size: doc.size_bytes.max(1),
            chunk_count: 1,
            is_encrypted: false,
            encryption_id: None,
            telegram_message_id: Some(message_id),
            version: 1,
            is_deleted: false,
            imported: true,
            created_at: doc.date,
            modified_at: now,
            accessed_at: now,
        };
        self.db.upsert_file(&rec).await?;
        self.db
            .upsert_chunk(&tele2drive_core::FileChunkRecord {
                id: Uuid::new_v4().to_string(),
                file_id,
                chunk_index: 0,
                plain_offset: 0,
                plain_size: doc.size_bytes,
                cipher_size: doc.size_bytes,
                telegram_channel_id: info.telegram_channel_id,
                telegram_message_id: message_id,
                telegram_file_id: None,
                sha256_plain: String::new(),
                sha256_cipher: String::new(),
                nonce: None,
                status: tele2drive_core::ChunkStatus::Uploaded,
                created_at: now,
            })
            .await?;
        self.db.bump_local_revision(&ch.id).await?;
        Ok(rec)
    }

    pub async fn get_or_create_api_token(&self) -> Result<Zeroizing<String>> {
        if let Some(tok) = self.credentials.get_secret(&self.config.api.token_ref)? {
            return Ok(tok);
        }
        let tok = generate_auth_token();
        self.credentials
            .set_secret(&self.config.api.token_ref, &tok)?;
        Ok(tok)
    }

    pub async fn serve_local_api(&self, port_override: Option<u16>) -> Result<()> {
        let fs = self.build_vfs().await?;
        let token = self.get_or_create_api_token().await?;
        let port = port_override.unwrap_or(self.config.api.bind_port);
        tele2drive_api::serve_localhost(&self.config.api.bind_host, port, fs, token).await
    }

    pub async fn upload_local(
        &self,
        local: &Path,
        remote: &VirtualPath,
        encrypt_override: Option<bool>,
        cancel: CancellationToken,
    ) -> Result<tele2drive_core::FileRecord> {
        let (acc, ch, info) = self.require_account_and_channel().await?;
        let tg: Arc<dyn BlobTransport> = self.connect_telegram().await?;
        let transfer = self.build_transfer_engine(tg);
        let encrypt = encrypt_override.unwrap_or(self.config.crypto.encrypt_by_default);
        transfer
            .upload_file(&acc.id, &ch.id, &info, local, remote, encrypt, cancel)
            .await
    }

    pub async fn download_remote(
        &self,
        remote: &VirtualPath,
        local: &Path,
        cancel: CancellationToken,
    ) -> Result<u64> {
        let (acc, ch, info) = self.require_account_and_channel().await?;
        let file = self
            .db
            .get_file_by_path(&ch.id, remote.as_str())
            .await?
            .ok_or_else(|| Error::NotFound(remote.to_string()))?;
        let tg: Arc<dyn BlobTransport> = self.connect_telegram().await?;
        let transfer = self.build_transfer_engine(tg);
        transfer
            .download_file(&acc.id, &info, &file, local, cancel)
            .await
    }

    pub async fn verify_remote(&self, remote: &VirtualPath) -> Result<()> {
        let (_acc, ch, info) = self.require_account_and_channel().await?;
        let file = self
            .db
            .get_file_by_path(&ch.id, remote.as_str())
            .await?
            .ok_or_else(|| Error::NotFound(remote.to_string()))?;
        let tg: Arc<dyn BlobTransport> = self.connect_telegram().await?;
        let transfer = self.build_transfer_engine(tg);
        transfer
            .verify_file(&info, &file, &CancellationToken::new())
            .await
    }
}
