use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Default chunk size: 16 MiB (balances parallelism, resume granularity, and seek latency).
pub const DEFAULT_CHUNK_SIZE: usize = 16 * 1024 * 1024;
/// Minimum allowed chunk size: 256 KiB.
pub const MIN_CHUNK_SIZE: usize = 256 * 1024;
/// Standard Telegram non-Premium max document size: 2 GiB (minus 16 MiB headroom).
pub const MAX_STANDARD_CHUNK_SIZE: usize = 1900 * 1024 * 1024;
/// Telegram Premium max document size headroom.
pub const MAX_PREMIUM_CHUNK_SIZE: usize = 3900 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub data_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub staging_dir: PathBuf,
    pub database_path: PathBuf,
    pub session_path: PathBuf,
    pub log_level: String,
    pub device_id: String,
    pub telegram: TelegramConfig,
    pub transfer: TransferConfig,
    pub cache: CacheConfig,
    pub crypto: CryptoConfig,
    pub mount: MountConfig,
    pub api: ApiConfig,
    pub sync: SyncConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelegramConfig {
    pub api_id: Option<i32>,
    /// Keyring reference name (never store raw api_hash in config file).
    pub api_hash_ref: String,
    pub active_account_id: Option<String>,
    pub default_channel_id: Option<i64>,
    pub max_flood_wait_secs: u64,
    pub is_premium_account: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferConfig {
    pub chunk_size_bytes: usize,
    pub max_concurrent_uploads: usize,
    pub max_concurrent_downloads: usize,
    pub max_retries: u32,
    pub retry_base_delay_ms: u64,
    pub verify_checksums: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheConfig {
    pub max_size_bytes: u64,
    pub read_ahead_chunks: usize,
    pub metadata_ttl_secs: u64,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CryptoConfig {
    pub encrypt_by_default: bool,
    pub argon2_memory_kib: u32,
    pub argon2_iterations: u32,
    pub argon2_parallelism: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MountConfig {
    pub default_mount_point: PathBuf,
    pub read_only: bool,
    pub allow_other: bool,
    pub volume_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiConfig {
    pub enabled: bool,
    /// Must strictly be a loopback IP (127.0.0.1 or ::1).
    pub bind_host: String,
    pub bind_port: u16,
    /// Keyring reference for the bearer/basic auth token.
    pub token_ref: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncConfig {
    pub auto_sync: bool,
    pub sync_interval_secs: u64,
    pub conflict_policy: ConflictPolicy,
    pub encrypt_index: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictPolicy {
    KeepBoth,
    PreferRemote,
    PreferLocal,
}

impl Default for AppConfig {
    fn default() -> Self {
        let data_dir = dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("tele2drive");
        let cache_dir = dirs::cache_dir()
            .unwrap_or_else(|| data_dir.clone())
            .join("tele2drive");
        let staging_dir = cache_dir.join("staging");
        let database_path = data_dir.join("metadata.db");
        let session_path = data_dir.join("telegram.session");

        #[cfg(windows)]
        let default_mount_point = PathBuf::from("T:");
        #[cfg(not(windows))]
        let default_mount_point = dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("/mnt"))
            .join("tele2drive");

        Self {
            data_dir,
            cache_dir,
            staging_dir,
            database_path,
            session_path,
            log_level: "info".to_string(),
            device_id: uuid::Uuid::new_v4().to_string()[..8].to_string(),
            telegram: TelegramConfig {
                api_id: None,
                api_hash_ref: "telegram_api_hash".to_string(),
                active_account_id: None,
                default_channel_id: None,
                max_flood_wait_secs: 120,
                is_premium_account: false,
            },
            transfer: TransferConfig {
                chunk_size_bytes: DEFAULT_CHUNK_SIZE,
                max_concurrent_uploads: 3,
                max_concurrent_downloads: 4,
                max_retries: 5,
                retry_base_delay_ms: 500,
                verify_checksums: true,
            },
            cache: CacheConfig {
                max_size_bytes: 2 * 1024 * 1024 * 1024, // 2 GiB default local cache
                read_ahead_chunks: 1,
                metadata_ttl_secs: 30,
                enabled: true,
            },
            crypto: CryptoConfig {
                encrypt_by_default: false,
                argon2_memory_kib: 65_536,
                argon2_iterations: 3,
                argon2_parallelism: 4,
            },
            mount: MountConfig {
                default_mount_point,
                read_only: false,
                allow_other: false,
                volume_name: "Tele2Drive".to_string(),
            },
            api: ApiConfig {
                enabled: false,
                bind_host: "127.0.0.1".to_string(),
                bind_port: 17240,
                token_ref: "local_api_token".to_string(),
            },
            sync: SyncConfig {
                auto_sync: true,
                sync_interval_secs: 300,
                conflict_policy: ConflictPolicy::KeepBoth,
                encrypt_index: false,
            },
        }
    }
}

impl AppConfig {
    pub fn default_config_path() -> PathBuf {
        dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("tele2drive")
            .join("config.toml")
    }

    pub fn with_base_dir(base: impl AsRef<Path>) -> Self {
        let base = base.as_ref().to_path_buf();
        let mut cfg = Self::default();
        cfg.data_dir = base.join("data");
        cfg.cache_dir = base.join("cache");
        cfg.staging_dir = base.join("staging");
        cfg.database_path = cfg.data_dir.join("metadata.db");
        cfg.session_path = cfg.data_dir.join("telegram.session");
        cfg
    }

    pub fn load_from(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if !path.exists() {
            return Err(Error::NotFound(format!(
                "config file not found: {}",
                path.display()
            )));
        }
        let raw = std::fs::read_to_string(path)?;
        let cfg: Self =
            toml::from_str(&raw).map_err(|e| Error::Config(format!("invalid TOML: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load_or_default(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if path.exists() {
            Self::load_from(path)
        } else {
            Ok(Self::default())
        }
    }

    pub fn save_to(&self, path: impl AsRef<Path>) -> Result<()> {
        self.validate()?;
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let body = toml::to_string_pretty(self)
            .map_err(|e| Error::Config(format!("failed to serialize config: {e}")))?;
        let tmp = path.with_extension("toml.tmp");
        std::fs::write(&tmp, body)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        for dir in [&self.data_dir, &self.cache_dir, &self.staging_dir] {
            std::fs::create_dir_all(dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        let max_chunk = if self.telegram.is_premium_account {
            MAX_PREMIUM_CHUNK_SIZE
        } else {
            MAX_STANDARD_CHUNK_SIZE
        };
        if self.transfer.chunk_size_bytes < MIN_CHUNK_SIZE
            || self.transfer.chunk_size_bytes > max_chunk
        {
            return Err(Error::Config(format!(
                "chunk_size_bytes ({}) must be between {} and {}",
                self.transfer.chunk_size_bytes, MIN_CHUNK_SIZE, max_chunk
            )));
        }
        if self.transfer.max_concurrent_uploads == 0 || self.transfer.max_concurrent_uploads > 16 {
            return Err(Error::Config(
                "max_concurrent_uploads must be in 1..=16".to_string(),
            ));
        }
        if self.transfer.max_concurrent_downloads == 0
            || self.transfer.max_concurrent_downloads > 16
        {
            return Err(Error::Config(
                "max_concurrent_downloads must be in 1..=16".to_string(),
            ));
        }
        if let Ok(ip) = self.api.bind_host.parse::<std::net::IpAddr>() {
            if !ip.is_loopback() {
                return Err(Error::Config(
                    "api.bind_host must be a loopback address (127.0.0.1 or ::1)".to_string(),
                ));
            }
        } else if self.api.bind_host != "localhost" {
            return Err(Error::Config(
                "api.bind_host must be 127.0.0.1, ::1, or localhost".to_string(),
            ));
        }
        if self.crypto.argon2_memory_kib < 8_192 {
            return Err(Error::Config(
                "crypto.argon2_memory_kib must be at least 8192 KiB".to_string(),
            ));
        }
        if self.crypto.argon2_iterations == 0 || self.crypto.argon2_parallelism == 0 {
            return Err(Error::Config(
                "crypto argon2 iterations and parallelism must be >= 1".to_string(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        let cfg = AppConfig::default();
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn rejects_non_loopback_api_bind() {
        let mut cfg = AppConfig::default();
        cfg.api.bind_host = "0.0.0.0".to_string();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn rejects_too_small_chunk_size() {
        let mut cfg = AppConfig::default();
        cfg.transfer.chunk_size_bytes = 1024;
        assert!(cfg.validate().is_err());
    }
}
