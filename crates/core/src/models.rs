use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Account {
    pub id: String,
    pub telegram_user_id: Option<i64>,
    pub phone_masked: Option<String>,
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub api_id: i32,
    pub session_ref: String,
    pub active: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageChannel {
    pub id: String,
    pub account_id: String,
    pub telegram_channel_id: i64,
    pub access_hash: i64,
    pub title: String,
    pub index_message_id: Option<i32>,
    pub is_default: bool,
    pub last_verified_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FolderRecord {
    pub id: String,
    pub channel_id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub virtual_path: String,
    pub version: i64,
    pub is_deleted: bool,
    pub created_at: DateTime<Utc>,
    pub modified_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileRecord {
    pub id: String,
    pub channel_id: String,
    pub folder_id: Option<String>,
    pub name: String,
    pub virtual_path: String,
    /// Stored (ciphertext or raw) total byte size on Telegram.
    pub size_bytes: u64,
    /// Logical plaintext byte size visible to the OS filesystem.
    pub plain_size_bytes: u64,
    pub mime_type: String,
    /// SHA-256 hex digest of the plaintext file.
    pub sha256: String,
    pub chunk_size: u64,
    pub chunk_count: u32,
    pub is_encrypted: bool,
    pub encryption_id: Option<String>,
    pub telegram_message_id: Option<i32>,
    pub version: i64,
    pub is_deleted: bool,
    pub imported: bool,
    pub created_at: DateTime<Utc>,
    pub modified_at: DateTime<Utc>,
    pub accessed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileChunkRecord {
    pub id: String,
    pub file_id: String,
    pub chunk_index: u32,
    pub plain_offset: u64,
    pub plain_size: u64,
    pub cipher_size: u64,
    pub telegram_channel_id: i64,
    pub telegram_message_id: i32,
    pub telegram_file_id: Option<String>,
    pub sha256_plain: String,
    pub sha256_cipher: String,
    pub nonce: Option<Vec<u8>>,
    pub status: ChunkStatus,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChunkStatus {
    Pending,
    Uploaded,
    Verified,
    Failed,
}

impl ChunkStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Uploaded => "uploaded",
            Self::Verified => "verified",
            Self::Failed => "failed",
        }
    }

    pub fn from_db(s: &str) -> Self {
        match s {
            "uploaded" => Self::Uploaded,
            "verified" => Self::Verified,
            "failed" => Self::Failed,
            _ => Self::Pending,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    Upload,
    Download,
}

impl TransferDirection {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Upload => "upload",
            Self::Download => "download",
        }
    }
    pub fn from_db(s: &str) -> Self {
        if s == "download" {
            Self::Download
        } else {
            Self::Upload
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferStatus {
    Pending,
    Running,
    Paused,
    Completed,
    Failed,
    Cancelled,
}

impl TransferStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
    pub fn from_db(s: &str) -> Self {
        match s {
            "running" => Self::Running,
            "paused" => Self::Paused,
            "completed" => Self::Completed,
            "failed" => Self::Failed,
            "cancelled" => Self::Cancelled,
            _ => Self::Pending,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferRecord {
    pub id: String,
    pub account_id: String,
    pub file_id: Option<String>,
    pub direction: TransferDirection,
    pub local_path: String,
    pub remote_path: String,
    pub total_bytes: u64,
    pub transferred_bytes: u64,
    pub total_chunks: u32,
    pub completed_chunks: u32,
    pub status: TransferStatus,
    pub error_message: Option<String>,
    pub attempt_count: u32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptionMetadata {
    pub id: String,
    pub account_id: String,
    pub label: String,
    pub kdf_algorithm: String,
    pub kdf_memory_kib: u32,
    pub kdf_iterations: u32,
    pub kdf_parallelism: u32,
    pub kdf_salt: Vec<u8>,
    pub cipher: String,
    pub key_check_nonce: Vec<u8>,
    pub key_check_ciphertext: Vec<u8>,
    pub wrapped_master_key_nonce: Vec<u8>,
    pub wrapped_master_key: Vec<u8>,
    pub recovery_hint: Option<String>,
    pub created_at: DateTime<Utc>,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncStateRecord {
    pub id: String,
    pub channel_id: String,
    pub local_revision: i64,
    pub remote_revision: i64,
    pub remote_index_message_id: Option<i32>,
    pub last_snapshot_sha256: Option<String>,
    pub device_id: String,
    pub last_synced_at: Option<DateTime<Utc>>,
    pub pending_conflicts_json: Option<String>,
    pub status: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Directory,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirEntryInfo {
    pub id: String,
    pub name: String,
    pub virtual_path: String,
    pub kind: EntryKind,
    pub size: u64,
    pub is_encrypted: bool,
    pub created_at: DateTime<Utc>,
    pub modified_at: DateTime<Utc>,
}

/// Complete portable snapshot of metadata for backup, restore, and Telegram channel sync.
/// Never contains Telegram sessions, API hashes, passphrases, or raw master keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexSnapshot {
    pub schema_version: u32,
    pub revision: i64,
    pub device_id: String,
    pub channel_id: String,
    pub created_at: DateTime<Utc>,
    pub folders: Vec<FolderRecord>,
    pub files: Vec<FileRecord>,
    pub chunks: Vec<FileChunkRecord>,
    pub encryption_metadata: Vec<EncryptionMetadata>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadedBlob {
    pub telegram_channel_id: i64,
    pub telegram_message_id: i32,
    pub telegram_file_id: Option<String>,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelInfo {
    pub telegram_channel_id: i64,
    pub access_hash: i64,
    pub title: String,
    pub is_broadcast: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteDocumentInfo {
    pub message_id: i32,
    pub file_name: String,
    pub size_bytes: u64,
    pub mime_type: String,
    pub caption: String,
    pub date: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheStats {
    pub entries: usize,
    pub total_bytes: u64,
    pub max_bytes: u64,
    pub hits: u64,
    pub misses: u64,
}
