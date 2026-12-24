use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("invalid path '{path}': {reason}")]
    InvalidPath { path: String, reason: String },

    #[error("not found: {0}")]
    NotFound(String),

    #[error("already exists: {0}")]
    AlreadyExists(String),

    #[error("not a directory: {0}")]
    NotADirectory(String),

    #[error("is a directory: {0}")]
    IsADirectory(String),

    #[error("directory not empty: {0}")]
    DirectoryNotEmpty(String),

    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("database error: {0}")]
    Database(String),

    #[error("telegram error: {0}")]
    Telegram(String),

    #[error("telegram rate limited; retry after {seconds}s")]
    RateLimited { seconds: u64 },

    #[error("authentication required: {0}")]
    AuthRequired(String),

    #[error("encryption error: {0}")]
    Crypto(String),

    #[error("encryption is locked; unlock with passphrase first")]
    CryptoLocked,

    #[error("integrity verification failed: {0}")]
    Integrity(String),

    #[error("transfer error: {0}")]
    Transfer(String),

    #[error("transfer cancelled")]
    Cancelled,

    #[error("cache error: {0}")]
    Cache(String),

    #[error("sync conflict: {0}")]
    SyncConflict(String),

    #[error("sync error: {0}")]
    Sync(String),

    #[error("security/credential store error: {0}")]
    Security(String),

    #[error("filesystem error: {0}")]
    Filesystem(String),

    #[error("unsupported operation: {0}")]
    Unsupported(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("internal error: {0}")]
    Internal(String),
}
