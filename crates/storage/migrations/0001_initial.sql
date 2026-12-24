-- Tele2Drive-RS Initial SQLite Schema (v1)
-- Covers all required tables: accounts, storage_channels, files, folders,
-- file_chunks, transfers, encryption_metadata, sync_state, application_settings.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS accounts (
    id                TEXT PRIMARY KEY,
    telegram_user_id  INTEGER,
    phone_masked      TEXT,
    username          TEXT,
    display_name      TEXT,
    api_id            INTEGER NOT NULL,
    session_ref       TEXT NOT NULL,
    active            INTEGER NOT NULL DEFAULT 1,
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS storage_channels (
    id                  TEXT PRIMARY KEY,
    account_id          TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    telegram_channel_id INTEGER NOT NULL,
    access_hash         INTEGER NOT NULL,
    title               TEXT NOT NULL,
    index_message_id    INTEGER,
    is_default          INTEGER NOT NULL DEFAULT 0,
    last_verified_at    TEXT,
    created_at          TEXT NOT NULL,
    UNIQUE(account_id, telegram_channel_id)
);

CREATE TABLE IF NOT EXISTS folders (
    id            TEXT PRIMARY KEY,
    channel_id    TEXT NOT NULL REFERENCES storage_channels(id) ON DELETE CASCADE,
    parent_id     TEXT REFERENCES folders(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    virtual_path  TEXT NOT NULL,
    version       INTEGER NOT NULL DEFAULT 1,
    is_deleted    INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL,
    modified_at   TEXT NOT NULL,
    UNIQUE(channel_id, virtual_path)
);

CREATE INDEX IF NOT EXISTS idx_folders_parent ON folders(channel_id, parent_id) WHERE is_deleted = 0;

CREATE TABLE IF NOT EXISTS encryption_metadata (
    id                       TEXT PRIMARY KEY,
    account_id               TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    label                    TEXT NOT NULL,
    kdf_algorithm            TEXT NOT NULL,
    kdf_memory_kib           INTEGER NOT NULL,
    kdf_iterations           INTEGER NOT NULL,
    kdf_parallelism          INTEGER NOT NULL,
    kdf_salt                 BLOB NOT NULL,
    cipher                   TEXT NOT NULL,
    key_check_nonce          BLOB NOT NULL,
    key_check_ciphertext     BLOB NOT NULL,
    wrapped_master_key_nonce BLOB NOT NULL,
    wrapped_master_key       BLOB NOT NULL,
    recovery_hint            TEXT,
    created_at               TEXT NOT NULL,
    active                   INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS files (
    id                   TEXT PRIMARY KEY,
    channel_id           TEXT NOT NULL REFERENCES storage_channels(id) ON DELETE CASCADE,
    folder_id            TEXT REFERENCES folders(id) ON DELETE CASCADE,
    name                 TEXT NOT NULL,
    virtual_path         TEXT NOT NULL,
    size_bytes           INTEGER NOT NULL,
    plain_size_bytes     INTEGER NOT NULL,
    mime_type            TEXT NOT NULL,
    sha256               TEXT NOT NULL,
    chunk_size           INTEGER NOT NULL,
    chunk_count          INTEGER NOT NULL,
    is_encrypted         INTEGER NOT NULL DEFAULT 0,
    encryption_id        TEXT REFERENCES encryption_metadata(id) ON DELETE SET NULL,
    telegram_message_id  INTEGER,
    version              INTEGER NOT NULL DEFAULT 1,
    is_deleted           INTEGER NOT NULL DEFAULT 0,
    imported             INTEGER NOT NULL DEFAULT 0,
    created_at           TEXT NOT NULL,
    modified_at          TEXT NOT NULL,
    accessed_at          TEXT NOT NULL,
    UNIQUE(channel_id, virtual_path)
);

CREATE INDEX IF NOT EXISTS idx_files_folder ON files(channel_id, folder_id) WHERE is_deleted = 0;
CREATE INDEX IF NOT EXISTS idx_files_path ON files(channel_id, virtual_path) WHERE is_deleted = 0;

CREATE TABLE IF NOT EXISTS file_chunks (
    id                   TEXT PRIMARY KEY,
    file_id              TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    chunk_index          INTEGER NOT NULL,
    plain_offset         INTEGER NOT NULL,
    plain_size           INTEGER NOT NULL,
    cipher_size          INTEGER NOT NULL,
    telegram_channel_id  INTEGER NOT NULL,
    telegram_message_id  INTEGER NOT NULL,
    telegram_file_id     TEXT,
    sha256_plain         TEXT NOT NULL,
    sha256_cipher        TEXT NOT NULL,
    nonce                BLOB,
    status               TEXT NOT NULL,
    created_at           TEXT NOT NULL,
    UNIQUE(file_id, chunk_index)
);

CREATE INDEX IF NOT EXISTS idx_chunks_file ON file_chunks(file_id, chunk_index);

CREATE TABLE IF NOT EXISTS transfers (
    id                TEXT PRIMARY KEY,
    account_id        TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    file_id           TEXT REFERENCES files(id) ON DELETE SET NULL,
    direction         TEXT NOT NULL,
    local_path        TEXT NOT NULL,
    remote_path       TEXT NOT NULL,
    total_bytes       INTEGER NOT NULL,
    transferred_bytes INTEGER NOT NULL DEFAULT 0,
    total_chunks      INTEGER NOT NULL DEFAULT 0,
    completed_chunks  INTEGER NOT NULL DEFAULT 0,
    status            TEXT NOT NULL,
    error_message     TEXT,
    attempt_count     INTEGER NOT NULL DEFAULT 0,
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL,
    completed_at      TEXT
);

CREATE INDEX IF NOT EXISTS idx_transfers_status ON transfers(status);

CREATE TABLE IF NOT EXISTS sync_state (
    id                      TEXT PRIMARY KEY,
    channel_id              TEXT NOT NULL UNIQUE REFERENCES storage_channels(id) ON DELETE CASCADE,
    local_revision          INTEGER NOT NULL DEFAULT 0,
    remote_revision         INTEGER NOT NULL DEFAULT 0,
    remote_index_message_id INTEGER,
    last_snapshot_sha256    TEXT,
    device_id               TEXT NOT NULL,
    last_synced_at          TEXT,
    pending_conflicts_json  TEXT,
    status                  TEXT NOT NULL DEFAULT 'idle'
);

CREATE TABLE IF NOT EXISTS application_settings (
    key        TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
