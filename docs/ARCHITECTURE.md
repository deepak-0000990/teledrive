# Tele2Drive-RS Architecture

## Overview

Tele2Drive-RS is structured as a modular Cargo workspace with a single shared Rust core. Platform-specific filesystem and credential integrations are isolated behind traits and `#[cfg(...)]` boundaries so Telegram, encryption, storage, transfer, cache, and sync logic are never duplicated between Windows and Linux.

## Module Map & Dependency Graph

```mermaid
flowchart TD
    CORE["tele2drive-core<br/>(types, traits, errors, config, path rules)"]
    SEC["tele2drive-security<br/>(DPAPI / libsecret / keyring, Zeroize, perms)"]
    CRYPTO["tele2drive-crypto<br/>(Argon2id, AES-256-GCM chunks, recovery kit)"]
    STORAGE["tele2drive-storage<br/>(SQLx SQLite, migrations, backup/restore)"]
    CACHE["tele2drive-cache<br/>(bounded disk cache, LRU eviction)"]
    TG["tele2drive-telegram<br/>(grammers 0.12 MTProto, auth, QR, channels)"]
    XFER["tele2drive-transfer<br/>(chunking, retries, FLOOD_WAIT, verify)"]
    SYNC["tele2drive-sync<br/>(channel index snapshot, conflict resolution)"]
    FS["tele2drive-fs<br/>(VirtualFs, inode map, streaming read/write)"]
    PLAT["tele2drive-platform<br/>(Linux fuser 0.23 / Windows winfsp 0.13)"]
    API["tele2drive-api<br/>(Axum localhost-only auth HTTP/WebDAV)"]
    APP["tele2drive-app<br/>(lifecycle & service wiring)"]
    CLI["tele2drive-cli<br/>(clap CLI binary)"]
    GUI["desktop/src-tauri<br/>(optional Tauri 2 + tray + TS UI)"]

    SEC --> CORE
    CRYPTO --> CORE
    STORAGE --> CORE
    CACHE --> CORE
    TG --> CORE
    TG --> SEC
    XFER --> CORE
    XFER --> CRYPTO
    XFER --> CACHE
    XFER --> STORAGE
    SYNC --> CORE
    SYNC --> STORAGE
    SYNC --> CRYPTO
    FS --> CORE
    FS --> STORAGE
    FS --> XFER
    FS --> CACHE
    FS --> CRYPTO
    PLAT --> CORE
    PLAT --> FS
    API --> CORE
    API --> FS
    APP --> CORE
    APP --> SEC
    APP --> CRYPTO
    APP --> STORAGE
    APP --> CACHE
    APP --> TG
    APP --> XFER
    APP --> SYNC
    APP --> FS
    APP --> PLAT
    APP --> API
    CLI --> APP
    GUI --> APP
```

## Mapping to Required Modules

| Requirement Module | Crate / Directory |
| --- | --- |
| 1. `app` | `crates/app` (`tele2drive-app`) |
| 2. `core` | `crates/core` (`tele2drive-core`) |
| 3. `telegram` | `crates/telegram` (`tele2drive-telegram`) |
| 4. `storage` | `crates/storage` (`tele2drive-storage`) |
| 5. `filesystem` | `crates/fs` (`tele2drive-fs`) |
| 6. `platform` | `crates/platform` (`tele2drive-platform`) |
| 7. `transfer` | `crates/transfer` (`tele2drive-transfer`) |
| 8. `encryption` | `crates/crypto` (`tele2drive-crypto`) |
| 9. `cache` | `crates/cache` (`tele2drive-cache`) |
| 10. `sync` | `crates/sync` (`tele2drive-sync`) |
| 11. `api` | `crates/api` (`tele2drive-api`) |
| 12. `cli` | `crates/cli` (`tele2drive-cli`) |
| 13. `desktop` | `desktop/` (Tauri 2 backend + HTML/CSS/TS UI) |
| 14. `security` | `crates/security` (`tele2drive-security`) |

## Key Design Decisions

### 1. Chunked Content & Random-Access Streaming
- Large files are split into fixed plaintext chunks (`chunk_size`, default **16 MiB**, configurable from 256 KiB up to Telegram's current per-file limit: 2 GiB standard / 4 GiB Premium).
- Each chunk is uploaded as an independent document message in the private storage channel with a compact caption containing only non-sensitive metadata tag (`t2d:v1:<file_id>:<chunk_index>`), keeping file names and sizes confidential when encryption is enabled.
- When encrypted, each chunk uses **AES-256-GCM** with a unique 96-bit nonce and **AAD** binding `file_id || chunk_index || plain_offset || plain_size`.
- Random reads (`read(offset, len)`) map byte ranges strictly to the covering chunk indices, check the local chunk cache, and fetch/decrypt only missing chunks (or sub-ranges when unencrypted via `upload.getFile` offset/limit).
- Writes buffer into temporary staging files on disk (not RAM) and commit chunked uploads on `flush`/`fsync`/`release`, avoiding out-of-memory errors on multi-GB files.

### 2. Telegram MTProto & Crate Feasibility
- **`grammers-client` / `grammers-session` / `grammers-mtsender` / `grammers-tl-types` 0.12.0**:
  - Pure Rust MTProto; no TDLib C++ build required.
  - Persistent sessions via owner-restricted `FileSession` (JSON with `0600` Unix permissions; avoids `libsql-ffi` / `sqlx-sqlite` C symbol collision).
  - Phone + code + 2FA login via `auth.sendCode`, `auth.signIn`, and `check_password` (both phone and QR flows persist the self peer via `finish_login`).
  - QR login via raw TL `auth.exportLoginToken` / `auth.importLoginToken` (with `invoke_in_dc` + `set_home_dc_id` on `MigrateTo`) + `base64url` `tg://login?token=...` deep link and auto-refresh on `AUTH_TOKEN_EXPIRED`.
  - Private channel creation via `channels.createChannel` (`broadcast: true`, `megagroup: false`).
  - Range reads via raw TL `upload.getFile` aligned to Telegram's 4 KiB offset/limit constraints (1 MiB max per RPC).
  - Rate-limit handling parses `FLOOD_WAIT_<n>` errors and applies bounded retry with jitter.

### 3. Virtual Filesystem Platform Adapters
- **Linux (`fuser` 0.23.0)**: communicates directly with `/dev/fuse` and invokes `fusermount3` for unprivileged mount/unmount. Uses `&self` thread-safe `Filesystem` trait with a dedicated Tokio runtime handle bridged via `rt.block_on(...)` from FUSE worker threads.
- **Windows (`winfsp` 0.13.3+winfsp-2.1)**: delay-loads `winfsp-x64.dll` via `build.rs`. Implements `FileSystemContext` mapping NT paths, `FILE_STANDARD_INFO`/`FILE_BASIC_INFO`, directory enumeration, create/read/write/rename/delete/cleanup/flush onto the exact same `VirtualFs` trait.

### 4. Metadata Database (SQLite via SQLx 0.8)
Tables created by `crates/storage/migrations/0001_initial.sql`:
- `accounts`
- `storage_channels`
- `folders`
- `files`
- `file_chunks`
- `transfers`
- `encryption_metadata`
- `sync_state`
- `application_settings`

WAL mode, foreign keys (`PRAGMA foreign_keys = ON`), busy timeout, and atomic transactions ensure crash safety.

### 5. Metadata Synchronization & Conflict Resolution
- Periodically or on demand, `tele2drive-sync` exports a deterministic JSON snapshot (`IndexSnapshot`) containing folders, files, chunks, and non-secret encryption metadata (never plaintext keys, API hashes, or session bytes).
- Snapshot is optionally encrypted with the user's master key, gzip-compressed, checksummed with SHA-256, and uploaded as a dedicated message in the storage channel (referencing `index_message_id` in the channel header/latest pinned message).
- On pull, if `remote_revision > local_revision` and local has no diverging changes, fast-forward merge applies cleanly.
- If both local and remote changed since `last_synced_revision`, conflict detection preserves **both** versions:
  - Identical SHA-256 & size -> auto-deduplicate.
  - Diverging content on same path -> remote keeps canonical name or conflict copy `<name> (conflict-<device>-<ts>).<ext>` is created (configurable policy: `KeepBoth`, `PreferRemote`, `PreferLocal`).
  - Deletions vs edits -> edit wins by default so data is never silently lost.

### 6. Platform-Specific Limitations
- **Telegram API limits**: 2 GiB/file standard (4 GiB Premium), per-account flood waits, no server-side atomic POSIX rename/overwrite, and `upload.getFile` requires 4 KiB-aligned offsets and power-of-two/4 KiB limits (<= 1 MiB).
- **Linux FUSE 3**: requires `/dev/fuse` and `fusermount3`. Extended attributes, hard links, symlinks, and POSIX `flock`/`fcntl` locks are intentionally unsupported/stubbed (`ENOSYS`/`EOPNOTSUPP`) to match cloud object semantics.
- **Windows WinFsp**: requires WinFsp runtime driver installed. Windows Explorer aggressively reads thumbnails, `desktop.ini`, and `Thumbs.db`; filtering/caching metadata minimizes Telegram RPC storms. Case-insensitive path lookup compatibility is handled in the Windows adapter.
- **Cross-compilation**: WinFsp linking and runtime tests require a Windows 10/11 host with WinFsp SDK installed.

## CI/CD Pipeline

```mermaid
flowchart LR
    PUSH["Push / PR to main"] --> CI["ci.yml"]
    TAG["Tag push v*"] --> REL["release.yml"]

    subgraph CI_JOBS["CI (ci.yml)"]
        LINUX_CI["rust-linux<br/>fmt, clippy, test, doc"]
        WIN_CI["rust-windows<br/>WinFsp 2.1 SDK, clippy, test"]
        UI_CI["desktop-frontend<br/>npm install, tsc, vite build"]
        AUDIT["audit (advisory)<br/>cargo audit"]
    end

    CI --> LINUX_CI
    CI --> WIN_CI
    CI --> UI_CI
    CI --> AUDIT

    subgraph REL_JOBS["Release (release.yml)"]
        BL["build-linux<br/>tar.gz + sha256"]
        BW["build-windows<br/>zip + NSIS installer + sha256"]
        PUB["publish<br/>SHA256SUMS.txt + GitHub Release"]
    end

    REL --> BL
    REL --> BW
    BL --> PUB
    BW --> PUB
```

- **`.github/workflows/ci.yml`** validates Linux, Windows (with WinFsp 2.1 Developer SDK), the Tauri frontend TypeScript/Vite build, and runs an advisory `cargo audit`.
- **`.github/workflows/release.yml`** builds release binaries on `v*` tags (or manual dispatch), smoke-tests `--version`, packages platform archives plus the Windows NSIS installer, and publishes a GitHub Release with `SHA256SUMS.txt`.
- **`.github/dependabot.yml`** schedules weekly dependency updates for Cargo (`/`), GitHub Actions (`/`), and npm (`/desktop`).
