# Development Roadmap

## Phase 1 — Foundation
- [x] Cargo workspace with 13 Rust crates + `desktop/` Tauri 2 scaffold
- [x] Shared configuration (`tele2drive-core::config`) with OS-appropriate data/config/cache dirs
- [x] Tokio async runtime & structured `tracing` logging (secret-redacting hygiene)
- [x] SQLite via SQLx + embedded migration (`0001_initial.sql`) covering all 9 tables
- [x] Linux & Windows build target configuration

## Phase 2 — Telegram Integration
- [x] `grammers` 0.12 MTProto client wrapper with owner-restricted `FileSession` (avoids `libsql-ffi` / `sqlx-sqlite` symbol collision)
- [x] Phone + login code + 2FA authentication flow (persists user peer via `finish_login`)
- [x] QR login flow (`auth.exportLoginToken` + DC migration via `invoke_in_dc` + auto-refresh on expiry)
- [x] Private storage channel creation, listing, selection, and access validation
- [x] Basic document upload/download + chunked streaming `upload.getFile` range reader
- [x] `FLOOD_WAIT` parser & retry policy
- [ ] Live end-to-end verification with a personal Telegram account (requires user API ID/Hash)

## Phase 3 — Storage Engine & Transfer Pipeline
- [x] Full SQLite repositories for accounts, channels, folders, files, chunks, transfers, encryption metadata, sync state, and settings
- [x] Chunked async upload/download engine with bounded concurrency
- [x] Whole-file and per-chunk SHA-256 verification
- [x] Resume/recovery for interrupted transfers
- [x] Rename, move, copy, delete, mkdir, metadata read, and existing-channel-message import
- [x] Unit & integration tests against temporary SQLite DBs and in-memory test transport

## Phase 4 — Virtual Filesystem
- [x] Shared `VirtualFs` trait & `Tele2DriveFs` implementation with inode table, staging files, and random-access chunk reads
- [x] Linux FUSE 3 adapter (`fuser` 0.23) supporting lookup, getattr, setattr, readdir, open, read, write, create, unlink, mkdir, rmdir, rename, flush, fsync, release, statfs
- [x] Windows WinFsp adapter (`winfsp` 0.13) behind `#[cfg(windows)]` with delay-load `build.rs` and `delete_on_close` support
- [x] In-process integration tests for `Tele2DriveFs`
- [ ] Live Linux `/dev/fuse` mount test (run manually in a session with FUSE device access)
- [ ] Native Windows 10/11 WinFsp compile, mount, and Explorer verification (CI workflow added in `.github/workflows/ci.yml`)

## Phase 5 — Security & Encryption
- [x] Argon2id KDF + AES-256-GCM key wrapping + per-chunk AEAD with AAD binding
- [x] Recovery kit export/import (printable hex/JSON bundle)
- [x] Path validation & traversal prevention
- [x] Linux Secret Service (`libsecret` via `keyring`) credential store
- [x] Windows DPAPI (`CryptProtectData`/`CryptUnprotectData`) credential store behind `#[cfg(windows)]`
- [x] Strict file permissions (`0600` on Unix) & `zeroize` secret wrappers
- [x] Encrypted upload/download & tamper-detection tests

## Phase 6 — Advanced Features
- [x] On-demand streaming range reads (avoids downloading full videos)
- [x] Bounded local chunk/file cache with LRU eviction and stats
- [x] Cross-device index synchronization via designated Telegram channel message
- [x] Conflict detection and safe resolution (`KeepBoth`, `PreferRemote`, `PreferLocal`)
- [x] Index backup/export and restore/recovery
- [x] Localhost-only authenticated HTTP/WebDAV bridge (`axum` on `127.0.0.1`)

## Phase 7 — UI, CLI & Distribution
- [x] Full `tele2drive` CLI (`init`, `auth`, `channel`, `ls`, `stat`, `mkdir`, `upload`, `download`, `rm`, `mv`, `cp`, `import`, `crypto`, `cache`, `sync`, `backup`, `restore`, `mount`, `serve`, `transfers`, `status`)
- [x] Tauri 2 desktop source (`desktop/src-tauri` + HTML/CSS/TS UI + tray menu)
- [x] Packaging scripts & configs (`packaging/linux/`, `packaging/windows/tele2drive.nsi`)
- [x] GitHub Actions CI, release, and Dependabot workflows (`.github/workflows/ci.yml`, `.github/workflows/release.yml`, `.github/dependabot.yml`)
- [x] Architecture, installation, security, and troubleshooting documentation
- [ ] Build Tauri desktop bundle & installers (requires Node.js + Tauri CLI on target OS)
