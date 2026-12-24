<<<<<<< HEAD
# teledrive
=======
# Tele2Drive-RS

A cross-platform, personal-use virtual drive backed by your own Telegram account (MTProto), written in Rust for **Linux (FUSE 3)** and **Windows 10/11 (WinFsp)**.

> Inspired by [Tele2Drive](https://github.com/dimzfrantic/Tele2Drive) (fork of *Xerife TeleDisco* © 2026 Xerife Tech). This is a clean-room Rust reimplementation using no Node.js or Electron. See [ATTRIBUTION.md](ATTRIBUTION.md) for license and credit details.

## Key Features

- **Personal Telegram MTProto (`grammers` 0.12)** — phone + SMS/app code, two-step verification (2FA), QR-code login (`auth.exportLoginToken`), persistent SQLite session storage, private storage channel creation & management.
- **Chunked, resumable, streaming transfers** — configurable chunk sizes (default 16 MiB), bounded async concurrency, exponential backoff + `FLOOD_WAIT` handling, SHA-256 integrity verification, no whole-file RAM buffering.
- **Cross-platform virtual drive**
  - **Linux:** FUSE 3 via pure-Rust `fuser` (mounts e.g. `/mnt/tele2drive`).
  - **Windows 10/11:** WinFsp via `winfsp-rs` (mounts e.g. `T:`).
  - Both share the exact same Rust core, storage engine, cache, crypto, and filesystem abstraction.
- **SQLite metadata & cross-device sync** — SQLx with migrations, full index backup/restore, and synchronization via a pinned/designated message in your private Telegram storage channel with optimistic revision conflict detection.
- **Optional client-side encryption** — per-chunk AES-256-GCM with AAD binding (`file_id`, `chunk_index`, `offset`, `size`) enabling random-access encrypted streaming, Argon2id KDF, key wrapping, and recovery kit export/import.
- **OS-native credential protection** — Windows DPAPI (`CryptProtectData`/`CryptUnprotectData`), Linux Secret Service (`libsecret` via `keyring`), strict `0600` session file permissions, zeroized secrets, and no secret logging.
- **Bounded local cache** — chunk-aware disk cache with LRU eviction for fast random reads and reduced Telegram traffic.
- **Optional localhost-only HTTP/WebDAV bridge** — Axum bound exclusively to `127.0.0.1` with constant-time token authentication.
- **CLI & optional Tauri 2 desktop app** — full terminal CLI (`tele2drive`) works headless; Tauri 2 UI source is included in `desktop/` with system tray integration.

## Status & Verification Honesty

| Component | Target | Status |
| --- | --- | --- |
| Core workspace, config, SQLite, migrations | Linux & Windows | Implemented & tested on Linux |
| Crypto (AES-256-GCM, Argon2id, recovery kit) | Linux & Windows | Implemented & tested on Linux |
| Security (zeroize, path validation, Secret Service / DPAPI) | Linux & Windows | Linux tested; Windows DPAPI gated behind `#[cfg(windows)]` |
| Telegram MTProto client (`grammers` 0.12) | Linux & Windows | Compiled; requires live Telegram API credentials for end-to-end login test |
| Transfer engine, cache, sync engine | Linux & Windows | Implemented & tested on Linux |
| Shared VirtualFs (`tele2drive-fs`) | Linux & Windows | Implemented & tested on Linux |
| Linux FUSE 3 adapter (`fuser` 0.23) | Linux | Implemented & compiled; live mount requires `/dev/fuse` + permissions |
| Windows WinFsp adapter (`winfsp` 0.13) | Windows 10/11 | Implemented behind `#[cfg(windows)]`; **must be compiled & tested on Windows with WinFsp installed** |
| Localhost HTTP/WebDAV bridge (`axum`) | Linux & Windows | Implemented & tested on Linux |
| CLI (`tele2drive`) | Linux & Windows | Implemented & tested on Linux |
| Tauri 2 desktop UI (`desktop/`) | Linux & Windows | Source scaffolded; requires Node.js + Tauri CLI + platform webview libs to bundle |

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — module boundaries, dependency graph, data flow, and design decisions
- [docs/ROADMAP.md](docs/ROADMAP.md) — phased implementation plan and platform limits
- [docs/INSTALLATION.md](docs/INSTALLATION.md) — building & installing dependencies (WinFsp, FUSE 3, libsecret, Node/Tauri)
- [docs/SECURITY.md](docs/SECURITY.md) — threat model, encryption design, credential storage, recovery process
- [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) — common Telegram, FUSE, WinFsp, and sync issues
- [ATTRIBUTION.md](ATTRIBUTION.md) — original Tele2Drive license notes and third-party notices

## Quick Start (Linux)

```bash
# 1. Install system dependencies (Debian/Ubuntu)
sudo apt install fuse3 libfuse3-dev libsecret-1-dev pkg-config build-essential
# Arch/EndeavourOS:
sudo pacman -S fuse3 libsecret pkgconf base-devel

# 2. Build & test
cargo test --workspace
cargo build --release -p tele2drive-cli

# 3. Configure & authenticate (get API ID / Hash from https://my.telegram.org)
./target/release/tele2drive init
./target/release/tele2drive auth login --api-id <ID> --api-hash <HASH> --phone "+1..."
# or QR login:
./target/release/tele2drive auth qr --api-id <ID> --api-hash <HASH>

# 4. Create or select a private storage channel
./target/release/tele2drive channel create "Tele2Drive Storage"

# 5. Use directly or mount as FUSE 3 drive
./target/release/tele2drive upload ./hello.txt /hello.txt
./target/release/tele2drive ls /
./target/release/tele2drive mount /mnt/tele2drive
```

## License

MIT OR Apache-2.0 for this clean-room Rust implementation. See [ATTRIBUTION.md](ATTRIBUTION.md) for upstream inspiration credits and dependency licenses (including WinFsp GPLv3 + FLOSS exception).
>>>>>>> 5e41c43 (Initial commit)
