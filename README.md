# Tele2Drive-RS

A cross-platform, personal-use virtual drive backed by your own Telegram account (MTProto), written in Rust for **Linux (FUSE 3)** and **Windows 10/11 (WinFsp)**.

> Inspired by [Tele2Drive](https://github.com/dimzfrantic/Tele2Drive) (fork of *Xerife TeleDisco* © 2026 Xerife Tech). This is a clean-room Rust reimplementation using no Node.js or Electron. See [ATTRIBUTION.md](ATTRIBUTION.md) for license and credit details.

## Key Features

- **Personal Telegram MTProto (`grammers` 0.12)** — phone + SMS/app code, two-step verification (2FA), QR-code login (`auth.exportLoginToken`), persistent owner-restricted file session storage (`FileSession`), private storage channel creation & management.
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
| Telegram MTProto client (`grammers` 0.12) | Linux & Windows | Compiled with custom `FileSession` (avoids `libsql-ffi` / `sqlx-sqlite` symbol collision) & 2FA SRP flow; requires live Telegram API credentials for end-to-end login test |
| Transfer engine, cache, sync engine | Linux & Windows | Implemented & tested on Linux (including empty file, cancellation, tamper & wrong-key tests) |
| Shared VirtualFs (`tele2drive-fs`) | Linux & Windows | Implemented & tested on Linux |
| Linux FUSE 3 adapter (`fuser` 0.23) | Linux | Implemented & compiled; live mount requires `/dev/fuse` + permissions |
| Windows WinFsp adapter (`winfsp` 0.13) | Windows 10/11 | Implemented behind `#[cfg(windows)]` (including `delete_on_close`); **must be compiled & tested on Windows with WinFsp installed** |
| Localhost HTTP/WebDAV bridge (`axum`) | Linux & Windows | Implemented & tested on Linux |
| CLI (`tele2drive`) | Linux & Windows | Implemented & tested on Linux (27 workspace tests passing, `clippy -D warnings` clean) |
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

# 2. Test & install
cargo test --workspace
cargo install --path crates/cli

# 3. Configure & authenticate (get API ID / Hash from https://my.telegram.org)
# Omit --api-hash so the CLI prompts securely without saving it to shell history
tele2drive init
tele2drive auth login --api-id <ID> --phone "+1..."
# or QR login:
tele2drive auth qr --api-id <ID>

# 4. Create or select a private storage channel
tele2drive channel create "Tele2Drive Storage"

# 5. (Recommended) Enable client-side encryption
tele2drive crypto init
tele2drive crypto export-recovery recovery.json

# 6. Use directly or mount as FUSE 3 drive
tele2drive upload ./hello.txt /hello.txt
tele2drive ls /
mkdir -p ~/tele2drive
tele2drive mount ~/tele2drive
# Press Ctrl+C (or run `fusermount3 -u ~/tele2drive`) to unmount
```

## Quick Start (Windows 10 / 11)

> **Note:** The Windows WinFsp and DPAPI backends have not yet been compiled or tested on Windows.

### 1. Install Prerequisites (PowerShell)

1. **WinFsp 2.1+** (required to mount a virtual drive letter like `T:` — install **Runtime + Developer** components if building from source):
   ```powershell
   winget install WinFsp.WinFsp
   ```
   Or download the signed MSI from <https://winfsp.dev/rel/>.
2. **Rust stable (MSVC toolchain)** (`x86_64-pc-windows-msvc`):
   ```powershell
   winget install Rustlang.Rustup
   rustup default stable-x86_64-pc-windows-msvc
   ```
3. **Visual Studio Build Tools** with the **"Desktop development with C++"** workload:
   ```powershell
   winget install Microsoft.VisualStudio.2022.BuildTools --override "--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
   ```
4. Restart PowerShell after installation so `cargo` and MSVC tools are on `PATH`.

### 2. Build & Install `tele2drive`

```powershell
cd path\to\tele2drive-rs
cargo test --workspace
cargo install --path crates\cli
```

Verify installation:
```powershell
tele2drive --version
```

*(Alternatively, run `cargo build --release -p tele2drive-cli` to produce `target\release\tele2drive.exe`.)*

### 3. Get Telegram API Credentials

1. Sign in at <https://my.telegram.org>.
2. Open **API development tools** and create an application.
3. Copy your integer **API ID** and secret **API Hash** (the CLI stores your API Hash using Windows DPAPI, not in `config.toml`).

### 4. Configure, Authenticate & Create a Storage Channel

```powershell
# Initialize config and local directories
tele2drive init

# Authenticate (omit --api-hash to enter it securely at the prompt)
tele2drive auth qr --api-id <ID>
# or phone login (supports 2FA):
tele2drive auth login --api-id <ID> --phone "+1..."

# Create or select a private Telegram storage channel
tele2drive channel create "Tele2Drive Storage"
tele2drive status
```

### 5. (Recommended) Enable Client-Side Encryption

```powershell
tele2drive crypto init
tele2drive crypto export-recovery recovery.json
```
Store the printed recovery key separately offline.

### 6. Mount as a Windows Drive Letter (e.g. `T:`)

```powershell
tele2drive mount T:
```
Open **File Explorer** — `T:` behaves like a regular drive while that command is running. Press **`Ctrl+C`** to unmount cleanly.

Or use the CLI directly without mounting:
```powershell
tele2drive upload .\hello.txt /hello.txt
tele2drive ls /
tele2drive download /hello.txt .\restored.txt
```

### Optional: Build the Windows NSIS Installer

```powershell
winget install NSIS.NSIS
cargo build --release -p tele2drive-cli
makensis packaging\windows\tele2drive.nsi
```
This outputs `packaging\windows\Tele2Drive-RS-Setup.exe` (checks whether WinFsp is installed and prompts the user if missing).

### Optional: Build the Tauri 2 Desktop App

Requires Node.js 20+ (WebView2 is preinstalled on Windows 11):
```powershell
cd desktop
npm install
npm run tauri build
```

## License

MIT OR Apache-2.0 for this clean-room Rust implementation. See [ATTRIBUTION.md](ATTRIBUTION.md) for upstream inspiration credits and dependency licenses (including WinFsp GPLv3 + FLOSS exception).
