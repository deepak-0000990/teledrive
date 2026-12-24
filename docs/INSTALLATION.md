# Installation & Build Instructions

## External System Dependencies

### Linux
- **Rust stable** (`rustup`), `gcc`/`clang`, `pkg-config`
- **FUSE 3**: `fuse3`, `libfuse3-dev` (Debian/Ubuntu) or `fuse3` (Arch/Fedora)
- **Secret Service**: `libsecret-1-dev` (Debian/Ubuntu) or `libsecret` (Arch/Fedora)
- **SQLite**: bundled/linked via `sqlx` (`libsqlite3-sys` bundled feature works even without system headers)
- **Optional (Tauri 2 desktop UI)**: Node.js 20+, `libwebkit2gtk-4.1-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`

```bash
# Debian / Ubuntu
sudo apt update && sudo apt install -y \
  build-essential pkg-config fuse3 libfuse3-dev libsecret-1-dev \
  libssl-dev libsqlite3-dev

# Arch / EndeavourOS
sudo pacman -S --needed base-devel pkgconf fuse3 libsecret openssl sqlite

# Fedora
sudo dnf install -y gcc pkgconf-pkg-config fuse3 fuse3-devel libsecret-devel openssl-devel sqlite-devel
```

Ensure your user can access `/dev/fuse` (standard on most desktop distros; if needed, add your user to the `fuse` group).

### Windows 10 / 11
- **Rust stable** (MSVC toolchain: `x86_64-pc-windows-msvc`) + Visual Studio Build Tools ("Desktop development with C++")
- **WinFsp 2.1+** (both **Runtime** and **Developer** components for building from source; Runtime only for end users):
  ```powershell
  winget install WinFsp.WinFsp
  ```
  Or download the official signed MSI from <https://winfsp.dev/rel/>.
- **Optional (Tauri 2 desktop UI)**: Node.js 20+, WebView2 Runtime (preinstalled on Windows 11), NSIS (`winget install NSIS.NSIS`).

> **Note:** `winfsp-rs` uses delay-loading (`winfsp-x64.dll`), so the Windows binary checks for WinFsp at mount time and prints a clear error message if WinFsp is missing.

## Building the CLI & Core

```bash
cargo build --workspace --release
cargo test --workspace
```

The CLI binary is produced at:
- Linux: `target/release/tele2drive`
- Windows: `target\release\tele2drive.exe`

## Building the Optional Tauri 2 Desktop App

```bash
cd desktop
npm install
npm run tauri build
```

- Linux outputs AppImage / `.deb` / `.rpm` (see `packaging/linux/`).
- Windows outputs NSIS installer (see `packaging/windows/tele2drive.nsi` and `desktop/src-tauri/tauri.conf.json`).

## Getting Telegram API Credentials

Tele2Drive-RS connects directly to Telegram's MTProto API using your personal account (Bot API tokens cannot replace personal-account MTProto).

1. Sign in at <https://my.telegram.org>.
2. Open **API development tools**.
3. Create an application to obtain your integer **API ID** and secret **API Hash**.
4. Keep your API Hash private — Tele2Drive-RS stores it inside your OS credential store (DPAPI / Secret Service).
