# Attribution & Licensing

## Project Inspiration

**Tele2Drive-RS** is a clean-room Rust reimplementation inspired by **Tele2Drive** (`dimzfrantic/Tele2Drive`), which is an English fork and rebrand of **Xerife TeleDisco** (© 2026 Xerife Tech).

- Upstream Tele2Drive states the software is free to use personally and at work, with its repository `LICENSE` and original Portuguese `LICENCA.txt` serving as the authoritative texts.
- **No source code was copied** from Tele2Drive, Xerife TeleDisco, GramJS, or rclone. All core logic, MTProto integration, SQLite schema, encryption, caching, sync, filesystem adapters, CLI, and desktop scaffolding in this repository are freshly written in Rust.

## Key Open-Source Dependencies

| Component | License | Role |
| --- | --- | --- |
| `grammers` (`grammers-client`, `grammers-session`, `grammers-mtsender`, `grammers-tl-types`) | MIT OR Apache-2.0 | Pure-Rust Telegram MTProto client |
| `fuser` | MIT | Linux FUSE 3 kernel interface |
| `winfsp` (`winfsp-rs`) | MIT OR Apache-2.0 | Rust bindings for WinFsp |
| **WinFsp runtime (external Windows system dependency)** | GPLv3 with FLOSS exception | Windows user-mode filesystem driver |
| `sqlx` | MIT OR Apache-2.0 | Async SQLite database & migrations |
| `aes-gcm` / `argon2` / `sha2` / `zeroize` | MIT OR Apache-2.0 | Authenticated encryption, KDF, hashing, secret wiping |
| `tokio` / `axum` / `reqwest` / `serde` / `tracing` | MIT | Async runtime, local bridge, HTTP, serialization, logging |
| `keyring` | MIT OR Apache-2.0 | Cross-platform credential store integration |
| `tauri` (optional desktop UI) | MIT OR Apache-2.0 | Native webview desktop shell |

Please ensure compliance with WinFsp's GPLv3 + FLOSS exception terms when redistributing Windows installers that bundle WinFsp (we recommend installing WinFsp via its official signed installer or winget rather than modifying/repackaging the driver).
