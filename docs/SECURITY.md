# Security Architecture & Recovery

## Principles

1. **Zero secrets in source code or logs.** Passphrases, API hashes, Telegram login codes, session auth keys, bearer tokens, and raw DEK/KEK material are wrapped in `zeroize::Zeroizing` or redacted `Debug` implementations and never passed to `tracing` events.
2. **Defense in depth for credentials.**
   - **Windows:** API hash, optional encryption cache token, and local bridge token are encrypted with **Windows DPAPI** (`CryptProtectData` bound to the current Windows user profile) and stored in app data / OS Credential Manager.
   - **Linux:** Secrets are stored in **Secret Service / libsecret** (GNOME Keyring / KWallet) via `keyring`. A fallback encrypted-or-0600 file warning is explicitly logged only when no Secret Service daemon exists (e.g., headless server).
   - **Session files:** Created with mode `0600` inside a `0700` data directory on Unix.
3. **Strict path validation.** Every virtual path is normalized and validated in `tele2drive-core::path::VirtualPath`: rejects `..`, null bytes, control characters, Windows reserved names (`CON`, `PRN`, `AUX`, `NUL`, `COM1–9`, `LPT1–9`), trailing dots/spaces (Windows compatibility), and backslashes masquerading as separators.
4. **Localhost-only authenticated bridge.** `tele2drive-api` refuses to bind to any non-loopback address (`!addr.ip().is_loopback()` returns an error). All endpoints except `/health` require a cryptographically random bearer token (or HTTP Basic password for WebDAV clients) verified with constant-time comparison (`subtle::ConstantTimeEq`).

## Encryption Design

- **Key Derivation:** Argon2id (`m = 65536 KiB`, `t = 3`, `p = 4`, 32-byte CSPRNG salt).
- **Key Hierarchy:**
  - `Passphrase` + `salt` -> **KEK** (32 bytes, held only in `Zeroizing<[u8; 32]>`)
  - Random **Master Key (MK)** (32 bytes) wrapped by KEK with AES-256-GCM.
  - Per-file optional subkey or per-chunk unique 96-bit CSPRNG nonce encrypted with AES-256-GCM.
  - **AAD** for each chunk: `b"T2D-CHUNK-V1" || file_id (16 bytes) || chunk_index (u32 LE) || plain_offset (u64 LE) || plain_size (u64 LE)`.
- Changing the passphrase **re-wraps only the Master Key** — no need to re-upload gigabytes of Telegram chunks!
- Random-access decryption validates the GCM tag on each chunk independently, so tampered, reordered, or truncated chunks immediately fail integrity verification.

## Encryption Recovery Process

1. When you run `tele2drive crypto init`, you are prompted to export a **Recovery Kit** (`tele2drive crypto export-recovery --out recovery.json`) and store it offline (password manager / encrypted USB / paper).
2. The Recovery Kit contains:
   - `encryption_id`, `kdf_salt`, Argon2id parameters, `key_check`, and `wrapped_master_key` (encrypted by passphrase), **OR** an optional paper recovery key (256-bit hex secret that independently wraps the Master Key).
3. To recover on a new device:
   ```bash
   tele2drive crypto import-recovery --file recovery.json
   tele2drive crypto unlock
   tele2drive sync pull
   ```
4. **If you lose both your passphrase and your recovery key, encrypted files cannot be recovered.** Tele2Drive-RS has no backdoor or server-side escrow.

## Reporting Issues / Audits

- Telegram session files grant full access to your Telegram account. Treat `~/.local/share/tele2drive/telegram.session` (Linux) or `%APPDATA%\tele2drive\telegram.session` (Windows) like a password.
- Calling `tele2drive auth logout` logs out on Telegram servers (`auth.logOut`), removes the local session file (overwriting with zeros first), and deletes associated keyring credentials.
