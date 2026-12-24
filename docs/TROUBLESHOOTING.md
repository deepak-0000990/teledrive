# Troubleshooting

## Telegram Authentication

- **`PHONE_NUMBER_INVALID` / `PHONE_CODE_INVALID`**: Include the country code in E.164 format (e.g., `+15551234567`).
- **`SESSION_PASSWORD_NEEDED`**: Your account has two-step verification (2FA) enabled. Supply your cloud password when prompted (or pass via stdin).
- **`FLOOD_WAIT_<N>`**: Telegram rate-limited the request for `N` seconds. Tele2Drive-RS automatically sleeps and retries for waits under the configured cap; for very long waits, retry later or reduce transfer concurrency (`max_concurrent_chunks`).
- **QR login expires**: Telegram login tokens expire every ~30 seconds. `tele2drive auth qr` automatically refreshes the token until accepted or Ctrl-C.
- **Session invalidated on another device**: Run `tele2drive auth logout` and log in again.

## Linux FUSE 3

- **`fusermount3: mount failed: Permission denied`**: Verify `/dev/fuse` exists and is readable/writable, and that the mount point directory is empty and owned by your user.
- **Stale mount after crash (`Transport endpoint is not connected`)**:
  ```bash
  fusermount3 -uz /mnt/tele2drive
  ```
- **Missing `fusermount3`**: Install the `fuse3` package from your distribution.

## Windows WinFsp

- **`winfsp-x64.dll` not found**: Install the official WinFsp 2.1+ runtime from <https://winfsp.dev/rel/> or `winget install WinFsp.WinFsp`, then restart the terminal/app.
- **Drive letter already in use**: Pick an unused drive letter (e.g., `--mount-point Z:`).
- **Slow Explorer browsing**: Windows requests thumbnails and metadata repeatedly. Keep metadata cache enabled and adjust cache size via `tele2drive cache stats`.

## Encryption & Sync

- **Decryption authentication failed**: Either the wrong passphrase was entered, or a chunk was corrupted/modified on Telegram. Check `tele2drive verify <remote_path>` to identify the affected chunk.
- **Sync conflict created**: When two devices edit the same file before syncing, Tele2Drive-RS preserves both versions as `<name> (conflict-<device>-<ts>).<ext>`. Review both files and remove the unwanted one.
- **Recovering a corrupted local SQLite database**:
  ```bash
  tele2drive restore --file ./backup.json
  # or pull the latest index from your Telegram storage channel:
  tele2drive sync pull --force
  ```
