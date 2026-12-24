use rand::RngCore;
use std::fmt;
use std::io::Write;
use std::path::Path;
use tele2drive_core::Result;
use zeroize::Zeroizing;

pub mod store;
pub use store::{PlatformCredentialStore, open_credential_store};

pub const SERVICE_NAME: &str = "tele2drive-rs";

/// Secret string wrapper whose `Debug` and `Display` always redact contents and which
/// zeroes its heap buffer on drop.
#[derive(Clone)]
pub struct RedactedSecret(Zeroizing<String>);

impl RedactedSecret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Generate a cryptographically random 256-bit hex bearer token.
pub fn generate_auth_token() -> Zeroizing<String> {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    Zeroizing::new(hex::encode(bytes))
}

/// Write sensitive file atomically with restrictive owner-only permissions (`0600` on Unix).
pub fn secure_write_file(path: impl AsRef<Path>, data: &[u8]) -> Result<()> {
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let tmp = path.with_extension("tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Best-effort secure deletion: overwrite file contents with zeroes before unlinking.
pub fn secure_delete_file(path: impl AsRef<Path>) -> Result<()> {
    let path = path.as_ref();
    if !path.exists() {
        return Ok(());
    }
    if let Ok(meta) = std::fs::metadata(path) {
        let len = meta.len();
        if len > 0
            && let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(path)
        {
            let zeros = vec![0u8; 64 * 1024];
            let mut rem = len;
            while rem > 0 {
                let n = rem.min(zeros.len() as u64) as usize;
                if f.write_all(&zeros[..n]).is_err() {
                    break;
                }
                rem -= n as u64;
            }
            let _ = f.sync_all();
        }
    }
    std::fs::remove_file(path)?;
    Ok(())
}

/// Restrict permissions on an existing sensitive file (e.g., Telegram session file).
pub fn restrict_file_permissions(path: impl AsRef<Path>) {
    let path = path.as_ref();
    #[cfg(unix)]
    if path.exists() {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    let _ = path;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacted_secret_never_prints_value() {
        let s = RedactedSecret::new("super_secret_hash");
        assert_eq!(format!("{s:?}"), "[REDACTED]");
        assert_eq!(format!("{s}"), "[REDACTED]");
        assert_eq!(s.expose(), "super_secret_hash");
    }

    #[test]
    fn secure_write_and_delete() {
        let dir = std::env::temp_dir().join(format!("t2d-sec-{}", rand::random::<u64>()));
        let file = dir.join("secret.bin");
        secure_write_file(&file, b"session-data").unwrap();
        assert!(file.exists());
        secure_delete_file(&file).unwrap();
        assert!(!file.exists());
        let _ = std::fs::remove_dir_all(dir);
    }
}
