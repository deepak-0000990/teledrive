use crate::cipher::MasterKeyManager;
use crate::kdf::generate_key;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::Path;
use tele2drive_core::{EncryptionMetadata, Error, Result};
use zeroize::Zeroizing;

/// Portable recovery kit allowing restoration of access to encrypted files on a new device.
/// When created with `include_recovery_key = true`, the printed `recovery_key_hex` must be stored
/// separately offline (NOT alongside this JSON file).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryKit {
    pub version: u32,
    pub created_at: DateTime<Utc>,
    pub metadata: EncryptionMetadata,
    pub recovery_wrapped_nonce_hex: Option<String>,
    pub recovery_wrapped_mk_hex: Option<String>,
}

impl RecoveryKit {
    pub fn export(
        metadata: &EncryptionMetadata,
        master_key: &[u8; 32],
    ) -> Result<(Self, Zeroizing<String>)> {
        let recovery_key = generate_key();
        let (nonce, wrapped) = MasterKeyManager::wrap_with_recovery_key(master_key, &recovery_key)?;
        let kit = Self {
            version: 1,
            created_at: Utc::now(),
            metadata: metadata.clone(),
            recovery_wrapped_nonce_hex: Some(hex::encode(nonce)),
            recovery_wrapped_mk_hex: Some(hex::encode(wrapped)),
        };
        Ok((kit, Zeroizing::new(hex::encode(*recovery_key))))
    }

    pub fn save_to(&self, path: impl AsRef<Path>) -> Result<()> {
        let json =
            serde_json::to_string_pretty(self).map_err(|e| Error::Serialization(e.to_string()))?;
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, json)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    pub fn load_from(path: impl AsRef<Path>) -> Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        serde_json::from_str(&raw).map_err(|e| Error::Serialization(e.to_string()))
    }

    /// Recover the Master Key using the offline 64-char hex recovery key.
    pub fn recover_master_key(&self, recovery_key_hex: &str) -> Result<Zeroizing<[u8; 32]>> {
        let nonce_hex = self.recovery_wrapped_nonce_hex.as_deref().ok_or_else(|| {
            Error::Crypto("recovery kit does not include recovery wrapper".into())
        })?;
        let mk_hex = self.recovery_wrapped_mk_hex.as_deref().ok_or_else(|| {
            Error::Crypto("recovery kit does not include recovery wrapper".into())
        })?;

        let key_bytes = Zeroizing::new(
            hex::decode(recovery_key_hex.trim())
                .map_err(|e| Error::Crypto(format!("invalid recovery key hex: {e}")))?,
        );
        if key_bytes.len() != 32 {
            return Err(Error::Crypto(
                "recovery key must be 32 bytes (64 hex characters)".into(),
            ));
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&key_bytes);

        let nonce = hex::decode(nonce_hex).map_err(|e| Error::Crypto(e.to_string()))?;
        let wrapped = hex::decode(mk_hex).map_err(|e| Error::Crypto(e.to_string()))?;
        MasterKeyManager::unwrap_with_recovery_key(&nonce, &wrapped, &key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf::KdfParams;

    #[test]
    fn recovery_kit_restores_master_key() {
        let params = KdfParams {
            memory_kib: 8_192,
            iterations: 1,
            parallelism: 1,
        };
        let (meta, mk) =
            MasterKeyManager::initialize("acc-1", "test", "pass", params, None).unwrap();
        let (kit, rec_hex) = RecoveryKit::export(&meta, &mk).unwrap();
        let restored = kit.recover_master_key(&rec_hex).unwrap();
        assert_eq!(&*restored, &*mk);

        let bad_hex = "00".repeat(32);
        assert!(kit.recover_master_key(&bad_hex).is_err());
    }
}
