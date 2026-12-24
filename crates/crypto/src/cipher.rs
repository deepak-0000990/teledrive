use crate::kdf::{KdfParams, derive_kek, generate_key, generate_nonce, generate_salt};
use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use chrono::Utc;
use parking_lot::RwLock;
use std::sync::Arc;
use tele2drive_core::traits::ChunkCipher;
use tele2drive_core::{EncryptionMetadata, Error, Result};
use uuid::Uuid;
use zeroize::Zeroizing;

const KEY_CHECK_PLAINTEXT: &[u8] = b"TELE2DRIVE-KEY-CHECK-V1";
const KEY_CHECK_AAD: &[u8] = b"T2D-KEYCHECK-V1";
const WRAP_AAD: &[u8] = b"T2D-MK-WRAP-V1";

/// Build deterministic AAD binding ciphertext to file identity, chunk index, offset, and size.
/// Prevents chunk swapping, truncation, and cross-file transplantation attacks.
pub fn chunk_aad(file_id: &str, chunk_index: u32, plain_offset: u64, plain_size: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(12 + file_id.len() + 20);
    aad.extend_from_slice(b"T2D-CHUNK-V1");
    aad.extend_from_slice(file_id.as_bytes());
    aad.extend_from_slice(&chunk_index.to_le_bytes());
    aad.extend_from_slice(&plain_offset.to_le_bytes());
    aad.extend_from_slice(&plain_size.to_le_bytes());
    aad
}

fn aes_encrypt(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| Error::Crypto(format!("AES-256-GCM encryption failed: {e}")))
}

fn aes_decrypt(key: &[u8; 32], nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    if nonce.len() != 12 {
        return Err(Error::Crypto(format!(
            "invalid AES-256-GCM nonce length: {} (expected 12)",
            nonce.len()
        )));
    }
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| {
            Error::Crypto(
                "decryption authentication failed (wrong passphrase or tampered data)".to_string(),
            )
        })
}

/// Manages creation, unlocking, locking, and passphrase rotation for a Master Key.
pub struct MasterKeyManager;

impl MasterKeyManager {
    /// Generate a fresh Master Key wrapped by an Argon2id-derived KEK from `passphrase`.
    /// Returns `(metadata_to_store, unlocked_master_key)`.
    pub fn initialize(
        account_id: &str,
        label: &str,
        passphrase: &str,
        params: KdfParams,
        recovery_hint: Option<String>,
    ) -> Result<(EncryptionMetadata, Zeroizing<[u8; 32]>)> {
        let salt = generate_salt();
        let kek = derive_kek(passphrase, &salt, params)?;
        let master_key = generate_key();

        let key_check_nonce = generate_nonce();
        let key_check_ciphertext =
            aes_encrypt(&kek, &key_check_nonce, KEY_CHECK_AAD, KEY_CHECK_PLAINTEXT)?;

        let wrap_nonce = generate_nonce();
        let wrapped_master_key = aes_encrypt(&kek, &wrap_nonce, WRAP_AAD, &*master_key)?;

        let meta = EncryptionMetadata {
            id: Uuid::new_v4().to_string(),
            account_id: account_id.to_string(),
            label: label.to_string(),
            kdf_algorithm: "argon2id".to_string(),
            kdf_memory_kib: params.memory_kib,
            kdf_iterations: params.iterations,
            kdf_parallelism: params.parallelism,
            kdf_salt: salt.to_vec(),
            cipher: "aes-256-gcm".to_string(),
            key_check_nonce: key_check_nonce.to_vec(),
            key_check_ciphertext,
            wrapped_master_key_nonce: wrap_nonce.to_vec(),
            wrapped_master_key,
            recovery_hint,
            created_at: Utc::now(),
            active: true,
        };

        Ok((meta, master_key))
    }

    /// Unlock an existing Master Key using the user's passphrase.
    pub fn unlock(meta: &EncryptionMetadata, passphrase: &str) -> Result<Zeroizing<[u8; 32]>> {
        if meta.kdf_algorithm != "argon2id" {
            return Err(Error::Crypto(format!(
                "unsupported KDF algorithm: {}",
                meta.kdf_algorithm
            )));
        }
        if meta.cipher != "aes-256-gcm" {
            return Err(Error::Crypto(format!(
                "unsupported cipher: {}",
                meta.cipher
            )));
        }
        let params = KdfParams {
            memory_kib: meta.kdf_memory_kib,
            iterations: meta.kdf_iterations,
            parallelism: meta.kdf_parallelism,
        };
        let kek = derive_kek(passphrase, &meta.kdf_salt, params)?;
        let check = aes_decrypt(
            &kek,
            &meta.key_check_nonce,
            KEY_CHECK_AAD,
            &meta.key_check_ciphertext,
        )?;
        if check != KEY_CHECK_PLAINTEXT {
            return Err(Error::Crypto("key check mismatch".to_string()));
        }
        let mk_bytes = Zeroizing::new(aes_decrypt(
            &kek,
            &meta.wrapped_master_key_nonce,
            WRAP_AAD,
            &meta.wrapped_master_key,
        )?);
        if mk_bytes.len() != 32 {
            return Err(Error::Crypto(
                "unwrapped master key has invalid length".to_string(),
            ));
        }
        let mut mk = Zeroizing::new([0u8; 32]);
        mk.copy_from_slice(&mk_bytes);
        Ok(mk)
    }

    /// Re-wrap an already-unlocked Master Key under a new passphrase without re-encrypting files.
    pub fn rewrap(
        meta: &EncryptionMetadata,
        master_key: &[u8; 32],
        new_passphrase: &str,
        params: KdfParams,
        new_hint: Option<String>,
    ) -> Result<EncryptionMetadata> {
        let salt = generate_salt();
        let kek = derive_kek(new_passphrase, &salt, params)?;
        let key_check_nonce = generate_nonce();
        let key_check_ciphertext =
            aes_encrypt(&kek, &key_check_nonce, KEY_CHECK_AAD, KEY_CHECK_PLAINTEXT)?;
        let wrap_nonce = generate_nonce();
        let wrapped_master_key = aes_encrypt(&kek, &wrap_nonce, WRAP_AAD, master_key)?;

        let mut updated = meta.clone();
        updated.kdf_memory_kib = params.memory_kib;
        updated.kdf_iterations = params.iterations;
        updated.kdf_parallelism = params.parallelism;
        updated.kdf_salt = salt.to_vec();
        updated.key_check_nonce = key_check_nonce.to_vec();
        updated.key_check_ciphertext = key_check_ciphertext;
        updated.wrapped_master_key_nonce = wrap_nonce.to_vec();
        updated.wrapped_master_key = wrapped_master_key;
        updated.recovery_hint = new_hint;
        Ok(updated)
    }

    /// Wrap a raw Master Key with a random 256-bit recovery key (for offline Recovery Kit).
    pub fn wrap_with_recovery_key(
        master_key: &[u8; 32],
        recovery_key: &[u8; 32],
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let nonce = generate_nonce();
        let ct = aes_encrypt(recovery_key, &nonce, b"T2D-RECOVERY-V1", master_key)?;
        Ok((nonce.to_vec(), ct))
    }

    pub fn unwrap_with_recovery_key(
        nonce: &[u8],
        ciphertext: &[u8],
        recovery_key: &[u8; 32],
    ) -> Result<Zeroizing<[u8; 32]>> {
        let raw = Zeroizing::new(aes_decrypt(
            recovery_key,
            nonce,
            b"T2D-RECOVERY-V1",
            ciphertext,
        )?);
        if raw.len() != 32 {
            return Err(Error::Crypto(
                "invalid unwrapped recovery key length".to_string(),
            ));
        }
        let mut mk = Zeroizing::new([0u8; 32]);
        mk.copy_from_slice(&raw);
        Ok(mk)
    }
}

struct UnlockedKey {
    encryption_id: String,
    master_key: Zeroizing<[u8; 32]>,
}

/// Thread-safe, lockable chunk cipher held in application state.
#[derive(Clone, Default)]
pub struct CryptoContext {
    inner: Arc<RwLock<Option<UnlockedKey>>>,
}

impl CryptoContext {
    pub fn new_locked() -> Self {
        Self::default()
    }

    pub fn set_unlocked(&self, encryption_id: String, master_key: Zeroizing<[u8; 32]>) {
        *self.inner.write() = Some(UnlockedKey {
            encryption_id,
            master_key,
        });
    }

    pub fn lock(&self) {
        // Dropping Zeroizing<[u8; 32]> wipes the key from memory.
        *self.inner.write() = None;
    }

    pub fn export_master_key(&self) -> Result<(String, Zeroizing<[u8; 32]>)> {
        let guard = self.inner.read();
        let k = guard.as_ref().ok_or(Error::CryptoLocked)?;
        Ok((k.encryption_id.clone(), k.master_key.clone()))
    }

    /// Encrypt arbitrary metadata bytes (e.g., index snapshot).
    pub fn encrypt_blob(&self, aad: &[u8], plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let guard = self.inner.read();
        let k = guard.as_ref().ok_or(Error::CryptoLocked)?;
        let nonce = generate_nonce();
        let ct = aes_encrypt(&k.master_key, &nonce, aad, plaintext)?;
        Ok((ct, nonce.to_vec()))
    }

    pub fn decrypt_blob(&self, aad: &[u8], nonce: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        let guard = self.inner.read();
        let k = guard.as_ref().ok_or(Error::CryptoLocked)?;
        aes_decrypt(&k.master_key, nonce, aad, ciphertext)
    }
}

impl ChunkCipher for CryptoContext {
    fn is_unlocked(&self) -> bool {
        self.inner.read().is_some()
    }

    fn encryption_id(&self) -> Option<String> {
        self.inner.read().as_ref().map(|k| k.encryption_id.clone())
    }

    fn encrypt_chunk(
        &self,
        file_id: &str,
        chunk_index: u32,
        plain_offset: u64,
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let guard = self.inner.read();
        let k = guard.as_ref().ok_or(Error::CryptoLocked)?;
        let nonce = generate_nonce();
        let aad = chunk_aad(file_id, chunk_index, plain_offset, plaintext.len() as u64);
        let ct = aes_encrypt(&k.master_key, &nonce, &aad, plaintext)?;
        Ok((ct, nonce.to_vec()))
    }

    fn decrypt_chunk(
        &self,
        file_id: &str,
        chunk_index: u32,
        plain_offset: u64,
        plain_size: u64,
        nonce: &[u8],
        ciphertext_with_tag: &[u8],
    ) -> Result<Vec<u8>> {
        let guard = self.inner.read();
        let k = guard.as_ref().ok_or(Error::CryptoLocked)?;
        let aad = chunk_aad(file_id, chunk_index, plain_offset, plain_size);
        aes_decrypt(&k.master_key, nonce, &aad, ciphertext_with_tag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_params() -> KdfParams {
        KdfParams {
            memory_kib: 8_192,
            iterations: 1,
            parallelism: 1,
        }
    }

    #[test]
    fn roundtrip_master_key_and_chunk_encryption() {
        let (meta, mk) = MasterKeyManager::initialize(
            "acc-1",
            "default",
            "correct horse battery staple",
            test_params(),
            Some("4 words".into()),
        )
        .unwrap();

        let unlocked = MasterKeyManager::unlock(&meta, "correct horse battery staple").unwrap();
        assert_eq!(&*mk, &*unlocked);

        // Wrong passphrase must fail
        assert!(MasterKeyManager::unlock(&meta, "wrong passphrase").is_err());

        let ctx = CryptoContext::new_locked();
        assert!(!ctx.is_unlocked());
        assert!(ctx.encrypt_chunk("file-1", 0, 0, b"hello").is_err());

        ctx.set_unlocked(meta.id.clone(), unlocked);
        let plaintext = b"Secret Telegram virtual drive payload!";
        let (ct, nonce) = ctx.encrypt_chunk("file-1", 0, 0, plaintext).unwrap();
        assert_ne!(ct.as_slice(), plaintext.as_slice());

        let dec = ctx
            .decrypt_chunk("file-1", 0, 0, plaintext.len() as u64, &nonce, &ct)
            .unwrap();
        assert_eq!(dec, plaintext);

        // Tampering with AAD (chunk index or file id) must fail authentication
        assert!(
            ctx.decrypt_chunk("file-1", 1, 0, plaintext.len() as u64, &nonce, &ct)
                .is_err()
        );
        assert!(
            ctx.decrypt_chunk("file-2", 0, 0, plaintext.len() as u64, &nonce, &ct)
                .is_err()
        );

        // Tampering with ciphertext byte must fail
        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 0xFF;
        assert!(
            ctx.decrypt_chunk("file-1", 0, 0, plaintext.len() as u64, &nonce, &bad_ct)
                .is_err()
        );

        // Rewrap preserves master key under a new passphrase
        let rewrapped =
            MasterKeyManager::rewrap(&meta, &mk, "new passphrase!", test_params(), None).unwrap();
        assert!(MasterKeyManager::unlock(&rewrapped, "correct horse battery staple").is_err());
        let unlocked2 = MasterKeyManager::unlock(&rewrapped, "new passphrase!").unwrap();
        assert_eq!(&*unlocked2, &*mk);

        ctx.lock();
        assert!(!ctx.is_unlocked());
    }
}
