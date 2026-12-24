use crate::SERVICE_NAME;
use std::path::{Path, PathBuf};
use tele2drive_core::traits::CredentialStore;
use tele2drive_core::{Error, Result};
use zeroize::Zeroizing;

pub struct PlatformCredentialStore {
    fallback_dir: PathBuf,
}

impl PlatformCredentialStore {
    pub fn new(data_dir: impl AsRef<Path>) -> Self {
        Self {
            fallback_dir: data_dir.as_ref().join("secrets"),
        }
    }
}

pub fn open_credential_store(data_dir: impl AsRef<Path>) -> PlatformCredentialStore {
    PlatformCredentialStore::new(data_dir)
}

#[cfg(target_os = "linux")]
impl CredentialStore for PlatformCredentialStore {
    fn set_secret(&self, key: &str, secret: &str) -> Result<()> {
        let entry = keyring::Entry::new(SERVICE_NAME, key)
            .map_err(|e| Error::Security(format!("secret-service init failed: {e}")))?;
        entry
            .set_password(secret)
            .map_err(|e| Error::Security(format!("secret-service store failed: {e}")))
    }

    fn get_secret(&self, key: &str) -> Result<Option<Zeroizing<String>>> {
        let entry = keyring::Entry::new(SERVICE_NAME, key)
            .map_err(|e| Error::Security(format!("secret-service init failed: {e}")))?;
        match entry.get_password() {
            Ok(pw) => Ok(Some(Zeroizing::new(pw))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(Error::Security(format!("secret-service read failed: {e}"))),
        }
    }

    fn delete_secret(&self, key: &str) -> Result<()> {
        let entry = keyring::Entry::new(SERVICE_NAME, key)
            .map_err(|e| Error::Security(format!("secret-service init failed: {e}")))?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(Error::Security(format!(
                "secret-service delete failed: {e}"
            ))),
        }
    }

    fn backend_name(&self) -> &'static str {
        let _ = &self.fallback_dir;
        "linux-secret-service (libsecret)"
    }
}

#[cfg(windows)]
mod win_dpapi {
    use std::ptr;
    use tele2drive_core::{Error, Result};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };

    pub fn protect(plaintext: &[u8]) -> Result<Vec<u8>> {
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: plaintext.len() as u32,
            pbData: plaintext.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 {
            return Err(Error::Security("DPAPI CryptProtectData failed".into()));
        }
        let slice =
            unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
        let result = slice.to_vec();
        unsafe {
            LocalFree(out_blob.pbData as _);
        }
        Ok(result)
    }

    pub fn unprotect(ciphertext: &[u8]) -> Result<Vec<u8>> {
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: ciphertext.len() as u32,
            pbData: ciphertext.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 {
            return Err(Error::Security("DPAPI CryptUnprotectData failed".into()));
        }
        let slice =
            unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
        let result = slice.to_vec();
        unsafe {
            LocalFree(out_blob.pbData as _);
        }
        Ok(result)
    }
}

#[cfg(windows)]
impl CredentialStore for PlatformCredentialStore {
    fn set_secret(&self, key: &str, secret: &str) -> Result<()> {
        let path = self.secret_path(key);
        let blob = win_dpapi::protect(secret.as_bytes())?;
        crate::secure_write_file(path, &blob)
    }

    fn get_secret(&self, key: &str) -> Result<Option<Zeroizing<String>>> {
        let path = self.secret_path(key);
        if !path.exists() {
            return Ok(None);
        }
        let ct = std::fs::read(path)?;
        let pt = Zeroizing::new(win_dpapi::unprotect(&ct)?);
        let s = String::from_utf8(pt.to_vec())
            .map_err(|e| Error::Security(format!("invalid UTF-8 in DPAPI secret: {e}")))?;
        Ok(Some(Zeroizing::new(s)))
    }

    fn delete_secret(&self, key: &str) -> Result<()> {
        crate::secure_delete_file(self.secret_path(key))
    }

    fn backend_name(&self) -> &'static str {
        "windows-dpapi"
    }
}

#[cfg(windows)]
impl PlatformCredentialStore {
    fn secret_path(&self, key: &str) -> PathBuf {
        let hash = tele2drive_core::hash::sha256_bytes(format!("{SERVICE_NAME}:{key}").as_bytes());
        self.fallback_dir.join(format!("{hash}.dpapi"))
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
impl CredentialStore for PlatformCredentialStore {
    fn set_secret(&self, key: &str, secret: &str) -> Result<()> {
        tracing::warn!("using 0600 file credential store fallback on unsupported OS");
        let hash = tele2drive_core::hash::sha256_bytes(format!("{SERVICE_NAME}:{key}").as_bytes());
        crate::secure_write_file(self.fallback_dir.join(hash), secret.as_bytes())
    }

    fn get_secret(&self, key: &str) -> Result<Option<Zeroizing<String>>> {
        let hash = tele2drive_core::hash::sha256_bytes(format!("{SERVICE_NAME}:{key}").as_bytes());
        let p = self.fallback_dir.join(hash);
        if !p.exists() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(p)?;
        Ok(Some(Zeroizing::new(raw)))
    }

    fn delete_secret(&self, key: &str) -> Result<()> {
        let hash = tele2drive_core::hash::sha256_bytes(format!("{SERVICE_NAME}:{key}").as_bytes());
        crate::secure_delete_file(self.fallback_dir.join(hash))
    }

    fn backend_name(&self) -> &'static str {
        "file-0600-fallback"
    }
}
