use bytes::Bytes;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tele2drive_core::hash::sha256_bytes;
use tele2drive_core::{CacheStats, Error, Result};

struct CacheEntryMeta {
    path: PathBuf,
    size: u64,
    last_access_nanos: u128,
}

/// Bounded local disk cache keyed by arbitrary string (e.g. `chunk:<file_id>:<chunk_index>`).
/// Uses atomic rename writes and LRU eviction.
pub struct ChunkCache {
    root: PathBuf,
    max_bytes: u64,
    enabled: bool,
    entries: Mutex<HashMap<String, CacheEntryMeta>>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl ChunkCache {
    pub fn open(root: impl AsRef<Path>, max_bytes: u64, enabled: bool) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        std::fs::create_dir_all(&root)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700));
        }

        let mut map = HashMap::new();
        if let Ok(rd) = std::fs::read_dir(&root) {
            for item in rd.flatten() {
                let p = item.path();
                if p.extension().and_then(|e| e.to_str()) == Some("cache")
                    && let Ok(meta) = item.metadata()
                    && let Some(stem) = p.file_stem().and_then(|s| s.to_str())
                {
                    let nanos = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_nanos())
                        .unwrap_or(0);
                    map.insert(
                        stem.to_string(),
                        CacheEntryMeta {
                            path: p,
                            size: meta.len(),
                            last_access_nanos: nanos,
                        },
                    );
                }
            }
        }

        Ok(Self {
            root,
            max_bytes,
            enabled,
            entries: Mutex::new(map),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        })
    }

    fn key_hash(key: &str) -> String {
        sha256_bytes(key.as_bytes())
    }

    fn now_nanos() -> u128 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    }

    pub fn get(&self, key: &str) -> Result<Option<Bytes>> {
        if !self.enabled {
            return Ok(None);
        }
        let hashed = Self::key_hash(key);
        let path = {
            let mut guard = self.entries.lock();
            if let Some(entry) = guard.get_mut(&hashed) {
                entry.last_access_nanos = Self::now_nanos();
                entry.path.clone()
            } else {
                self.misses.fetch_add(1, Ordering::Relaxed);
                return Ok(None);
            }
        };

        match std::fs::read(&path) {
            Ok(data) => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                Ok(Some(Bytes::from(data)))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.entries.lock().remove(&hashed);
                self.misses.fetch_add(1, Ordering::Relaxed);
                Ok(None)
            }
            Err(e) => Err(Error::Cache(format!("failed reading cache entry: {e}"))),
        }
    }

    pub fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        if !self.enabled || self.max_bytes == 0 {
            return Ok(());
        }
        let size = data.len() as u64;
        if size > self.max_bytes {
            // Single entry exceeds cache budget; skip caching silently.
            return Ok(());
        }
        let hashed = Self::key_hash(key);
        let final_path = self.root.join(format!("{hashed}.cache"));
        let tmp_path = self.root.join(format!("{hashed}.tmp"));

        std::fs::write(&tmp_path, data)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp_path, &final_path)?;

        let mut guard = self.entries.lock();
        guard.insert(
            hashed,
            CacheEntryMeta {
                path: final_path,
                size,
                last_access_nanos: Self::now_nanos(),
            },
        );
        Self::evict_locked(&mut guard, self.max_bytes);
        Ok(())
    }

    pub fn remove(&self, key: &str) {
        let hashed = Self::key_hash(key);
        let mut guard = self.entries.lock();
        if let Some(meta) = guard.remove(&hashed) {
            let _ = std::fs::remove_file(meta.path);
        }
    }

    pub fn clear(&self) -> Result<u64> {
        let mut guard = self.entries.lock();
        let mut freed = 0u64;
        for (_, meta) in guard.drain() {
            freed += meta.size;
            let _ = std::fs::remove_file(meta.path);
        }
        Ok(freed)
    }

    pub fn stats(&self) -> CacheStats {
        let guard = self.entries.lock();
        let total_bytes: u64 = guard.values().map(|e| e.size).sum();
        CacheStats {
            entries: guard.len(),
            total_bytes,
            max_bytes: self.max_bytes,
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
        }
    }

    fn evict_locked(map: &mut HashMap<String, CacheEntryMeta>, max_bytes: u64) {
        let mut total: u64 = map.values().map(|e| e.size).sum();
        if total <= max_bytes {
            return;
        }
        let mut order: Vec<(String, u128, u64)> = map
            .iter()
            .map(|(k, v)| (k.clone(), v.last_access_nanos, v.size))
            .collect();
        order.sort_by_key(|(_, nanos, _)| *nanos);

        for (key, _, size) in order {
            if total <= max_bytes {
                break;
            }
            if let Some(meta) = map.remove(&key) {
                let _ = std::fs::remove_file(meta.path);
                total = total.saturating_sub(size);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caches_and_evicts_lru() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = ChunkCache::open(tmp.path(), 10, true).unwrap();

        cache.put("a", b"12345").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));
        cache.put("b", b"67890").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));

        // Touch "a" so "b" becomes LRU
        assert_eq!(cache.get("a").unwrap().unwrap().as_ref(), b"12345");
        std::thread::sleep(std::time::Duration::from_millis(2));

        cache.put("c", b"abcde").unwrap();
        assert!(cache.get("b").unwrap().is_none());
        assert!(cache.get("a").unwrap().is_some());
        assert!(cache.get("c").unwrap().is_some());
        assert!(cache.stats().total_bytes <= 10);
    }
}
