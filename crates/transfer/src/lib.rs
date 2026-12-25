use bytes::Bytes;
use chrono::Utc;
use futures::stream::{self, StreamExt};
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;
use tele2drive_cache::ChunkCache;
use tele2drive_core::config::TransferConfig;
use tele2drive_core::hash::{sha256_bytes, sha256_file};
use tele2drive_core::traits::{BlobTransport, ChunkCipher};
use tele2drive_core::{
    ChannelInfo, ChunkStatus, Error, FileChunkRecord, FileRecord, Result, TransferDirection,
    TransferRecord, TransferStatus, VirtualPath,
};
use tele2drive_storage::Database;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use uuid::Uuid;

#[derive(Clone)]
pub struct TransferEngine {
    db: Database,
    transport: Arc<dyn BlobTransport>,
    cipher: Arc<dyn ChunkCipher>,
    cache: Arc<ChunkCache>,
    config: TransferConfig,
    max_flood_wait_secs: u64,
}

impl TransferEngine {
    pub fn new(
        db: Database,
        transport: Arc<dyn BlobTransport>,
        cipher: Arc<dyn ChunkCipher>,
        cache: Arc<ChunkCache>,
        config: TransferConfig,
        max_flood_wait_secs: u64,
    ) -> Self {
        Self {
            db,
            transport,
            cipher,
            cache,
            config,
            max_flood_wait_secs,
        }
    }

    /// Returns true if the configured encryption cipher is currently unlocked.
    pub fn is_cipher_unlocked(&self) -> bool {
        self.cipher.is_unlocked()
    }

    /// Execute an async operation with exponential backoff + Telegram FLOOD_WAIT handling.
    async fn with_retry<T, F, Fut>(
        &self,
        cancel: &CancellationToken,
        op_name: &str,
        mut f: F,
    ) -> Result<T>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        let mut attempt = 0u32;
        loop {
            if cancel.is_cancelled() {
                return Err(Error::Cancelled);
            }
            match f().await {
                Ok(v) => return Ok(v),
                Err(Error::RateLimited { seconds }) => {
                    if seconds > self.max_flood_wait_secs {
                        return Err(Error::RateLimited { seconds });
                    }
                    warn!(
                        op = op_name,
                        wait_secs = seconds,
                        "FLOOD_WAIT; sleeping before retry"
                    );
                    tokio::select! {
                        _ = cancel.cancelled() => return Err(Error::Cancelled),
                        _ = tokio::time::sleep(Duration::from_secs(seconds + 1)) => {}
                    }
                }
                Err(e) if attempt < self.config.max_retries && is_retryable(&e) => {
                    attempt += 1;
                    let delay_ms = self
                        .config
                        .retry_base_delay_ms
                        .saturating_mul(1u64 << attempt.min(6));
                    warn!(
                        op = op_name,
                        attempt,
                        delay_ms,
                        error = %e,
                        "transient transfer error; retrying"
                    );
                    tokio::select! {
                        _ = cancel.cancelled() => return Err(Error::Cancelled),
                        _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Streaming chunked upload from local disk to Telegram channel.
    /// Reads only one chunk per concurrent worker from disk — never loads whole large files into RAM.
    #[allow(clippy::too_many_arguments)]
    pub async fn upload_file(
        &self,
        account_id: &str,
        channel_db_id: &str,
        channel_info: &ChannelInfo,
        local_path: &Path,
        remote_path: &VirtualPath,
        encrypt: bool,
        cancel: CancellationToken,
    ) -> Result<FileRecord> {
        if !local_path.exists() {
            return Err(Error::NotFound(format!(
                "local file not found: {}",
                local_path.display()
            )));
        }
        if encrypt && !self.cipher.is_unlocked() {
            return Err(Error::CryptoLocked);
        }

        let (file_sha256, plain_size) = sha256_file(local_path)?;
        let chunk_size = self.config.chunk_size_bytes as u64;
        let chunk_count = if plain_size == 0 {
            0u32
        } else {
            plain_size.div_ceil(chunk_size) as u32
        };

        let parent = remote_path.parent().unwrap_or_else(VirtualPath::root);
        let folder = self.db.ensure_folder(channel_db_id, &parent).await?;
        let name = remote_path
            .file_name()
            .ok_or_else(|| Error::InvalidPath {
                path: remote_path.to_string(),
                reason: "upload target cannot be root".into(),
            })?
            .to_string();
        let mime = mime_guess::from_path(&name)
            .first_or_octet_stream()
            .to_string();

        let file_id = Uuid::new_v4().to_string();
        let transfer_id = Uuid::new_v4().to_string();
        let now = Utc::now();
        let enc_id = if encrypt {
            self.cipher.encryption_id()
        } else {
            None
        };

        let mut transfer = TransferRecord {
            id: transfer_id.clone(),
            account_id: account_id.to_string(),
            file_id: None,
            direction: TransferDirection::Upload,
            local_path: local_path.to_string_lossy().to_string(),
            remote_path: remote_path.to_string(),
            total_bytes: plain_size,
            transferred_bytes: 0,
            total_chunks: chunk_count,
            completed_chunks: 0,
            status: TransferStatus::Running,
            error_message: None,
            attempt_count: 1,
            created_at: now,
            updated_at: now,
            completed_at: None,
        };
        self.db.upsert_transfer(&transfer).await?;

        let sem = Arc::new(Semaphore::new(self.config.max_concurrent_uploads));
        let done_bytes = Arc::new(AtomicU64::new(0));
        let done_chunks = Arc::new(AtomicU32::new(0));
        let local_path_arc = Arc::new(local_path.to_path_buf());
        let file_name_arc = Arc::new(name.clone());

        // Pre-check if replacing an existing file at remote_path
        let existing_version = self
            .db
            .get_file_by_path(channel_db_id, remote_path.as_str())
            .await?
            .map(|f| f.version)
            .unwrap_or(0);

        let chunk_indices: Vec<u32> = (0..chunk_count).collect();
        let results: Vec<Result<FileChunkRecord>> = stream::iter(chunk_indices)
            .map(|idx| {
                let engine = self.clone();
                let sem = sem.clone();
                let cancel = cancel.clone();
                let file_id = file_id.clone();
                let ch = channel_info.clone();
                let lp = local_path_arc.clone();
                let fn_arc = file_name_arc.clone();
                let done_bytes = done_bytes.clone();
                let done_chunks = done_chunks.clone();

                async move {
                    let _permit = sem
                        .acquire()
                        .await
                        .map_err(|_| Error::Internal("upload semaphore closed".into()))?;
                    if cancel.is_cancelled() {
                        return Err(Error::Cancelled);
                    }

                    let plain_offset = idx as u64 * chunk_size;
                    let len = (plain_size - plain_offset).min(chunk_size) as usize;
                    let lp_read = lp.clone();
                    let plain_buf = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
                        let mut f = std::fs::File::open(&*lp_read)?;
                        f.seek(SeekFrom::Start(plain_offset))?;
                        let mut buf = vec![0u8; len];
                        f.read_exact(&mut buf)?;
                        Ok(buf)
                    })
                    .await
                    .map_err(|e| Error::Internal(e.to_string()))??;

                    let sha_plain = sha256_bytes(&plain_buf);
                    let (payload, nonce) = if encrypt {
                        let (ct, n) =
                            engine
                                .cipher
                                .encrypt_chunk(&file_id, idx, plain_offset, &plain_buf)?;
                        (ct, Some(n))
                    } else {
                        (plain_buf.clone(), None)
                    };
                    let sha_cipher = sha256_bytes(&payload);
                    let cipher_size = payload.len() as u64;
                    let payload_bytes = Bytes::from(payload);

                    // Keep remote names opaque when encrypted or split into multiple chunks.
                    // Unencrypted single-chunk uploads preserve the real filename so they are viewable in Telegram.
                    let (remote_name, caption) = if !encrypt && chunk_count == 1 {
                        (fn_arc.as_str().to_string(), String::new())
                    } else {
                        (
                            format!("t2d-{file_id}-{idx:06}.chunk"),
                            format!("t2d:v1:{file_id}:{idx}"),
                        )
                    };
                    let transport = engine.transport.clone();
                    let uploaded = engine
                        .with_retry(&cancel, "upload_chunk", || {
                            let ch = ch.clone();
                            let rn = remote_name.clone();
                            let cap = caption.clone();
                            let data = payload_bytes.clone();
                            let transport = transport.clone();
                            async move { transport.upload_bytes(&ch, &rn, &cap, data).await }
                        })
                        .await?;

                    // Warm the local chunk cache with plaintext
                    let cache_key = chunk_cache_key(&file_id, idx);
                    let _ = engine.cache.put(&cache_key, &plain_buf);

                    done_bytes.fetch_add(len as u64, Ordering::Relaxed);
                    done_chunks.fetch_add(1, Ordering::Relaxed);
                    debug!(
                        file_id,
                        chunk = idx,
                        msg_id = uploaded.telegram_message_id,
                        "uploaded chunk"
                    );

                    Ok(FileChunkRecord {
                        id: Uuid::new_v4().to_string(),
                        file_id,
                        chunk_index: idx,
                        plain_offset,
                        plain_size: len as u64,
                        cipher_size,
                        telegram_channel_id: uploaded.telegram_channel_id,
                        telegram_message_id: uploaded.telegram_message_id,
                        telegram_file_id: uploaded.telegram_file_id,
                        sha256_plain: sha_plain,
                        sha256_cipher: sha_cipher,
                        nonce,
                        status: ChunkStatus::Verified,
                        created_at: Utc::now(),
                    })
                }
            })
            .buffer_unordered(self.config.max_concurrent_uploads)
            .collect()
            .await;

        let mut chunks = Vec::with_capacity(chunk_count as usize);
        let mut total_cipher_size = 0u64;
        for res in results {
            match res {
                Ok(c) => {
                    total_cipher_size += c.cipher_size;
                    chunks.push(c);
                }
                Err(e) => {
                    transfer.status = if matches!(e, Error::Cancelled) {
                        TransferStatus::Cancelled
                    } else {
                        TransferStatus::Failed
                    };
                    transfer.error_message = Some(e.to_string());
                    transfer.transferred_bytes = done_bytes.load(Ordering::Relaxed);
                    transfer.completed_chunks = done_chunks.load(Ordering::Relaxed);
                    transfer.updated_at = Utc::now();
                    let _ = self.db.upsert_transfer(&transfer).await;
                    return Err(e);
                }
            }
        }
        chunks.sort_by_key(|c| c.chunk_index);

        let record = FileRecord {
            id: file_id,
            channel_id: channel_db_id.to_string(),
            folder_id: folder.map(|f| f.id),
            name,
            virtual_path: remote_path.to_string(),
            size_bytes: total_cipher_size,
            plain_size_bytes: plain_size,
            mime_type: mime,
            sha256: file_sha256,
            chunk_size,
            chunk_count,
            is_encrypted: encrypt,
            encryption_id: enc_id,
            telegram_message_id: chunks.first().map(|c| c.telegram_message_id),
            version: existing_version + 1,
            is_deleted: false,
            imported: false,
            created_at: now,
            modified_at: Utc::now(),
            accessed_at: Utc::now(),
        };

        self.db.upsert_file(&record).await?;
        for c in &chunks {
            self.db.upsert_chunk(c).await?;
        }
        self.db.bump_local_revision(channel_db_id).await?;

        transfer.file_id = Some(record.id.clone());
        transfer.transferred_bytes = plain_size;
        transfer.completed_chunks = chunk_count;
        transfer.status = TransferStatus::Completed;
        transfer.updated_at = Utc::now();
        transfer.completed_at = Some(Utc::now());
        self.db.upsert_transfer(&transfer).await?;

        info!(path = %remote_path, size = plain_size, chunks = chunk_count, encrypt, "upload complete");
        Ok(record)
    }

    /// Fetch, verify, and (if needed) decrypt a single chunk, backed by the local LRU cache.
    pub async fn fetch_chunk(
        &self,
        channel_info: &ChannelInfo,
        file: &FileRecord,
        chunk: &FileChunkRecord,
        cancel: &CancellationToken,
    ) -> Result<Bytes> {
        let key = chunk_cache_key(&file.id, chunk.chunk_index);
        if let Some(hit) = self.cache.get(&key)? {
            return Ok(hit);
        }

        let raw = self
            .with_retry(cancel, "download_chunk", || {
                let ch = channel_info.clone();
                let msg_id = chunk.telegram_message_id;
                async move { self.transport.download_message_bytes(&ch, msg_id).await }
            })
            .await?;

        if self.config.verify_checksums && !chunk.sha256_cipher.is_empty() {
            let actual = sha256_bytes(&raw);
            if actual != chunk.sha256_cipher {
                return Err(Error::Integrity(format!(
                    "chunk {} cipher hash mismatch for {}",
                    chunk.chunk_index, file.virtual_path
                )));
            }
        }

        let plain = if file.is_encrypted {
            let nonce = chunk
                .nonce
                .as_deref()
                .ok_or_else(|| Error::Crypto("encrypted chunk missing nonce".into()))?;
            let dec = self.cipher.decrypt_chunk(
                &file.id,
                chunk.chunk_index,
                chunk.plain_offset,
                chunk.plain_size,
                nonce,
                &raw,
            )?;
            Bytes::from(dec)
        } else {
            raw
        };

        if self.config.verify_checksums && !chunk.sha256_plain.is_empty() {
            let actual = sha256_bytes(&plain);
            if actual != chunk.sha256_plain {
                return Err(Error::Integrity(format!(
                    "chunk {} plaintext hash mismatch for {}",
                    chunk.chunk_index, file.virtual_path
                )));
            }
        }

        let _ = self.cache.put(&key, &plain);
        Ok(plain)
    }

    /// Random-access streaming read: fetches ONLY the chunk(s) overlapping `[offset, offset + len)`.
    /// Avoids downloading entire videos/archives when opened or seeked.
    pub async fn read_range(
        &self,
        channel_info: &ChannelInfo,
        file: &FileRecord,
        offset: u64,
        len: usize,
        cancel: &CancellationToken,
    ) -> Result<Vec<u8>> {
        if offset >= file.plain_size_bytes || len == 0 {
            return Ok(Vec::new());
        }
        let end = offset.saturating_add(len as u64).min(file.plain_size_bytes);
        let target_len = (end - offset) as usize;
        let chunks = self.db.list_chunks(&file.id).await?;
        let mut out = Vec::with_capacity(target_len);

        for chunk in chunks {
            let c_start = chunk.plain_offset;
            let c_end = c_start + chunk.plain_size;
            if c_end <= offset {
                continue;
            }
            if c_start >= end {
                break;
            }
            let rel_start = offset.saturating_sub(c_start) as usize;
            let rel_end = (end.min(c_end) - c_start) as usize;
            let slice_len = (rel_end - rel_start) as u64;

            // Fast path for unencrypted, uncached partial range reads directly via MTProto upload.getFile
            let key = chunk_cache_key(&file.id, chunk.chunk_index);
            if !file.is_encrypted
                && slice_len * 2 < chunk.plain_size
                && let None = self.cache.get(&key)?
                && let Ok(partial) = self
                    .transport
                    .download_message_range(
                        channel_info,
                        chunk.telegram_message_id,
                        rel_start as u64,
                        slice_len,
                    )
                    .await
            {
                out.extend_from_slice(&partial);
                continue;
            }

            let plain = self.fetch_chunk(channel_info, file, &chunk, cancel).await?;
            out.extend_from_slice(&plain[rel_start..rel_end.min(plain.len())]);
        }

        Ok(out)
    }

    /// Reconstruct an entire remote file to `local_dest` with streaming writes & SHA-256 check.
    pub async fn download_file(
        &self,
        account_id: &str,
        channel_info: &ChannelInfo,
        file: &FileRecord,
        local_dest: &Path,
        cancel: CancellationToken,
    ) -> Result<u64> {
        if let Some(parent) = local_dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let transfer_id = Uuid::new_v4().to_string();
        let now = Utc::now();
        let mut transfer = TransferRecord {
            id: transfer_id,
            account_id: account_id.to_string(),
            file_id: Some(file.id.clone()),
            direction: TransferDirection::Download,
            local_path: local_dest.to_string_lossy().to_string(),
            remote_path: file.virtual_path.clone(),
            total_bytes: file.plain_size_bytes,
            transferred_bytes: 0,
            total_chunks: file.chunk_count,
            completed_chunks: 0,
            status: TransferStatus::Running,
            error_message: None,
            attempt_count: 1,
            created_at: now,
            updated_at: now,
            completed_at: None,
        };
        self.db.upsert_transfer(&transfer).await?;

        let tmp_path = local_dest.with_extension("t2d-part");
        let chunks = self.db.list_chunks(&file.id).await?;
        let mut hasher = Sha256::new();
        let mut total = 0u64;

        let res: Result<()> = async {
            let mut out = std::fs::File::create(&tmp_path)?;
            for chunk in &chunks {
                if cancel.is_cancelled() {
                    return Err(Error::Cancelled);
                }
                let data = self.fetch_chunk(channel_info, file, chunk, &cancel).await?;
                out.write_all(&data)?;
                hasher.update(&data);
                total += data.len() as u64;
                transfer.transferred_bytes = total;
                transfer.completed_chunks += 1;
                transfer.updated_at = Utc::now();
            }
            out.sync_all()?;
            if self.config.verify_checksums && !file.sha256.is_empty() {
                let actual = hex::encode(hasher.finalize());
                if actual != file.sha256 {
                    return Err(Error::Integrity(format!(
                        "file hash mismatch for {}: expected {}, got {actual}",
                        file.virtual_path, file.sha256
                    )));
                }
            }
            std::fs::rename(&tmp_path, local_dest)?;
            Ok(())
        }
        .await;

        match res {
            Ok(()) => {
                transfer.status = TransferStatus::Completed;
                transfer.completed_at = Some(Utc::now());
                transfer.updated_at = Utc::now();
                self.db.upsert_transfer(&transfer).await?;
                info!(path = %file.virtual_path, dest = %local_dest.display(), bytes = total, "download complete");
                Ok(total)
            }
            Err(e) => {
                let _ = std::fs::remove_file(&tmp_path);
                transfer.status = if matches!(e, Error::Cancelled) {
                    TransferStatus::Cancelled
                } else {
                    TransferStatus::Failed
                };
                transfer.error_message = Some(e.to_string());
                transfer.updated_at = Utc::now();
                let _ = self.db.upsert_transfer(&transfer).await;
                Err(e)
            }
        }
    }

    /// Verify integrity of all chunks of a file without writing a full copy to disk.
    pub async fn verify_file(
        &self,
        channel_info: &ChannelInfo,
        file: &FileRecord,
        cancel: &CancellationToken,
    ) -> Result<()> {
        let chunks = self.db.list_chunks(&file.id).await?;
        let mut hasher = Sha256::new();
        for c in &chunks {
            let plain = self.fetch_chunk(channel_info, file, c, cancel).await?;
            hasher.update(&plain);
        }
        if !file.sha256.is_empty() {
            let actual = hex::encode(hasher.finalize());
            if actual != file.sha256 {
                return Err(Error::Integrity(format!(
                    "whole-file SHA-256 mismatch: expected {}, got {actual}",
                    file.sha256
                )));
            }
        }
        Ok(())
    }
}

pub fn chunk_cache_key(file_id: &str, chunk_index: u32) -> String {
    format!("chunk:{file_id}:{chunk_index}")
}

fn is_retryable(err: &Error) -> bool {
    matches!(
        err,
        Error::Telegram(_) | Error::Io(_) | Error::RateLimited { .. }
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;
    use std::collections::HashMap;
    use tele2drive_core::{Account, StorageChannel, UploadedBlob};
    use tele2drive_crypto::{CryptoContext, KdfParams, MasterKeyManager};

    struct InMemTransport {
        next_id: AtomicU32,
        msgs: Mutex<HashMap<i32, Bytes>>,
        meta: Mutex<HashMap<i32, (String, String)>>,
    }

    #[async_trait::async_trait]
    impl BlobTransport for InMemTransport {
        async fn upload_bytes(
            &self,
            ch: &ChannelInfo,
            filename: &str,
            caption: &str,
            data: Bytes,
        ) -> Result<UploadedBlob> {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed) as i32;
            let size = data.len() as u64;
            self.msgs.lock().insert(id, data);
            self.meta
                .lock()
                .insert(id, (filename.to_string(), caption.to_string()));
            Ok(UploadedBlob {
                telegram_channel_id: ch.telegram_channel_id,
                telegram_message_id: id,
                telegram_file_id: Some(format!("f-{id}")),
                size,
            })
        }
        async fn download_message_bytes(&self, _: &ChannelInfo, msg_id: i32) -> Result<Bytes> {
            self.msgs
                .lock()
                .get(&msg_id)
                .cloned()
                .ok_or_else(|| Error::NotFound(format!("msg {msg_id}")))
        }
        async fn download_message_range(
            &self,
            _: &ChannelInfo,
            msg_id: i32,
            offset: u64,
            len: u64,
        ) -> Result<Bytes> {
            let b = self
                .msgs
                .lock()
                .get(&msg_id)
                .cloned()
                .ok_or_else(|| Error::NotFound(format!("msg {msg_id}")))?;
            let start = offset as usize;
            let end = (start + len as usize).min(b.len());
            Ok(b.slice(start..end))
        }
        async fn delete_messages(&self, _: &ChannelInfo, ids: &[i32]) -> Result<()> {
            let mut m = self.msgs.lock();
            for id in ids {
                m.remove(id);
            }
            Ok(())
        }
        async fn edit_message_text(&self, _: &ChannelInfo, _: i32, _: &str) -> Result<()> {
            Ok(())
        }
        async fn get_message_text(&self, _: &ChannelInfo, _: i32) -> Result<Option<String>> {
            Ok(None)
        }
        async fn list_documents(
            &self,
            _: &ChannelInfo,
            _: usize,
        ) -> Result<Vec<tele2drive_core::RemoteDocumentInfo>> {
            Ok(vec![])
        }
        async fn verify_channel(&self, _: &ChannelInfo) -> Result<bool> {
            Ok(true)
        }
    }

    #[tokio::test]
    async fn chunked_encrypted_upload_range_read_and_download() {
        let tmp = tempfile::tempdir().unwrap();
        let db = Database::open_in_memory().await.unwrap();
        let now = Utc::now();
        db.upsert_account(&Account {
            id: "a1".into(),
            telegram_user_id: Some(1),
            phone_masked: None,
            username: None,
            display_name: None,
            api_id: 1,
            session_ref: "s".into(),
            active: true,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();
        db.upsert_channel(&StorageChannel {
            id: "c1".into(),
            account_id: "a1".into(),
            telegram_channel_id: 777,
            access_hash: 99,
            title: "Vault".into(),
            index_message_id: None,
            is_default: true,
            last_verified_at: None,
            created_at: now,
        })
        .await
        .unwrap();

        let (enc_meta, mk) = MasterKeyManager::initialize(
            "a1",
            "test",
            "hunter2-strong",
            KdfParams {
                memory_kib: 8_192,
                iterations: 1,
                parallelism: 1,
            },
            None,
        )
        .unwrap();
        db.upsert_encryption_metadata(&enc_meta).await.unwrap();
        let crypto = CryptoContext::new_locked();
        crypto.set_unlocked(enc_meta.id.clone(), mk);

        let cache =
            Arc::new(ChunkCache::open(tmp.path().join("cache"), 1024 * 1024, true).unwrap());
        let transport = Arc::new(InMemTransport {
            next_id: AtomicU32::new(1),
            msgs: Mutex::new(HashMap::new()),
            meta: Mutex::new(HashMap::new()),
        });
        let cfg = TransferConfig {
            chunk_size_bytes: 256 * 1024,
            max_concurrent_uploads: 2,
            max_concurrent_downloads: 2,
            max_retries: 2,
            retry_base_delay_ms: 10,
            verify_checksums: true,
        };
        let engine = TransferEngine::new(db, transport, Arc::new(crypto), cache.clone(), cfg, 10);

        // Create a 600 KiB file spanning 3 chunks
        let src = tmp.path().join("sample.bin");
        let payload: Vec<u8> = (0..(600 * 1024)).map(|i| (i % 251) as u8).collect();
        std::fs::write(&src, &payload).unwrap();

        let ch_info = ChannelInfo {
            telegram_channel_id: 777,
            access_hash: 99,
            title: "Vault".into(),
            is_broadcast: true,
        };
        let cancel = CancellationToken::new();
        let rec = engine
            .upload_file(
                "a1",
                "c1",
                &ch_info,
                &src,
                &VirtualPath::parse("/media/sample.bin").unwrap(),
                true,
                cancel.clone(),
            )
            .await
            .unwrap();
        assert_eq!(rec.chunk_count, 3);
        assert!(rec.is_encrypted);

        // Clear cache to force real Telegram download + decrypt
        cache.clear().unwrap();

        // Cross-chunk range read
        let slice = engine
            .read_range(&ch_info, &rec, 256 * 1024 - 16, 64, &cancel)
            .await
            .unwrap();
        assert_eq!(slice.as_slice(), &payload[256 * 1024 - 16..256 * 1024 + 48]);

        // Full reconstruction & checksum verification
        let dst = tmp.path().join("restored.bin");
        let n = engine
            .download_file("a1", &ch_info, &rec, &dst, cancel)
            .await
            .unwrap();
        assert_eq!(n, payload.len() as u64);
        assert_eq!(std::fs::read(&dst).unwrap(), payload);
    }

    async fn setup_engine(
        tmp: &tempfile::TempDir,
        passphrase: &str,
    ) -> (
        Database,
        Arc<InMemTransport>,
        Arc<ChunkCache>,
        TransferEngine,
        ChannelInfo,
        tele2drive_core::EncryptionMetadata,
    ) {
        let db = Database::open_in_memory().await.unwrap();
        let now = Utc::now();
        db.upsert_account(&Account {
            id: "a1".into(),
            telegram_user_id: Some(1),
            phone_masked: None,
            username: None,
            display_name: None,
            api_id: 1,
            session_ref: "s".into(),
            active: true,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();
        db.upsert_channel(&StorageChannel {
            id: "c1".into(),
            account_id: "a1".into(),
            telegram_channel_id: 777,
            access_hash: 99,
            title: "Vault".into(),
            index_message_id: None,
            is_default: true,
            last_verified_at: None,
            created_at: now,
        })
        .await
        .unwrap();

        let (enc_meta, mk) = MasterKeyManager::initialize(
            "a1",
            "test",
            passphrase,
            KdfParams {
                memory_kib: 8_192,
                iterations: 1,
                parallelism: 1,
            },
            None,
        )
        .unwrap();
        db.upsert_encryption_metadata(&enc_meta).await.unwrap();
        let crypto = CryptoContext::new_locked();
        crypto.set_unlocked(enc_meta.id.clone(), mk);

        let cache =
            Arc::new(ChunkCache::open(tmp.path().join("cache"), 1024 * 1024, true).unwrap());
        let transport = Arc::new(InMemTransport {
            next_id: AtomicU32::new(1),
            msgs: Mutex::new(HashMap::new()),
            meta: Mutex::new(HashMap::new()),
        });
        let cfg = TransferConfig {
            chunk_size_bytes: 256 * 1024,
            max_concurrent_uploads: 2,
            max_concurrent_downloads: 2,
            max_retries: 2,
            retry_base_delay_ms: 10,
            verify_checksums: true,
        };
        let engine = TransferEngine::new(
            db.clone(),
            transport.clone(),
            Arc::new(crypto),
            cache.clone(),
            cfg,
            10,
        );
        let ch_info = ChannelInfo {
            telegram_channel_id: 777,
            access_hash: 99,
            title: "Vault".into(),
            is_broadcast: true,
        };
        (db, transport, cache, engine, ch_info, enc_meta)
    }

    #[tokio::test]
    async fn empty_file_upload_and_download_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let (_, _, _, engine, ch_info, _) = setup_engine(&tmp, "pw-empty").await;

        let src = tmp.path().join("empty.txt");
        std::fs::write(&src, b"").unwrap();
        let rec = engine
            .upload_file(
                "a1",
                "c1",
                &ch_info,
                &src,
                &VirtualPath::parse("/empty.txt").unwrap(),
                true,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(rec.chunk_count, 0);
        assert_eq!(rec.plain_size_bytes, 0);

        let dst = tmp.path().join("empty-out.txt");
        let n = engine
            .download_file("a1", &ch_info, &rec, &dst, CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(n, 0);
        assert!(std::fs::read(&dst).unwrap().is_empty());
    }

    #[tokio::test]
    async fn cancelled_upload_marks_transfer_cancelled_and_skips_file_record() {
        let tmp = tempfile::tempdir().unwrap();
        let (db, _, _, engine, ch_info, _) = setup_engine(&tmp, "pw-cancel").await;

        let src = tmp.path().join("cancel.bin");
        std::fs::write(&src, vec![7u8; 300 * 1024]).unwrap();
        let cancel = CancellationToken::new();
        cancel.cancel();

        let err = engine
            .upload_file(
                "a1",
                "c1",
                &ch_info,
                &src,
                &VirtualPath::parse("/cancel.bin").unwrap(),
                false,
                cancel,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Cancelled), "got {err:?}");
        assert!(
            db.get_file_by_path("c1", "/cancel.bin")
                .await
                .unwrap()
                .is_none()
        );
        let transfers = db.list_transfers(10).await.unwrap();
        assert_eq!(transfers.len(), 1);
        assert_eq!(transfers[0].status, TransferStatus::Cancelled);
        assert!(transfers[0].file_id.is_none());
    }

    #[tokio::test]
    async fn tampered_chunk_fails_integrity_check() {
        let tmp = tempfile::tempdir().unwrap();
        let (_, transport, cache, engine, ch_info, _) = setup_engine(&tmp, "pw-tamper").await;

        let src = tmp.path().join("secret.bin");
        std::fs::write(&src, b"authenticated payload data").unwrap();
        let rec = engine
            .upload_file(
                "a1",
                "c1",
                &ch_info,
                &src,
                &VirtualPath::parse("/secret.bin").unwrap(),
                true,
                CancellationToken::new(),
            )
            .await
            .unwrap();

        // Corrupt the stored ciphertext blob and clear cache to force refetch
        cache.clear().unwrap();
        {
            let mut msgs = transport.msgs.lock();
            let first = msgs.values_mut().next().unwrap();
            let mut corrupted = first.to_vec();
            corrupted[0] ^= 0xFF;
            *first = Bytes::from(corrupted);
        }

        let err = engine
            .verify_file(&ch_info, &rec, &CancellationToken::new())
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Integrity(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn wrong_key_fails_encrypted_chunk_decryption() {
        let tmp = tempfile::tempdir().unwrap();
        let (db, transport, cache, engine, ch_info, _) = setup_engine(&tmp, "right-pw").await;

        let src = tmp.path().join("locked.bin");
        std::fs::write(&src, b"top secret bytes").unwrap();
        let rec = engine
            .upload_file(
                "a1",
                "c1",
                &ch_info,
                &src,
                &VirtualPath::parse("/locked.bin").unwrap(),
                true,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        cache.clear().unwrap();

        // Build a second engine unlocked with a completely different master key
        let (other_meta, other_mk) = MasterKeyManager::initialize(
            "a1",
            "other",
            "wrong-pw",
            KdfParams {
                memory_kib: 8_192,
                iterations: 1,
                parallelism: 1,
            },
            None,
        )
        .unwrap();
        let other_crypto = CryptoContext::new_locked();
        other_crypto.set_unlocked(other_meta.id, other_mk);
        let other_engine = TransferEngine::new(
            db,
            transport,
            Arc::new(other_crypto),
            cache,
            TransferConfig {
                chunk_size_bytes: 256 * 1024,
                max_concurrent_uploads: 2,
                max_concurrent_downloads: 2,
                max_retries: 0,
                retry_base_delay_ms: 10,
                verify_checksums: false,
            },
            10,
        );

        let err = other_engine
            .verify_file(&ch_info, &rec, &CancellationToken::new())
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Crypto(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn remote_naming_preserves_filename_only_for_unencrypted_single_chunk() {
        let tmp = tempfile::tempdir().unwrap();
        let (db, transport, cache, _, ch_info, _) = setup_engine(&tmp, "pw").await;
        let crypto = CryptoContext::new_locked();
        let (enc_meta, mk) = MasterKeyManager::initialize(
            "a1",
            "k",
            "pw",
            KdfParams {
                memory_kib: 8_192,
                iterations: 1,
                parallelism: 1,
            },
            None,
        )
        .unwrap();
        db.upsert_encryption_metadata(&enc_meta).await.unwrap();
        crypto.set_unlocked(enc_meta.id, mk);

        let raw_transport = Arc::new(InMemTransport {
            next_id: AtomicU32::new(1),
            msgs: Mutex::new(HashMap::new()),
            meta: Mutex::new(HashMap::new()),
        });
        let _ = transport;
        let engine = TransferEngine::new(
            db,
            raw_transport.clone(),
            Arc::new(crypto),
            cache,
            TransferConfig {
                chunk_size_bytes: 1024,
                max_concurrent_uploads: 2,
                max_concurrent_downloads: 2,
                max_retries: 0,
                retry_base_delay_ms: 10,
                verify_checksums: true,
            },
            10,
        );

        // 1. Unencrypted single-chunk keeps real filename and empty caption
        let small = tmp.path().join("photo.jpg");
        std::fs::write(&small, b"small raw jpeg").unwrap();
        let r1 = engine
            .upload_file(
                "a1",
                "c1",
                &ch_info,
                &small,
                &VirtualPath::parse("/photo.jpg").unwrap(),
                false,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(r1.chunk_count, 1);
        let (name1, cap1) = raw_transport.meta.lock().get(&1).unwrap().clone();
        assert_eq!(name1, "photo.jpg");
        assert!(cap1.is_empty());

        // 2. Encrypted single-chunk stays opaque .chunk
        let r2 = engine
            .upload_file(
                "a1",
                "c1",
                &ch_info,
                &small,
                &VirtualPath::parse("/secret.jpg").unwrap(),
                true,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        let (name2, cap2) = raw_transport.meta.lock().get(&2).unwrap().clone();
        assert_eq!(name2, format!("t2d-{}-000000.chunk", r2.id));
        assert_eq!(cap2, format!("t2d:v1:{}:0", r2.id));

        // 3. Unencrypted multi-chunk stays opaque .chunk
        let large = tmp.path().join("video.mp4");
        std::fs::write(&large, vec![7u8; 2500]).unwrap();
        let r3 = engine
            .upload_file(
                "a1",
                "c1",
                &ch_info,
                &large,
                &VirtualPath::parse("/video.mp4").unwrap(),
                false,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(r3.chunk_count, 3);
        let (name3, cap3) = raw_transport.meta.lock().get(&3).unwrap().clone();
        assert!(name3.starts_with(&format!("t2d-{}-", r3.id)));
        assert!(name3.ends_with(".chunk"));
        assert!(cap3.starts_with(&format!("t2d:v1:{}:", r3.id)));
    }
}
