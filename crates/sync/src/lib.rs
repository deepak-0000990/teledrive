use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use bytes::Bytes;
use chrono::Utc;
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
use tele2drive_core::config::ConflictPolicy;
use tele2drive_core::hash::sha256_bytes;
use tele2drive_core::traits::BlobTransport;
use tele2drive_core::{ChannelInfo, Error, FileChunkRecord, FileRecord, IndexSnapshot, Result};
use tele2drive_crypto::CryptoContext;
use tele2drive_storage::Database;
use tracing::{info, warn};
use uuid::Uuid;

const INDEX_HEADER_PREFIX: &str = "TELE2DRIVE_INDEX_V1:";
const INDEX_AAD: &[u8] = b"T2D-INDEX-V1";

/// Compact pointer stored in the designated Telegram channel message text.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexPointer {
    pub version: u32,
    pub revision: i64,
    pub device_id: String,
    pub snapshot_message_id: i32,
    pub sha256: String,
    pub encrypted: bool,
    pub nonce_b64: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncConflict {
    pub virtual_path: String,
    pub local_sha256: String,
    pub remote_sha256: String,
    pub resolution: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncReport {
    pub revision: i64,
    pub uploaded_files_merged: usize,
    pub conflicts: Vec<SyncConflict>,
    pub pushed: bool,
    pub pulled: bool,
}

pub struct SyncEngine {
    db: Database,
    transport: Arc<dyn BlobTransport>,
    crypto: CryptoContext,
    device_id: String,
    conflict_policy: ConflictPolicy,
    encrypt_index: bool,
}

impl SyncEngine {
    pub fn new(
        db: Database,
        transport: Arc<dyn BlobTransport>,
        crypto: CryptoContext,
        device_id: String,
        conflict_policy: ConflictPolicy,
        encrypt_index: bool,
    ) -> Self {
        Self {
            db,
            transport,
            crypto,
            device_id,
            conflict_policy,
            encrypt_index,
        }
    }

    /// Encode snapshot to compressed (and optionally AES-256-GCM encrypted) bytes.
    pub fn encode_snapshot(
        &self,
        snap: &IndexSnapshot,
    ) -> Result<(Vec<u8>, String, bool, Option<String>)> {
        let json = serde_json::to_vec(snap).map_err(|e| Error::Serialization(e.to_string()))?;
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&json)?;
        let gz = enc.finish()?;
        let plain_sha = sha256_bytes(&json);

        if self.encrypt_index {
            let (ct, nonce) = self.crypto.encrypt_blob(INDEX_AAD, &gz)?;
            Ok((ct, plain_sha, true, Some(B64.encode(nonce))))
        } else {
            Ok((gz, plain_sha, false, None))
        }
    }

    pub fn decode_snapshot(
        &self,
        payload: &[u8],
        encrypted: bool,
        nonce_b64: Option<&str>,
        expected_sha256: &str,
    ) -> Result<IndexSnapshot> {
        let gz = if encrypted {
            let nb =
                nonce_b64.ok_or_else(|| Error::Sync("encrypted index missing nonce".into()))?;
            let nonce = B64
                .decode(nb)
                .map_err(|e| Error::Sync(format!("invalid index nonce: {e}")))?;
            self.crypto.decrypt_blob(INDEX_AAD, &nonce, payload)?
        } else {
            payload.to_vec()
        };

        let mut dec = GzDecoder::new(&gz[..]);
        let mut json = Vec::new();
        dec.read_to_end(&mut json)
            .map_err(|e| Error::Sync(format!("index decompression failed: {e}")))?;

        let actual_sha = sha256_bytes(&json);
        if !expected_sha256.is_empty() && actual_sha != expected_sha256 {
            return Err(Error::Integrity(format!(
                "index snapshot hash mismatch: expected {expected_sha256}, got {actual_sha}"
            )));
        }
        serde_json::from_slice(&json).map_err(|e| Error::Serialization(e.to_string()))
    }

    /// Push local metadata snapshot to Telegram channel and update the designated pointer message.
    pub async fn push(
        &self,
        account_id: &str,
        channel_db_id: &str,
        channel_info: &ChannelInfo,
        pointer_message_id: Option<i32>,
    ) -> Result<(IndexPointer, i32)> {
        let mut state = self
            .db
            .get_or_create_sync_state(channel_db_id, &self.device_id)
            .await?;
        let next_rev = state.local_revision.max(state.remote_revision) + 1;
        state.local_revision = next_rev;
        self.db.upsert_sync_state(&state).await?;

        let mut snap = self
            .db
            .export_snapshot(account_id, channel_db_id, &self.device_id)
            .await?;
        snap.revision = next_rev;

        let (payload, sha, encrypted, nonce_b64) = self.encode_snapshot(&snap)?;
        let caption = format!("t2d:index:v1:rev:{next_rev}");
        let uploaded = self
            .transport
            .upload_bytes(
                channel_info,
                &format!("tele2drive-index-rev-{next_rev}.t2di"),
                &caption,
                Bytes::from(payload),
            )
            .await?;

        let ptr = IndexPointer {
            version: 1,
            revision: next_rev,
            device_id: self.device_id.clone(),
            snapshot_message_id: uploaded.telegram_message_id,
            sha256: sha.clone(),
            encrypted,
            nonce_b64,
            updated_at: Utc::now().to_rfc3339(),
        };

        let ptr_text = format!(
            "{INDEX_HEADER_PREFIX}{}",
            serde_json::to_string(&ptr).map_err(|e| Error::Serialization(e.to_string()))?
        );

        let effective_ptr_id = match pointer_message_id.or(state.remote_index_message_id) {
            Some(existing_id) => {
                self.transport
                    .edit_message_text(channel_info, existing_id, &ptr_text)
                    .await?;
                existing_id
            }
            None => {
                // Upload initial pointer document/message placeholder if none exists yet
                let m = self
                    .transport
                    .upload_bytes(
                        channel_info,
                        "tele2drive-pointer.json",
                        &ptr_text,
                        Bytes::from(ptr_text.clone()),
                    )
                    .await?;
                m.telegram_message_id
            }
        };

        state.remote_revision = next_rev;
        state.remote_index_message_id = Some(effective_ptr_id);
        state.last_snapshot_sha256 = Some(sha);
        state.last_synced_at = Some(Utc::now());
        state.status = "synced".to_string();
        self.db.upsert_sync_state(&state).await?;
        self.db
            .set_channel_index_message(channel_db_id, effective_ptr_id)
            .await?;

        info!(
            revision = next_rev,
            pointer_msg = effective_ptr_id,
            "pushed index snapshot"
        );
        Ok((ptr, effective_ptr_id))
    }

    /// Pull remote index pointer from Telegram channel and merge safely with conflict detection.
    pub async fn pull(
        &self,
        account_id: &str,
        channel_db_id: &str,
        channel_info: &ChannelInfo,
        pointer_message_id: i32,
        force: bool,
    ) -> Result<SyncReport> {
        let raw_text = self
            .transport
            .get_message_text(channel_info, pointer_message_id)
            .await?
            .ok_or_else(|| Error::Sync("index pointer message not found".into()))?;
        let json_part = raw_text
            .strip_prefix(INDEX_HEADER_PREFIX)
            .ok_or_else(|| Error::Sync("invalid index pointer format".into()))?;
        let ptr: IndexPointer =
            serde_json::from_str(json_part).map_err(|e| Error::Serialization(e.to_string()))?;

        let mut state = self
            .db
            .get_or_create_sync_state(channel_db_id, &self.device_id)
            .await?;

        if !force && ptr.revision <= state.remote_revision {
            return Ok(SyncReport {
                revision: state.local_revision,
                uploaded_files_merged: 0,
                conflicts: vec![],
                pushed: false,
                pulled: false,
            });
        }

        let payload = self
            .transport
            .download_message_bytes(channel_info, ptr.snapshot_message_id)
            .await?;
        let remote = self.decode_snapshot(
            &payload,
            ptr.encrypted,
            ptr.nonce_b64.as_deref(),
            &ptr.sha256,
        )?;
        let local = self
            .db
            .export_snapshot(account_id, channel_db_id, &self.device_id)
            .await?;

        let (merged_count, conflicts) = self.merge_snapshots(&local, &remote).await?;

        state.remote_revision = ptr.revision;
        state.local_revision = state.local_revision.max(ptr.revision);
        state.remote_index_message_id = Some(pointer_message_id);
        state.last_snapshot_sha256 = Some(ptr.sha256);
        state.last_synced_at = Some(Utc::now());
        if !conflicts.is_empty() {
            state.pending_conflicts_json = serde_json::to_string(&conflicts).ok();
            state.status = "conflict_resolved".to_string();
        } else {
            state.pending_conflicts_json = None;
            state.status = "synced".to_string();
        }
        self.db.upsert_sync_state(&state).await?;

        Ok(SyncReport {
            revision: state.local_revision,
            uploaded_files_merged: merged_count,
            conflicts,
            pushed: false,
            pulled: true,
        })
    }

    pub async fn merge_snapshots(
        &self,
        local: &IndexSnapshot,
        remote: &IndexSnapshot,
    ) -> Result<(usize, Vec<SyncConflict>)> {
        // Merge encryption metadata and folders first
        for enc in &remote.encryption_metadata {
            self.db.upsert_encryption_metadata(enc).await?;
        }
        let mut r_folders = remote.folders.clone();
        r_folders.sort_by_key(|f| f.virtual_path.matches('/').count());
        for f in &r_folders {
            self.db.upsert_folder(f).await?;
        }

        let local_files: HashMap<&str, &FileRecord> = local
            .files
            .iter()
            .filter(|f| !f.is_deleted)
            .map(|f| (f.virtual_path.as_str(), f))
            .collect();

        let mut remote_chunks_by_file: HashMap<&str, Vec<&FileChunkRecord>> = HashMap::new();
        for c in &remote.chunks {
            remote_chunks_by_file
                .entry(c.file_id.as_str())
                .or_default()
                .push(c);
        }

        let mut merged = 0usize;
        let mut conflicts = Vec::new();

        for rfile in &remote.files {
            if let Some(lfile) = local_files.get(rfile.virtual_path.as_str()) {
                if lfile.sha256 == rfile.sha256 && lfile.plain_size_bytes == rfile.plain_size_bytes
                {
                    continue;
                }
                if rfile.is_deleted {
                    // Preserve active local edit over remote deletion to avoid silent data loss
                    warn!(path = %rfile.virtual_path, "keeping local file over remote deletion");
                    conflicts.push(SyncConflict {
                        virtual_path: rfile.virtual_path.clone(),
                        local_sha256: lfile.sha256.clone(),
                        remote_sha256: "deleted".into(),
                        resolution: "kept_local".into(),
                    });
                    continue;
                }

                match self.conflict_policy {
                    ConflictPolicy::PreferRemote => {
                        self.db.upsert_file(rfile).await?;
                        if let Some(cs) = remote_chunks_by_file.get(rfile.id.as_str()) {
                            for c in cs {
                                self.db.upsert_chunk(c).await?;
                            }
                        }
                        merged += 1;
                        conflicts.push(SyncConflict {
                            virtual_path: rfile.virtual_path.clone(),
                            local_sha256: lfile.sha256.clone(),
                            remote_sha256: rfile.sha256.clone(),
                            resolution: "preferred_remote".into(),
                        });
                    }
                    ConflictPolicy::PreferLocal => {
                        conflicts.push(SyncConflict {
                            virtual_path: rfile.virtual_path.clone(),
                            local_sha256: lfile.sha256.clone(),
                            remote_sha256: rfile.sha256.clone(),
                            resolution: "preferred_local".into(),
                        });
                    }
                    ConflictPolicy::KeepBoth => {
                        let ts = Utc::now().format("%Y%m%d%H%M%S");
                        let conflict_path = conflict_copy_path(
                            &rfile.virtual_path,
                            &remote.device_id,
                            &ts.to_string(),
                        );
                        let new_id = Uuid::new_v4().to_string();
                        let mut copy = rfile.clone();
                        copy.id = new_id.clone();
                        copy.virtual_path = conflict_path.clone();
                        copy.name = conflict_path
                            .rsplit('/')
                            .next()
                            .unwrap_or(&rfile.name)
                            .to_string();
                        self.db.upsert_file(&copy).await?;
                        if let Some(cs) = remote_chunks_by_file.get(rfile.id.as_str()) {
                            for c in cs {
                                let mut cc = (*c).clone();
                                cc.id = Uuid::new_v4().to_string();
                                cc.file_id = new_id.clone();
                                self.db.upsert_chunk(&cc).await?;
                            }
                        }
                        merged += 1;
                        conflicts.push(SyncConflict {
                            virtual_path: rfile.virtual_path.clone(),
                            local_sha256: lfile.sha256.clone(),
                            remote_sha256: rfile.sha256.clone(),
                            resolution: format!("kept_both:{conflict_path}"),
                        });
                    }
                }
            } else {
                self.db.upsert_file(rfile).await?;
                if let Some(cs) = remote_chunks_by_file.get(rfile.id.as_str()) {
                    for c in cs {
                        self.db.upsert_chunk(c).await?;
                    }
                }
                merged += 1;
            }
        }

        Ok((merged, conflicts))
    }

    pub async fn export_backup_file(
        &self,
        account_id: &str,
        channel_db_id: &str,
        dest: impl AsRef<Path>,
    ) -> Result<()> {
        let snap = self
            .db
            .export_snapshot(account_id, channel_db_id, &self.device_id)
            .await?;
        let json =
            serde_json::to_string_pretty(&snap).map_err(|e| Error::Serialization(e.to_string()))?;
        let dest = dest.as_ref();
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(dest, json)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    pub async fn restore_backup_file(&self, src: impl AsRef<Path>) -> Result<IndexSnapshot> {
        let raw = std::fs::read_to_string(src)?;
        let snap: IndexSnapshot =
            serde_json::from_str(&raw).map_err(|e| Error::Serialization(e.to_string()))?;
        self.db.restore_snapshot(&snap).await?;
        Ok(snap)
    }
}

pub fn conflict_copy_path(path: &str, device_id: &str, ts: &str) -> String {
    let (dir, filename) = match path.rsplit_once('/') {
        Some(("", name)) => ("", name),
        Some((d, name)) => (d, name),
        None => ("", path),
    };
    let renamed = match filename.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => {
            format!("{stem} (conflict-{device_id}-{ts}).{ext}")
        }
        _ => format!("{filename} (conflict-{device_id}-{ts})"),
    };
    if dir.is_empty() {
        format!("/{renamed}")
    } else {
        format!("{dir}/{renamed}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tele2drive_core::{Account, StorageChannel};

    struct DummyTransport;
    #[async_trait::async_trait]
    impl BlobTransport for DummyTransport {
        async fn upload_bytes(
            &self,
            _: &ChannelInfo,
            _: &str,
            _: &str,
            _: Bytes,
        ) -> Result<tele2drive_core::UploadedBlob> {
            unimplemented!()
        }
        async fn download_message_bytes(&self, _: &ChannelInfo, _: i32) -> Result<Bytes> {
            unimplemented!()
        }
        async fn download_message_range(
            &self,
            _: &ChannelInfo,
            _: i32,
            _: u64,
            _: u64,
        ) -> Result<Bytes> {
            unimplemented!()
        }
        async fn delete_messages(&self, _: &ChannelInfo, _: &[i32]) -> Result<()> {
            unimplemented!()
        }
        async fn edit_message_text(&self, _: &ChannelInfo, _: i32, _: &str) -> Result<()> {
            unimplemented!()
        }
        async fn get_message_text(&self, _: &ChannelInfo, _: i32) -> Result<Option<String>> {
            unimplemented!()
        }
        async fn list_documents(
            &self,
            _: &ChannelInfo,
            _: usize,
        ) -> Result<Vec<tele2drive_core::RemoteDocumentInfo>> {
            unimplemented!()
        }
        async fn verify_channel(&self, _: &ChannelInfo) -> Result<bool> {
            Ok(true)
        }
    }

    #[test]
    fn conflict_copy_inserts_before_extension() {
        assert_eq!(
            conflict_copy_path("/docs/report.pdf", "win1", "20261224"),
            "/docs/report (conflict-win1-20261224).pdf"
        );
        assert_eq!(
            conflict_copy_path("/README", "lin1", "20261224"),
            "/README (conflict-lin1-20261224)"
        );
    }

    #[tokio::test]
    async fn merge_keep_both_preserves_diverging_files() {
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
            telegram_channel_id: 100,
            access_hash: 1,
            title: "T".into(),
            index_message_id: None,
            is_default: true,
            last_verified_at: None,
            created_at: now,
        })
        .await
        .unwrap();

        let mk_file = |id: &str, sha: &str| FileRecord {
            id: id.into(),
            channel_id: "c1".into(),
            folder_id: None,
            name: "note.txt".into(),
            virtual_path: "/note.txt".into(),
            size_bytes: 10,
            plain_size_bytes: 10,
            mime_type: "text/plain".into(),
            sha256: sha.into(),
            chunk_size: 16 * 1024 * 1024,
            chunk_count: 1,
            is_encrypted: false,
            encryption_id: None,
            telegram_message_id: None,
            version: 1,
            is_deleted: false,
            imported: false,
            created_at: now,
            modified_at: now,
            accessed_at: now,
        };

        db.upsert_file(&mk_file("local-1", "sha-local"))
            .await
            .unwrap();
        let local = db.export_snapshot("a1", "c1", "devA").await.unwrap();
        let remote = IndexSnapshot {
            schema_version: 1,
            revision: 2,
            device_id: "devB".into(),
            channel_id: "c1".into(),
            created_at: now,
            folders: vec![],
            files: vec![mk_file("remote-1", "sha-remote")],
            chunks: vec![],
            encryption_metadata: vec![],
        };

        let engine = SyncEngine::new(
            db.clone(),
            Arc::new(DummyTransport),
            CryptoContext::new_locked(),
            "devA".into(),
            ConflictPolicy::KeepBoth,
            false,
        );
        let (merged, conflicts) = engine.merge_snapshots(&local, &remote).await.unwrap();
        assert_eq!(merged, 1);
        assert_eq!(conflicts.len(), 1);
        let entries = db
            .list_dir("c1", &tele2drive_core::VirtualPath::root())
            .await
            .unwrap();
        assert_eq!(entries.len(), 2);
    }
}
