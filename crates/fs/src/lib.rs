use async_trait::async_trait;
use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tele2drive_cache::ChunkCache;
use tele2drive_core::traits::BlobTransport;
use tele2drive_core::{
    ChannelInfo, DirEntryInfo, EntryKind, Error, FileRecord, Result, VirtualPath,
};
use tele2drive_storage::Database;
use tele2drive_transfer::TransferEngine;
use tokio_util::sync::CancellationToken;
use tracing::debug;

pub const ROOT_INODE: u64 = 1;

#[derive(Debug, Clone)]
pub struct FileAttrInfo {
    pub inode: u64,
    pub path: VirtualPath,
    pub kind: EntryKind,
    pub size: u64,
    pub created_at: DateTime<Utc>,
    pub modified_at: DateTime<Utc>,
    pub accessed_at: DateTime<Utc>,
    pub is_encrypted: bool,
}

/// Platform-agnostic virtual filesystem interface shared by Linux FUSE 3, Windows WinFsp,
/// CLI, and the local HTTP/WebDAV bridge.
#[async_trait]
pub trait VirtualFs: Send + Sync {
    async fn getattr(&self, path: &VirtualPath) -> Result<FileAttrInfo>;
    async fn readdir(&self, path: &VirtualPath) -> Result<Vec<DirEntryInfo>>;
    async fn mkdir(&self, path: &VirtualPath) -> Result<FileAttrInfo>;
    async fn rmdir(&self, path: &VirtualPath) -> Result<()>;
    async fn create_file(&self, path: &VirtualPath) -> Result<FileAttrInfo>;
    async fn unlink(&self, path: &VirtualPath, delete_remote: bool) -> Result<()>;
    async fn rename(&self, from: &VirtualPath, to: &VirtualPath) -> Result<()>;
    async fn copy(&self, from: &VirtualPath, to: &VirtualPath) -> Result<FileRecord>;
    async fn open_read(&self, path: &VirtualPath) -> Result<u64>;
    async fn open_write(&self, path: &VirtualPath, truncate: bool) -> Result<u64>;
    async fn read(&self, fh: u64, offset: u64, len: usize) -> Result<Vec<u8>>;
    async fn write(&self, fh: u64, offset: u64, data: &[u8]) -> Result<usize>;
    async fn truncate(&self, path: &VirtualPath, size: u64) -> Result<()>;
    async fn flush(&self, fh: u64) -> Result<()>;
    async fn release(&self, fh: u64) -> Result<()>;
    fn inode_for_path(&self, path: &VirtualPath) -> u64;
    fn path_for_inode(&self, inode: u64) -> Option<VirtualPath>;
    fn read_only(&self) -> bool;
}

struct OpenHandle {
    path: VirtualPath,
    file_record: Option<FileRecord>,
    writable: bool,
    staging_path: Option<PathBuf>,
    dirty: bool,
}

#[derive(Default)]
struct InodeTable {
    path_to_ino: HashMap<String, u64>,
    ino_to_path: HashMap<u64, VirtualPath>,
    next_ino: u64,
}

impl InodeTable {
    fn new() -> Self {
        let mut t = Self {
            path_to_ino: HashMap::new(),
            ino_to_path: HashMap::new(),
            next_ino: ROOT_INODE + 1,
        };
        t.path_to_ino.insert("/".to_string(), ROOT_INODE);
        t.ino_to_path.insert(ROOT_INODE, VirtualPath::root());
        t
    }

    fn get_or_insert(&mut self, path: &VirtualPath) -> u64 {
        if let Some(&ino) = self.path_to_ino.get(path.as_str()) {
            return ino;
        }
        let ino = self.next_ino;
        self.next_ino += 1;
        self.path_to_ino.insert(path.as_str().to_string(), ino);
        self.ino_to_path.insert(ino, path.clone());
        ino
    }

    fn remove(&mut self, path: &VirtualPath) {
        if let Some(ino) = self.path_to_ino.remove(path.as_str()) {
            self.ino_to_path.remove(&ino);
        }
    }

    fn rename(&mut self, from: &VirtualPath, to: &VirtualPath) {
        if let Some(ino) = self.path_to_ino.remove(from.as_str()) {
            if let Some(replaced_ino) = self.path_to_ino.insert(to.as_str().to_string(), ino)
                && replaced_ino != ino
            {
                self.ino_to_path.remove(&replaced_ino);
            }
            self.ino_to_path.insert(ino, to.clone());
        }
    }
}

pub struct Tele2DriveFs {
    db: Database,
    transport: Arc<dyn BlobTransport>,
    transfer: TransferEngine,
    cache: Arc<ChunkCache>,
    staging_dir: PathBuf,
    account_id: String,
    channel_db_id: String,
    channel_info: ChannelInfo,
    encrypt_default: bool,
    read_only: bool,
    inodes: RwLock<InodeTable>,
    handles: RwLock<HashMap<u64, OpenHandle>>,
    next_fh: AtomicU64,
}

impl Tele2DriveFs {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        db: Database,
        transport: Arc<dyn BlobTransport>,
        transfer: TransferEngine,
        cache: Arc<ChunkCache>,
        staging_dir: PathBuf,
        account_id: String,
        channel_db_id: String,
        channel_info: ChannelInfo,
        encrypt_default: bool,
        read_only: bool,
    ) -> Result<Self> {
        std::fs::create_dir_all(&staging_dir)?;
        Ok(Self {
            db,
            transport,
            transfer,
            cache,
            staging_dir,
            account_id,
            channel_db_id,
            channel_info,
            encrypt_default,
            read_only,
            inodes: RwLock::new(InodeTable::new()),
            handles: RwLock::new(HashMap::new()),
            next_fh: AtomicU64::new(1),
        })
    }

    fn ensure_writable(&self) -> Result<()> {
        if self.read_only {
            Err(Error::PermissionDenied(
                "filesystem is mounted read-only".into(),
            ))
        } else {
            Ok(())
        }
    }

    fn new_staging_path(&self, _fh: u64) -> PathBuf {
        self.staging_dir
            .join(format!("write-{}.stage", uuid::Uuid::new_v4()))
    }
}

#[async_trait]
impl VirtualFs for Tele2DriveFs {
    async fn getattr(&self, path: &VirtualPath) -> Result<FileAttrInfo> {
        let now = Utc::now();
        if path.is_root() {
            return Ok(FileAttrInfo {
                inode: ROOT_INODE,
                path: path.clone(),
                kind: EntryKind::Directory,
                size: 0,
                created_at: now,
                modified_at: now,
                accessed_at: now,
                is_encrypted: false,
            });
        }
        if let Some(folder) = self
            .db
            .get_folder_by_path(&self.channel_db_id, path.as_str())
            .await?
        {
            let ino = self.inodes.write().get_or_insert(path);
            return Ok(FileAttrInfo {
                inode: ino,
                path: path.clone(),
                kind: EntryKind::Directory,
                size: 0,
                created_at: folder.created_at,
                modified_at: folder.modified_at,
                accessed_at: folder.modified_at,
                is_encrypted: false,
            });
        }
        if let Some(file) = self
            .db
            .get_file_by_path(&self.channel_db_id, path.as_str())
            .await?
        {
            let ino = self.inodes.write().get_or_insert(path);
            return Ok(FileAttrInfo {
                inode: ino,
                path: path.clone(),
                kind: EntryKind::File,
                size: file.plain_size_bytes,
                created_at: file.created_at,
                modified_at: file.modified_at,
                accessed_at: file.accessed_at,
                is_encrypted: file.is_encrypted,
            });
        }
        Err(Error::NotFound(path.to_string()))
    }

    async fn readdir(&self, path: &VirtualPath) -> Result<Vec<DirEntryInfo>> {
        let entries = self.db.list_dir(&self.channel_db_id, path).await?;
        let mut table = self.inodes.write();
        for e in &entries {
            if let Ok(vp) = VirtualPath::parse(&e.virtual_path) {
                table.get_or_insert(&vp);
            }
        }
        Ok(entries)
    }

    async fn mkdir(&self, path: &VirtualPath) -> Result<FileAttrInfo> {
        self.ensure_writable()?;
        if path.is_root() {
            return Err(Error::AlreadyExists("/".into()));
        }
        if self
            .db
            .get_folder_by_path(&self.channel_db_id, path.as_str())
            .await?
            .is_some()
        {
            return Err(Error::AlreadyExists(path.to_string()));
        }
        let folder = self
            .db
            .ensure_folder(&self.channel_db_id, path)
            .await?
            .ok_or_else(|| Error::Internal("failed to create folder".into()))?;
        self.db.bump_local_revision(&self.channel_db_id).await?;
        let ino = self.inodes.write().get_or_insert(path);
        Ok(FileAttrInfo {
            inode: ino,
            path: path.clone(),
            kind: EntryKind::Directory,
            size: 0,
            created_at: folder.created_at,
            modified_at: folder.modified_at,
            accessed_at: folder.modified_at,
            is_encrypted: false,
        })
    }

    async fn rmdir(&self, path: &VirtualPath) -> Result<()> {
        self.ensure_writable()?;
        self.db.delete_folder(&self.channel_db_id, path).await?;
        self.inodes.write().remove(path);
        Ok(())
    }

    async fn create_file(&self, path: &VirtualPath) -> Result<FileAttrInfo> {
        self.ensure_writable()?;
        if self.encrypt_default && !self.transfer.is_cipher_unlocked() {
            return Err(Error::CryptoLocked);
        }
        let parent = path.parent().unwrap_or_else(VirtualPath::root);
        let folder = self.db.ensure_folder(&self.channel_db_id, &parent).await?;
        let name = path
            .file_name()
            .ok_or_else(|| Error::InvalidPath {
                path: path.to_string(),
                reason: "cannot create root file".into(),
            })?
            .to_string();
        let now = Utc::now();
        let rec = FileRecord {
            id: uuid::Uuid::new_v4().to_string(),
            channel_id: self.channel_db_id.clone(),
            folder_id: folder.map(|f| f.id),
            name,
            virtual_path: path.to_string(),
            size_bytes: 0,
            plain_size_bytes: 0,
            mime_type: "application/octet-stream".to_string(),
            sha256: tele2drive_core::hash::sha256_bytes(&[]),
            chunk_size: 16 * 1024 * 1024,
            chunk_count: 0,
            is_encrypted: self.encrypt_default,
            encryption_id: None,
            telegram_message_id: None,
            version: 1,
            is_deleted: false,
            imported: false,
            created_at: now,
            modified_at: now,
            accessed_at: now,
        };
        self.db.upsert_file(&rec).await?;
        self.db.bump_local_revision(&self.channel_db_id).await?;
        let ino = self.inodes.write().get_or_insert(path);
        Ok(FileAttrInfo {
            inode: ino,
            path: path.clone(),
            kind: EntryKind::File,
            size: 0,
            created_at: now,
            modified_at: now,
            accessed_at: now,
            is_encrypted: rec.is_encrypted,
        })
    }

    async fn unlink(&self, path: &VirtualPath, delete_remote: bool) -> Result<()> {
        self.ensure_writable()?;
        let file = self.db.soft_delete_file(&self.channel_db_id, path).await?;
        let chunks = self.db.list_chunks(&file.id).await?;
        for c in &chunks {
            self.cache.remove(&tele2drive_transfer::chunk_cache_key(
                &file.id,
                c.chunk_index,
            ));
        }
        if delete_remote {
            let mut to_delete = Vec::new();
            for c in &chunks {
                if !self
                    .db
                    .is_message_referenced_elsewhere(&file.id, c.telegram_message_id)
                    .await?
                {
                    to_delete.push(c.telegram_message_id);
                }
            }
            if !to_delete.is_empty() {
                let _ = self
                    .transport
                    .delete_messages(&self.channel_info, &to_delete)
                    .await;
            }
        }
        self.inodes.write().remove(path);
        Ok(())
    }

    async fn rename(&self, from: &VirtualPath, to: &VirtualPath) -> Result<()> {
        self.ensure_writable()?;
        self.db.rename_entry(&self.channel_db_id, from, to).await?;
        self.inodes.write().rename(from, to);
        Ok(())
    }

    async fn copy(&self, from: &VirtualPath, to: &VirtualPath) -> Result<FileRecord> {
        self.ensure_writable()?;
        self.db.copy_file(&self.channel_db_id, from, to).await
    }

    async fn open_read(&self, path: &VirtualPath) -> Result<u64> {
        let file = self
            .db
            .get_file_by_path(&self.channel_db_id, path.as_str())
            .await?
            .ok_or_else(|| Error::NotFound(path.to_string()))?;
        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        self.handles.write().insert(
            fh,
            OpenHandle {
                path: path.clone(),
                file_record: Some(file),
                writable: false,
                staging_path: None,
                dirty: false,
            },
        );
        Ok(fh)
    }

    async fn open_write(&self, path: &VirtualPath, truncate: bool) -> Result<u64> {
        self.ensure_writable()?;
        if truncate && self.encrypt_default && !self.transfer.is_cipher_unlocked() {
            return Err(Error::CryptoLocked);
        }
        let existing = self
            .db
            .get_file_by_path(&self.channel_db_id, path.as_str())
            .await?;
        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        let stage = self.new_staging_path(fh);

        if let Some(ref f) = existing
            && !truncate
            && f.plain_size_bytes > 0
        {
            self.transfer
                .download_file(
                    &self.account_id,
                    &self.channel_info,
                    f,
                    &stage,
                    CancellationToken::new(),
                )
                .await?;
        } else {
            File::create(&stage)?;
        }

        self.handles.write().insert(
            fh,
            OpenHandle {
                path: path.clone(),
                file_record: existing,
                writable: true,
                staging_path: Some(stage),
                dirty: truncate,
            },
        );
        Ok(fh)
    }

    async fn read(&self, fh: u64, offset: u64, len: usize) -> Result<Vec<u8>> {
        let (stage, file_rec) = {
            let guard = self.handles.read();
            let h = guard
                .get(&fh)
                .ok_or_else(|| Error::Filesystem(format!("invalid file handle {fh}")))?;
            (h.staging_path.clone(), h.file_record.clone())
        };

        if let Some(stage_path) = stage {
            let mut f = File::open(&stage_path)?;
            f.seek(SeekFrom::Start(offset))?;
            let mut buf = vec![0u8; len];
            let n = f.read(&mut buf)?;
            buf.truncate(n);
            return Ok(buf);
        }

        let file = file_rec.ok_or_else(|| Error::NotFound("file handle missing record".into()))?;
        self.transfer
            .read_range(
                &self.channel_info,
                &file,
                offset,
                len,
                &CancellationToken::new(),
            )
            .await
    }

    async fn write(&self, fh: u64, offset: u64, data: &[u8]) -> Result<usize> {
        let stage_path = {
            let mut guard = self.handles.write();
            let h = guard
                .get_mut(&fh)
                .ok_or_else(|| Error::Filesystem(format!("invalid file handle {fh}")))?;
            if !h.writable {
                return Err(Error::PermissionDenied(
                    "file handle opened read-only".into(),
                ));
            }
            h.dirty = true;
            h.staging_path
                .clone()
                .ok_or_else(|| Error::Internal("missing staging file".into()))?
        };

        let mut f = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&stage_path)?;
        f.seek(SeekFrom::Start(offset))?;
        f.write_all(data)?;
        Ok(data.len())
    }

    async fn truncate(&self, path: &VirtualPath, size: u64) -> Result<()> {
        self.ensure_writable()?;
        if size == 0
            && let Some(mut f) = self
                .db
                .get_file_by_path(&self.channel_db_id, path.as_str())
                .await?
        {
            f.size_bytes = 0;
            f.plain_size_bytes = 0;
            f.chunk_count = 0;
            f.sha256 = tele2drive_core::hash::sha256_bytes(&[]);
            f.modified_at = Utc::now();
            f.version += 1;
            self.db.upsert_file(&f).await?;
            return Ok(());
        }
        // For non-zero truncate, stage -> set_len -> re-upload
        let fh = self.open_write(path, false).await?;
        let stage = self
            .handles
            .read()
            .get(&fh)
            .and_then(|h| h.staging_path.clone());
        if let Some(p) = stage {
            let file = OpenOptions::new().write(true).open(p)?;
            file.set_len(size)?;
            if let Some(h) = self.handles.write().get_mut(&fh) {
                h.dirty = true;
            }
        }
        self.flush(fh).await?;
        self.release(fh).await
    }

    async fn flush(&self, fh: u64) -> Result<()> {
        let (path, stage, dirty, encrypt) = {
            let guard = self.handles.read();
            let Some(h) = guard.get(&fh) else {
                return Ok(());
            };
            let enc = h
                .file_record
                .as_ref()
                .map(|f| f.is_encrypted)
                .unwrap_or(self.encrypt_default);
            (h.path.clone(), h.staging_path.clone(), h.dirty, enc)
        };

        if !dirty {
            return Ok(());
        }
        let Some(stage_path) = stage else {
            return Ok(());
        };
        debug!(path = %path, "flushing staged write to Telegram");
        let rec = self
            .transfer
            .upload_file(
                &self.account_id,
                &self.channel_db_id,
                &self.channel_info,
                &stage_path,
                &path,
                encrypt,
                CancellationToken::new(),
            )
            .await
            .inspect_err(|e| {
                tracing::error!(
                    path = %path,
                    error = %e,
                    stage = %stage_path.display(),
                    "failed to upload staged file to Telegram"
                );
            })?;

        if let Some(h) = self.handles.write().get_mut(&fh) {
            h.file_record = Some(rec);
            h.dirty = false;
        }
        Ok(())
    }

    async fn release(&self, fh: u64) -> Result<()> {
        let handle = self.handles.write().remove(&fh);
        if let Some(h) = handle {
            if h.dirty
                && let Some(ref stage_path) = h.staging_path
            {
                let enc = h
                    .file_record
                    .as_ref()
                    .map(|f| f.is_encrypted)
                    .unwrap_or(self.encrypt_default);
                let _ = self
                    .transfer
                    .upload_file(
                        &self.account_id,
                        &self.channel_db_id,
                        &self.channel_info,
                        stage_path,
                        &h.path,
                        enc,
                        CancellationToken::new(),
                    )
                    .await
                    .inspect_err(|e| {
                        tracing::error!(
                            path = %h.path,
                            error = %e,
                            stage = %stage_path.display(),
                            "failed to upload staged file on release; staging file preserved"
                        );
                    })?;
            }
            if let Some(stage_path) = h.staging_path {
                let _ = std::fs::remove_file(stage_path);
            }
        }
        Ok(())
    }

    fn inode_for_path(&self, path: &VirtualPath) -> u64 {
        self.inodes.write().get_or_insert(path)
    }

    fn path_for_inode(&self, inode: u64) -> Option<VirtualPath> {
        self.inodes.read().ino_to_path.get(&inode).cloned()
    }

    fn read_only(&self) -> bool {
        self.read_only
    }
}
