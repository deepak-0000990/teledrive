use bytes::Bytes;
use chrono::Utc;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, Ordering};
use tele2drive_cache::ChunkCache;
use tele2drive_core::config::TransferConfig;
use tele2drive_core::traits::BlobTransport;
use tele2drive_core::{
    Account, ChannelInfo, EntryKind, Error, RemoteDocumentInfo, Result, StorageChannel,
    UploadedBlob, VirtualPath,
};
use tele2drive_crypto::{CryptoContext, KdfParams, MasterKeyManager};
use tele2drive_fs::{Tele2DriveFs, VirtualFs};
use tele2drive_storage::Database;
use tele2drive_transfer::TransferEngine;

struct TestTransport {
    next_id: AtomicI32,
    blobs: Mutex<HashMap<i32, Bytes>>,
}

#[async_trait::async_trait]
impl BlobTransport for TestTransport {
    async fn upload_bytes(
        &self,
        ch: &ChannelInfo,
        _: &str,
        _: &str,
        data: Bytes,
    ) -> Result<UploadedBlob> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let size = data.len() as u64;
        self.blobs.lock().insert(id, data);
        Ok(UploadedBlob {
            telegram_channel_id: ch.telegram_channel_id,
            telegram_message_id: id,
            telegram_file_id: None,
            size,
        })
    }
    async fn download_message_bytes(&self, _: &ChannelInfo, id: i32) -> Result<Bytes> {
        self.blobs
            .lock()
            .get(&id)
            .cloned()
            .ok_or_else(|| Error::NotFound(format!("msg {id}")))
    }
    async fn download_message_range(
        &self,
        _: &ChannelInfo,
        id: i32,
        offset: u64,
        len: u64,
    ) -> Result<Bytes> {
        let b = self
            .blobs
            .lock()
            .get(&id)
            .cloned()
            .ok_or_else(|| Error::NotFound(format!("msg {id}")))?;
        let s = offset as usize;
        let e = (s + len as usize).min(b.len());
        Ok(b.slice(s..e))
    }
    async fn delete_messages(&self, _: &ChannelInfo, ids: &[i32]) -> Result<()> {
        let mut g = self.blobs.lock();
        for id in ids {
            g.remove(id);
        }
        Ok(())
    }
    async fn edit_message_text(&self, _: &ChannelInfo, _: i32, _: &str) -> Result<()> {
        Ok(())
    }
    async fn get_message_text(&self, _: &ChannelInfo, _: i32) -> Result<Option<String>> {
        Ok(None)
    }
    async fn list_documents(&self, _: &ChannelInfo, _: usize) -> Result<Vec<RemoteDocumentInfo>> {
        Ok(vec![])
    }
    async fn verify_channel(&self, _: &ChannelInfo) -> Result<bool> {
        Ok(true)
    }
}

#[tokio::test]
async fn vfs_full_posix_lifecycle_encrypted() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Database::open_in_memory().await.unwrap();
    let now = Utc::now();
    db.upsert_account(&Account {
        id: "acc".into(),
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
        id: "ch".into(),
        account_id: "acc".into(),
        telegram_channel_id: 12345,
        access_hash: 999,
        title: "Vault".into(),
        index_message_id: None,
        is_default: true,
        last_verified_at: None,
        created_at: now,
    })
    .await
    .unwrap();

    let (enc_meta, mk) = MasterKeyManager::initialize(
        "acc",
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
    let crypto = CryptoContext::new_locked();
    crypto.set_unlocked(enc_meta.id.clone(), mk);

    let cache =
        Arc::new(ChunkCache::open(tmp.path().join("cache"), 4 * 1024 * 1024, true).unwrap());
    let transport: Arc<dyn BlobTransport> = Arc::new(TestTransport {
        next_id: AtomicI32::new(1),
        blobs: Mutex::new(HashMap::new()),
    });
    let transfer = TransferEngine::new(
        db.clone(),
        transport.clone(),
        Arc::new(crypto),
        cache.clone(),
        TransferConfig {
            chunk_size_bytes: 256 * 1024,
            max_concurrent_uploads: 2,
            max_concurrent_downloads: 2,
            max_retries: 2,
            retry_base_delay_ms: 5,
            verify_checksums: true,
        },
        10,
    );
    let ch_info = ChannelInfo {
        telegram_channel_id: 12345,
        access_hash: 999,
        title: "Vault".into(),
        is_broadcast: true,
    };

    let fs = Tele2DriveFs::new(
        db,
        transport,
        transfer,
        cache,
        tmp.path().join("staging"),
        "acc".into(),
        "ch".into(),
        ch_info,
        true,
        false,
    )
    .unwrap();

    let dir = VirtualPath::parse("/projects").unwrap();
    fs.mkdir(&dir).await.unwrap();

    let file_p = VirtualPath::parse("/projects/notes.txt").unwrap();
    fs.create_file(&file_p).await.unwrap();
    let fh = fs.open_write(&file_p, true).await.unwrap();
    let content = b"Hello from Tele2Drive-RS encrypted VFS!";
    fs.write(fh, 0, content).await.unwrap();
    fs.flush(fh).await.unwrap();
    fs.release(fh).await.unwrap();

    let attr = fs.getattr(&file_p).await.unwrap();
    assert_eq!(attr.kind, EntryKind::File);
    assert_eq!(attr.size, content.len() as u64);
    assert!(attr.is_encrypted);

    let rfh = fs.open_read(&file_p).await.unwrap();
    let read_back = fs.read(rfh, 6, 10).await.unwrap();
    assert_eq!(&read_back, &content[6..16]);
    fs.release(rfh).await.unwrap();

    // Logical copy & rename
    let copied_p = VirtualPath::parse("/projects/notes-copy.txt").unwrap();
    fs.copy(&file_p, &copied_p).await.unwrap();
    let moved_p = VirtualPath::parse("/projects/notes-moved.txt").unwrap();
    fs.rename(&copied_p, &moved_p).await.unwrap();

    let entries = fs.readdir(&dir).await.unwrap();
    assert_eq!(entries.len(), 2);

    fs.unlink(&moved_p, false).await.unwrap();
    fs.unlink(&file_p, true).await.unwrap();
    fs.rmdir(&dir).await.unwrap();
    assert!(fs.readdir(&VirtualPath::root()).await.unwrap().is_empty());
}

#[tokio::test]
async fn vfs_refuses_create_when_encryption_locked() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Database::open_in_memory().await.unwrap();
    let now = Utc::now();
    db.upsert_account(&Account {
        id: "acc".into(),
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
        id: "ch".into(),
        account_id: "acc".into(),
        telegram_channel_id: 12345,
        access_hash: 999,
        title: "Vault".into(),
        index_message_id: None,
        is_default: true,
        last_verified_at: None,
        created_at: now,
    })
    .await
    .unwrap();

    let crypto = CryptoContext::new_locked();
    let cache =
        Arc::new(ChunkCache::open(tmp.path().join("cache"), 4 * 1024 * 1024, true).unwrap());
    let transport: Arc<dyn BlobTransport> = Arc::new(TestTransport {
        next_id: AtomicI32::new(1),
        blobs: Mutex::new(HashMap::new()),
    });
    let transfer = TransferEngine::new(
        db.clone(),
        transport.clone(),
        Arc::new(crypto),
        cache.clone(),
        TransferConfig {
            chunk_size_bytes: 256 * 1024,
            max_concurrent_uploads: 2,
            max_concurrent_downloads: 2,
            max_retries: 2,
            retry_base_delay_ms: 5,
            verify_checksums: true,
        },
        10,
    );
    let fs = Tele2DriveFs::new(
        db.clone(),
        transport,
        transfer,
        cache,
        tmp.path().join("staging"),
        "acc".into(),
        "ch".into(),
        ChannelInfo {
            telegram_channel_id: 12345,
            access_hash: 999,
            title: "Vault".into(),
            is_broadcast: true,
        },
        true,
        false,
    )
    .unwrap();

    let file_p = VirtualPath::parse("/secret.txt").unwrap();
    let err = fs.create_file(&file_p).await.unwrap_err();
    assert!(
        matches!(err, tele2drive_core::Error::CryptoLocked),
        "unexpected error: {err}"
    );
    assert!(
        db.get_file_by_path("ch", file_p.as_str())
            .await
            .unwrap()
            .is_none()
    );
    let open_err = fs.open_write(&file_p, true).await.unwrap_err();
    assert!(
        matches!(open_err, tele2drive_core::Error::CryptoLocked),
        "unexpected error: {open_err}"
    );
}
