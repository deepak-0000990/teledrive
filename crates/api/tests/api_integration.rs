use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use chrono::Utc;
use std::sync::Arc;
use tele2drive_api::{ApiState, build_router};
use tele2drive_core::config::TransferConfig;
use tele2drive_core::{
    ChannelInfo, DirEntryInfo, EntryKind, Error, FileRecord, RemoteDocumentInfo, Result,
    UploadedBlob, VirtualPath,
};
use tele2drive_fs::{FileAttrInfo, VirtualFs};
use tower::ServiceExt;
use zeroize::Zeroizing;

struct StubFs;

#[async_trait::async_trait]
impl VirtualFs for StubFs {
    async fn getattr(&self, path: &VirtualPath) -> Result<FileAttrInfo> {
        let now = Utc::now();
        Ok(FileAttrInfo {
            inode: 1,
            path: path.clone(),
            kind: EntryKind::Directory,
            size: 0,
            created_at: now,
            modified_at: now,
            accessed_at: now,
            is_encrypted: false,
        })
    }
    async fn readdir(&self, _: &VirtualPath) -> Result<Vec<DirEntryInfo>> {
        Ok(vec![])
    }
    async fn mkdir(&self, path: &VirtualPath) -> Result<FileAttrInfo> {
        self.getattr(path).await
    }
    async fn rmdir(&self, _: &VirtualPath) -> Result<()> {
        Ok(())
    }
    async fn create_file(&self, path: &VirtualPath) -> Result<FileAttrInfo> {
        self.getattr(path).await
    }
    async fn unlink(&self, _: &VirtualPath, _: bool) -> Result<()> {
        Ok(())
    }
    async fn rename(&self, _: &VirtualPath, _: &VirtualPath) -> Result<()> {
        Ok(())
    }
    async fn copy(&self, _: &VirtualPath, _: &VirtualPath) -> Result<FileRecord> {
        Err(Error::Unsupported("stub".into()))
    }
    async fn open_read(&self, _: &VirtualPath) -> Result<u64> {
        Ok(1)
    }
    async fn open_write(&self, _: &VirtualPath, _: bool) -> Result<u64> {
        Ok(1)
    }
    async fn read(&self, _: u64, _: u64, _: usize) -> Result<Vec<u8>> {
        Ok(vec![])
    }
    async fn write(&self, _: u64, _: u64, data: &[u8]) -> Result<usize> {
        Ok(data.len())
    }
    async fn truncate(&self, _: &VirtualPath, _: u64) -> Result<()> {
        Ok(())
    }
    async fn flush(&self, _: u64) -> Result<()> {
        Ok(())
    }
    async fn release(&self, _: u64) -> Result<()> {
        Ok(())
    }
    fn inode_for_path(&self, _: &VirtualPath) -> u64 {
        1
    }
    fn path_for_inode(&self, _: u64) -> Option<VirtualPath> {
        Some(VirtualPath::root())
    }
    fn read_only(&self) -> bool {
        false
    }
}

#[tokio::test]
async fn rejects_unauthenticated_and_traversal_requests() {
    let _ = (
        TransferConfig {
            chunk_size_bytes: 256 * 1024,
            max_concurrent_uploads: 1,
            max_concurrent_downloads: 1,
            max_retries: 0,
            retry_base_delay_ms: 0,
            verify_checksums: false,
        },
        ChannelInfo {
            telegram_channel_id: 0,
            access_hash: 0,
            title: String::new(),
            is_broadcast: true,
        },
        RemoteDocumentInfo {
            message_id: 0,
            file_name: String::new(),
            size_bytes: 0,
            mime_type: String::new(),
            caption: String::new(),
            date: Utc::now(),
        },
        UploadedBlob {
            telegram_channel_id: 0,
            telegram_message_id: 0,
            telegram_file_id: None,
            size: 0,
        },
    );

    let state = ApiState::new(Arc::new(StubFs), Zeroizing::new("secret-token-123".into()));
    let app = build_router(state);

    // Health endpoint is public
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Unauthenticated API call is rejected
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/list?path=/")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Authenticated valid call succeeds
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/list?path=/")
                .header(header::AUTHORIZATION, "Bearer secret-token-123")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Authenticated traversal attempt is rejected
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/list?path=/../../etc/passwd")
                .header(header::AUTHORIZATION, "Bearer secret-token-123")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}
