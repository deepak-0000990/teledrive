use crate::error::Result;
use crate::models::{ChannelInfo, RemoteDocumentInfo, UploadedBlob};
use async_trait::async_trait;
use bytes::Bytes;
use zeroize::Zeroizing;

/// Abstraction over Telegram blob/message transport so transfer, sync, and fs layers
/// remain decoupled from `grammers` internals and cleanly testable.
#[async_trait]
pub trait BlobTransport: Send + Sync {
    async fn upload_bytes(
        &self,
        channel: &ChannelInfo,
        filename: &str,
        caption: &str,
        data: Bytes,
    ) -> Result<UploadedBlob>;

    async fn download_message_bytes(&self, channel: &ChannelInfo, message_id: i32)
    -> Result<Bytes>;

    /// Range read against a Telegram document message (offset & len in bytes).
    async fn download_message_range(
        &self,
        channel: &ChannelInfo,
        message_id: i32,
        offset: u64,
        len: u64,
    ) -> Result<Bytes>;

    async fn delete_messages(&self, channel: &ChannelInfo, message_ids: &[i32]) -> Result<()>;

    async fn edit_message_text(
        &self,
        channel: &ChannelInfo,
        message_id: i32,
        text: &str,
    ) -> Result<()>;

    async fn get_message_text(
        &self,
        channel: &ChannelInfo,
        message_id: i32,
    ) -> Result<Option<String>>;

    async fn list_documents(
        &self,
        channel: &ChannelInfo,
        limit: usize,
    ) -> Result<Vec<RemoteDocumentInfo>>;

    async fn verify_channel(&self, channel: &ChannelInfo) -> Result<bool>;
}

/// Platform-native credential store (Windows DPAPI, Linux Secret Service / libsecret).
pub trait CredentialStore: Send + Sync {
    fn set_secret(&self, key: &str, secret: &str) -> Result<()>;
    fn get_secret(&self, key: &str) -> Result<Option<Zeroizing<String>>>;
    fn delete_secret(&self, key: &str) -> Result<()>;
    fn backend_name(&self) -> &'static str;
}

/// Authenticated chunk encryption/decryption provider.
pub trait ChunkCipher: Send + Sync {
    fn is_unlocked(&self) -> bool;
    fn encryption_id(&self) -> Option<String>;
    fn encrypt_chunk(
        &self,
        file_id: &str,
        chunk_index: u32,
        plain_offset: u64,
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>)>; // (ciphertext_with_tag, nonce_12b)

    fn decrypt_chunk(
        &self,
        file_id: &str,
        chunk_index: u32,
        plain_offset: u64,
        plain_size: u64,
        nonce: &[u8],
        ciphertext_with_tag: &[u8],
    ) -> Result<Vec<u8>>;
}
