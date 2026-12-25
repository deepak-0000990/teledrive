use crate::db::Database;
use chrono::{DateTime, Utc};
use sqlx::Row;
use tele2drive_core::{
    Account, ChunkStatus, DirEntryInfo, EncryptionMetadata, EntryKind, Error, FileChunkRecord,
    FileRecord, FolderRecord, IndexSnapshot, Result, StorageChannel, SyncStateRecord,
    TransferDirection, TransferRecord, TransferStatus, VirtualPath,
};
use uuid::Uuid;

fn parse_dt(s: String) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(&s)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

fn parse_opt_dt(s: Option<String>) -> Option<DateTime<Utc>> {
    s.map(parse_dt)
}

fn map_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

impl Database {
    // ------------------------------------------------------------------
    // Accounts
    // ------------------------------------------------------------------
    pub async fn upsert_account(&self, acc: &Account) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO accounts (
                id, telegram_user_id, phone_masked, username, display_name,
                api_id, session_ref, active, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                telegram_user_id = excluded.telegram_user_id,
                phone_masked = excluded.phone_masked,
                username = excluded.username,
                display_name = excluded.display_name,
                api_id = excluded.api_id,
                session_ref = excluded.session_ref,
                active = excluded.active,
                updated_at = excluded.updated_at
            "#,
        )
        .bind(&acc.id)
        .bind(acc.telegram_user_id)
        .bind(&acc.phone_masked)
        .bind(&acc.username)
        .bind(&acc.display_name)
        .bind(acc.api_id)
        .bind(&acc.session_ref)
        .bind(acc.active as i32)
        .bind(acc.created_at.to_rfc3339())
        .bind(acc.updated_at.to_rfc3339())
        .execute(self.pool())
        .await
        .map_err(map_err)?;
        Ok(())
    }

    pub async fn get_active_account(&self) -> Result<Option<Account>> {
        let row =
            sqlx::query("SELECT * FROM accounts WHERE active = 1 ORDER BY updated_at DESC LIMIT 1")
                .fetch_optional(self.pool())
                .await
                .map_err(map_err)?;

        Ok(row.map(|r| Account {
            id: r.get("id"),
            telegram_user_id: r.get("telegram_user_id"),
            phone_masked: r.get("phone_masked"),
            username: r.get("username"),
            display_name: r.get("display_name"),
            api_id: r.get("api_id"),
            session_ref: r.get("session_ref"),
            active: r.get::<i32, _>("active") != 0,
            created_at: parse_dt(r.get("created_at")),
            updated_at: parse_dt(r.get("updated_at")),
        }))
    }

    pub async fn deactivate_account(&self, account_id: &str) -> Result<()> {
        sqlx::query("UPDATE accounts SET active = 0, updated_at = ? WHERE id = ?")
            .bind(Utc::now().to_rfc3339())
            .bind(account_id)
            .execute(self.pool())
            .await
            .map_err(map_err)?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // Storage channels
    // ------------------------------------------------------------------
    pub async fn upsert_channel(&self, ch: &StorageChannel) -> Result<()> {
        if ch.is_default {
            sqlx::query("UPDATE storage_channels SET is_default = 0 WHERE account_id = ?")
                .bind(&ch.account_id)
                .execute(self.pool())
                .await
                .map_err(map_err)?;
        }
        sqlx::query(
            r#"
            INSERT INTO storage_channels (
                id, account_id, telegram_channel_id, access_hash, title,
                index_message_id, is_default, last_verified_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(account_id, telegram_channel_id) DO UPDATE SET
                access_hash = excluded.access_hash,
                title = excluded.title,
                index_message_id = COALESCE(excluded.index_message_id, storage_channels.index_message_id),
                is_default = excluded.is_default,
                last_verified_at = excluded.last_verified_at
            "#,
        )
        .bind(&ch.id)
        .bind(&ch.account_id)
        .bind(ch.telegram_channel_id)
        .bind(ch.access_hash)
        .bind(&ch.title)
        .bind(ch.index_message_id)
        .bind(ch.is_default as i32)
        .bind(ch.last_verified_at.map(|d| d.to_rfc3339()))
        .bind(ch.created_at.to_rfc3339())
        .execute(self.pool())
        .await
        .map_err(map_err)?;
        Ok(())
    }

    pub async fn get_default_channel(&self, account_id: &str) -> Result<Option<StorageChannel>> {
        let row = sqlx::query(
            "SELECT * FROM storage_channels WHERE account_id = ? ORDER BY is_default DESC, created_at DESC LIMIT 1",
        )
        .bind(account_id)
        .fetch_optional(self.pool())
        .await
        .map_err(map_err)?;
        Ok(row.map(row_to_channel))
    }

    pub async fn list_channels(&self, account_id: &str) -> Result<Vec<StorageChannel>> {
        let rows = sqlx::query(
            "SELECT * FROM storage_channels WHERE account_id = ? ORDER BY is_default DESC, title ASC",
        )
        .bind(account_id)
        .fetch_all(self.pool())
        .await
        .map_err(map_err)?;
        Ok(rows.into_iter().map(row_to_channel).collect())
    }

    pub async fn set_channel_index_message(&self, channel_id: &str, msg_id: i32) -> Result<()> {
        sqlx::query("UPDATE storage_channels SET index_message_id = ? WHERE id = ?")
            .bind(msg_id)
            .bind(channel_id)
            .execute(self.pool())
            .await
            .map_err(map_err)?;
        Ok(())
    }

    pub async fn mark_channel_verified(&self, channel_id: &str) -> Result<()> {
        sqlx::query("UPDATE storage_channels SET last_verified_at = ? WHERE id = ?")
            .bind(Utc::now().to_rfc3339())
            .bind(channel_id)
            .execute(self.pool())
            .await
            .map_err(map_err)?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // Folders
    // ------------------------------------------------------------------
    pub async fn ensure_folder(
        &self,
        channel_id: &str,
        path: &VirtualPath,
    ) -> Result<Option<FolderRecord>> {
        if path.is_root() {
            return Ok(None);
        }
        let mut current = VirtualPath::root();
        let mut parent_id: Option<String> = None;
        let mut last: Option<FolderRecord> = None;

        for seg in path.segments() {
            current = current.join(seg)?;
            if let Some(existing) = self
                .get_folder_by_path(channel_id, current.as_str())
                .await?
            {
                parent_id = Some(existing.id.clone());
                last = Some(existing);
            } else {
                let now = Utc::now();
                let folder = FolderRecord {
                    id: Uuid::new_v4().to_string(),
                    channel_id: channel_id.to_string(),
                    parent_id: parent_id.clone(),
                    name: seg.to_string(),
                    virtual_path: current.as_str().to_string(),
                    version: 1,
                    is_deleted: false,
                    created_at: now,
                    modified_at: now,
                };
                self.upsert_folder(&folder).await?;
                parent_id = Some(folder.id.clone());
                last = Some(folder);
            }
        }
        Ok(last)
    }

    pub async fn upsert_folder(&self, f: &FolderRecord) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO folders (
                id, channel_id, parent_id, name, virtual_path, version,
                is_deleted, created_at, modified_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(channel_id, virtual_path) DO UPDATE SET
                parent_id = excluded.parent_id,
                name = excluded.name,
                version = excluded.version,
                is_deleted = excluded.is_deleted,
                modified_at = excluded.modified_at
            "#,
        )
        .bind(&f.id)
        .bind(&f.channel_id)
        .bind(&f.parent_id)
        .bind(&f.name)
        .bind(&f.virtual_path)
        .bind(f.version)
        .bind(f.is_deleted as i32)
        .bind(f.created_at.to_rfc3339())
        .bind(f.modified_at.to_rfc3339())
        .execute(self.pool())
        .await
        .map_err(map_err)?;
        Ok(())
    }

    pub async fn get_folder_by_path(
        &self,
        channel_id: &str,
        virtual_path: &str,
    ) -> Result<Option<FolderRecord>> {
        let row = sqlx::query(
            "SELECT * FROM folders WHERE channel_id = ? AND virtual_path = ? AND is_deleted = 0",
        )
        .bind(channel_id)
        .bind(virtual_path)
        .fetch_optional(self.pool())
        .await
        .map_err(map_err)?;
        Ok(row.map(row_to_folder))
    }

    pub async fn delete_folder(&self, channel_id: &str, path: &VirtualPath) -> Result<()> {
        let folder = self
            .get_folder_by_path(channel_id, path.as_str())
            .await?
            .ok_or_else(|| Error::NotFound(path.to_string()))?;
        let children = self.list_dir(channel_id, path).await?;
        if !children.is_empty() {
            return Err(Error::DirectoryNotEmpty(path.to_string()));
        }
        sqlx::query("UPDATE folders SET is_deleted = 1, version = version + 1, modified_at = ? WHERE id = ?")
            .bind(Utc::now().to_rfc3339())
            .bind(&folder.id)
            .execute(self.pool())
            .await
            .map_err(map_err)?;
        self.bump_local_revision(channel_id).await?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // Files & Chunks
    // ------------------------------------------------------------------
    pub async fn upsert_file(&self, f: &FileRecord) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO files (
                id, channel_id, folder_id, name, virtual_path, size_bytes,
                plain_size_bytes, mime_type, sha256, chunk_size, chunk_count,
                is_encrypted, encryption_id, telegram_message_id, version,
                is_deleted, imported, created_at, modified_at, accessed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(channel_id, virtual_path) DO UPDATE SET
                id = excluded.id,
                folder_id = excluded.folder_id,
                name = excluded.name,
                size_bytes = excluded.size_bytes,
                plain_size_bytes = excluded.plain_size_bytes,
                mime_type = excluded.mime_type,
                sha256 = excluded.sha256,
                chunk_size = excluded.chunk_size,
                chunk_count = excluded.chunk_count,
                is_encrypted = excluded.is_encrypted,
                encryption_id = excluded.encryption_id,
                telegram_message_id = excluded.telegram_message_id,
                version = excluded.version,
                is_deleted = excluded.is_deleted,
                imported = excluded.imported,
                modified_at = excluded.modified_at,
                accessed_at = excluded.accessed_at
            "#,
        )
        .bind(&f.id)
        .bind(&f.channel_id)
        .bind(&f.folder_id)
        .bind(&f.name)
        .bind(&f.virtual_path)
        .bind(f.size_bytes as i64)
        .bind(f.plain_size_bytes as i64)
        .bind(&f.mime_type)
        .bind(&f.sha256)
        .bind(f.chunk_size as i64)
        .bind(f.chunk_count as i64)
        .bind(f.is_encrypted as i32)
        .bind(&f.encryption_id)
        .bind(f.telegram_message_id)
        .bind(f.version)
        .bind(f.is_deleted as i32)
        .bind(f.imported as i32)
        .bind(f.created_at.to_rfc3339())
        .bind(f.modified_at.to_rfc3339())
        .bind(f.accessed_at.to_rfc3339())
        .execute(self.pool())
        .await
        .map_err(map_err)?;
        Ok(())
    }

    pub async fn get_file_by_path(
        &self,
        channel_id: &str,
        virtual_path: &str,
    ) -> Result<Option<FileRecord>> {
        let row = sqlx::query(
            "SELECT * FROM files WHERE channel_id = ? AND virtual_path = ? AND is_deleted = 0",
        )
        .bind(channel_id)
        .bind(virtual_path)
        .fetch_optional(self.pool())
        .await
        .map_err(map_err)?;
        Ok(row.map(row_to_file))
    }

    pub async fn get_file_by_id(&self, file_id: &str) -> Result<Option<FileRecord>> {
        let row = sqlx::query("SELECT * FROM files WHERE id = ?")
            .bind(file_id)
            .fetch_optional(self.pool())
            .await
            .map_err(map_err)?;
        Ok(row.map(row_to_file))
    }

    pub async fn soft_delete_file(
        &self,
        channel_id: &str,
        path: &VirtualPath,
    ) -> Result<FileRecord> {
        let file = self
            .get_file_by_path(channel_id, path.as_str())
            .await?
            .ok_or_else(|| Error::NotFound(path.to_string()))?;
        sqlx::query(
            "UPDATE files SET is_deleted = 1, version = version + 1, modified_at = ? WHERE id = ?",
        )
        .bind(Utc::now().to_rfc3339())
        .bind(&file.id)
        .execute(self.pool())
        .await
        .map_err(map_err)?;
        self.bump_local_revision(channel_id).await?;
        Ok(file)
    }

    pub async fn rename_entry(
        &self,
        channel_id: &str,
        from: &VirtualPath,
        to: &VirtualPath,
    ) -> Result<()> {
        if from == to {
            return Ok(());
        }
        let parent = to.parent().unwrap_or_else(VirtualPath::root);
        let new_folder = self.ensure_folder(channel_id, &parent).await?;
        let new_folder_id = new_folder.map(|f| f.id);
        let new_name = to
            .file_name()
            .ok_or_else(|| Error::InvalidPath {
                path: to.to_string(),
                reason: "target cannot be root".into(),
            })?
            .to_string();

        if let Some(file) = self.get_file_by_path(channel_id, from.as_str()).await? {
            if self
                .get_folder_by_path(channel_id, to.as_str())
                .await?
                .is_some()
            {
                return Err(Error::IsADirectory(to.to_string()));
            }
            let mut tx = self.pool().begin().await.map_err(map_err)?;
            // Atomically replace any existing target file (active or soft-deleted) per POSIX rename(2).
            sqlx::query("DELETE FROM files WHERE channel_id = ? AND virtual_path = ? AND id != ?")
                .bind(channel_id)
                .bind(to.as_str())
                .bind(&file.id)
                .execute(&mut *tx)
                .await
                .map_err(map_err)?;
            sqlx::query(
                "UPDATE files SET folder_id = ?, name = ?, virtual_path = ?, version = version + 1, modified_at = ? WHERE id = ?",
            )
            .bind(&new_folder_id)
            .bind(&new_name)
            .bind(to.as_str())
            .bind(Utc::now().to_rfc3339())
            .bind(&file.id)
            .execute(&mut *tx)
            .await
            .map_err(map_err)?;
            tx.commit().await.map_err(map_err)?;
            self.bump_local_revision(channel_id).await?;
            return Ok(());
        }

        if let Some(folder) = self.get_folder_by_path(channel_id, from.as_str()).await? {
            let old_prefix = format!("{}/", from.as_str());
            let new_prefix = format!("{}/", to.as_str());
            let now = Utc::now().to_rfc3339();
            let mut tx = self.pool().begin().await.map_err(map_err)?;

            sqlx::query(
                "DELETE FROM folders WHERE channel_id = ? AND virtual_path = ? AND is_deleted = 1",
            )
            .bind(channel_id)
            .bind(to.as_str())
            .execute(&mut *tx)
            .await
            .map_err(map_err)?;

            sqlx::query(
                "UPDATE folders SET parent_id = ?, name = ?, virtual_path = ?, version = version + 1, modified_at = ? WHERE id = ?",
            )
            .bind(&new_folder_id)
            .bind(&new_name)
            .bind(to.as_str())
            .bind(&now)
            .bind(&folder.id)
            .execute(&mut *tx)
            .await
            .map_err(map_err)?;

            // Rewrite descendant folder and file paths
            let like_pattern = format!("{old_prefix}%");
            let sub_folders = sqlx::query(
                "SELECT id, virtual_path FROM folders WHERE channel_id = ? AND virtual_path LIKE ?",
            )
            .bind(channel_id)
            .bind(&like_pattern)
            .fetch_all(&mut *tx)
            .await
            .map_err(map_err)?;
            for sf in sub_folders {
                let id: String = sf.get("id");
                let vp: String = sf.get("virtual_path");
                let updated = vp.replacen(&old_prefix, &new_prefix, 1);
                sqlx::query("UPDATE folders SET virtual_path = ?, version = version + 1, modified_at = ? WHERE id = ?")
                    .bind(&updated)
                    .bind(&now)
                    .bind(&id)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_err)?;
            }

            let sub_files = sqlx::query(
                "SELECT id, virtual_path FROM files WHERE channel_id = ? AND virtual_path LIKE ?",
            )
            .bind(channel_id)
            .bind(&like_pattern)
            .fetch_all(&mut *tx)
            .await
            .map_err(map_err)?;
            for sf in sub_files {
                let id: String = sf.get("id");
                let vp: String = sf.get("virtual_path");
                let updated = vp.replacen(&old_prefix, &new_prefix, 1);
                sqlx::query("UPDATE files SET virtual_path = ?, version = version + 1, modified_at = ? WHERE id = ?")
                    .bind(&updated)
                    .bind(&now)
                    .bind(&id)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_err)?;
            }

            tx.commit().await.map_err(map_err)?;
            self.bump_local_revision(channel_id).await?;
            return Ok(());
        }

        Err(Error::NotFound(from.to_string()))
    }

    /// Logical copy: duplicates metadata & chunk references (copy-on-write, zero redundant upload).
    pub async fn copy_file(
        &self,
        channel_id: &str,
        from: &VirtualPath,
        to: &VirtualPath,
    ) -> Result<FileRecord> {
        let src = self
            .get_file_by_path(channel_id, from.as_str())
            .await?
            .ok_or_else(|| Error::NotFound(from.to_string()))?;
        let chunks = self.list_chunks(&src.id).await?;
        let parent = to.parent().unwrap_or_else(VirtualPath::root);
        let folder = self.ensure_folder(channel_id, &parent).await?;
        let now = Utc::now();
        let new_file_id = Uuid::new_v4().to_string();

        let copied = FileRecord {
            id: new_file_id.clone(),
            folder_id: folder.map(|f| f.id),
            name: to.file_name().unwrap_or(&src.name).to_string(),
            virtual_path: to.as_str().to_string(),
            version: 1,
            created_at: now,
            modified_at: now,
            accessed_at: now,
            ..src
        };

        self.upsert_file(&copied).await?;
        for mut c in chunks {
            c.id = Uuid::new_v4().to_string();
            c.file_id = new_file_id.clone();
            c.created_at = now;
            self.upsert_chunk(&c).await?;
        }
        self.bump_local_revision(channel_id).await?;
        Ok(copied)
    }

    pub async fn list_dir(
        &self,
        channel_id: &str,
        path: &VirtualPath,
    ) -> Result<Vec<DirEntryInfo>> {
        let folder_id = if path.is_root() {
            None
        } else {
            let f = self
                .get_folder_by_path(channel_id, path.as_str())
                .await?
                .ok_or_else(|| Error::NotFound(path.to_string()))?;
            Some(f.id)
        };

        let folders = match &folder_id {
            None => sqlx::query(
                "SELECT * FROM folders WHERE channel_id = ? AND parent_id IS NULL AND is_deleted = 0 ORDER BY name ASC",
            )
            .bind(channel_id)
            .fetch_all(self.pool())
            .await
            .map_err(map_err)?,
            Some(fid) => sqlx::query(
                "SELECT * FROM folders WHERE channel_id = ? AND parent_id = ? AND is_deleted = 0 ORDER BY name ASC",
            )
            .bind(channel_id)
            .bind(fid)
            .fetch_all(self.pool())
            .await
            .map_err(map_err)?,
        };

        let files = match &folder_id {
            None => sqlx::query(
                "SELECT * FROM files WHERE channel_id = ? AND folder_id IS NULL AND is_deleted = 0 ORDER BY name ASC",
            )
            .bind(channel_id)
            .fetch_all(self.pool())
            .await
            .map_err(map_err)?,
            Some(fid) => sqlx::query(
                "SELECT * FROM files WHERE channel_id = ? AND folder_id = ? AND is_deleted = 0 ORDER BY name ASC",
            )
            .bind(channel_id)
            .bind(fid)
            .fetch_all(self.pool())
            .await
            .map_err(map_err)?,
        };

        let mut out = Vec::with_capacity(folders.len() + files.len());
        for r in folders {
            let f = row_to_folder(r);
            out.push(DirEntryInfo {
                id: f.id,
                name: f.name,
                virtual_path: f.virtual_path,
                kind: EntryKind::Directory,
                size: 0,
                is_encrypted: false,
                created_at: f.created_at,
                modified_at: f.modified_at,
            });
        }
        for r in files {
            let f = row_to_file(r);
            out.push(DirEntryInfo {
                id: f.id,
                name: f.name,
                virtual_path: f.virtual_path,
                kind: EntryKind::File,
                size: f.plain_size_bytes,
                is_encrypted: f.is_encrypted,
                created_at: f.created_at,
                modified_at: f.modified_at,
            });
        }
        Ok(out)
    }

    pub async fn upsert_chunk(&self, c: &FileChunkRecord) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO file_chunks (
                id, file_id, chunk_index, plain_offset, plain_size, cipher_size,
                telegram_channel_id, telegram_message_id, telegram_file_id,
                sha256_plain, sha256_cipher, nonce, status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(file_id, chunk_index) DO UPDATE SET
                plain_offset = excluded.plain_offset,
                plain_size = excluded.plain_size,
                cipher_size = excluded.cipher_size,
                telegram_channel_id = excluded.telegram_channel_id,
                telegram_message_id = excluded.telegram_message_id,
                telegram_file_id = excluded.telegram_file_id,
                sha256_plain = excluded.sha256_plain,
                sha256_cipher = excluded.sha256_cipher,
                nonce = excluded.nonce,
                status = excluded.status
            "#,
        )
        .bind(&c.id)
        .bind(&c.file_id)
        .bind(c.chunk_index as i64)
        .bind(c.plain_offset as i64)
        .bind(c.plain_size as i64)
        .bind(c.cipher_size as i64)
        .bind(c.telegram_channel_id)
        .bind(c.telegram_message_id)
        .bind(&c.telegram_file_id)
        .bind(&c.sha256_plain)
        .bind(&c.sha256_cipher)
        .bind(&c.nonce)
        .bind(c.status.as_str())
        .bind(c.created_at.to_rfc3339())
        .execute(self.pool())
        .await
        .map_err(map_err)?;
        Ok(())
    }

    pub async fn list_chunks(&self, file_id: &str) -> Result<Vec<FileChunkRecord>> {
        let rows =
            sqlx::query("SELECT * FROM file_chunks WHERE file_id = ? ORDER BY chunk_index ASC")
                .bind(file_id)
                .fetch_all(self.pool())
                .await
                .map_err(map_err)?;
        Ok(rows.into_iter().map(row_to_chunk).collect())
    }

    /// Check if any other non-deleted file shares the same Telegram message ID (due to logical copy).
    pub async fn is_message_referenced_elsewhere(
        &self,
        exclude_file_id: &str,
        message_id: i32,
    ) -> Result<bool> {
        let row = sqlx::query(
            r#"
            SELECT COUNT(*) as cnt FROM file_chunks fc
            JOIN files f ON f.id = fc.file_id
            WHERE f.is_deleted = 0 AND f.id != ? AND fc.telegram_message_id = ?
            "#,
        )
        .bind(exclude_file_id)
        .bind(message_id)
        .fetch_one(self.pool())
        .await
        .map_err(map_err)?;
        Ok(row.get::<i64, _>("cnt") > 0)
    }

    // ------------------------------------------------------------------
    // Transfers
    // ------------------------------------------------------------------
    pub async fn upsert_transfer(&self, t: &TransferRecord) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO transfers (
                id, account_id, file_id, direction, local_path, remote_path,
                total_bytes, transferred_bytes, total_chunks, completed_chunks,
                status, error_message, attempt_count, created_at, updated_at, completed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                file_id = excluded.file_id,
                transferred_bytes = excluded.transferred_bytes,
                completed_chunks = excluded.completed_chunks,
                status = excluded.status,
                error_message = excluded.error_message,
                attempt_count = excluded.attempt_count,
                updated_at = excluded.updated_at,
                completed_at = excluded.completed_at
            "#,
        )
        .bind(&t.id)
        .bind(&t.account_id)
        .bind(&t.file_id)
        .bind(t.direction.as_str())
        .bind(&t.local_path)
        .bind(&t.remote_path)
        .bind(t.total_bytes as i64)
        .bind(t.transferred_bytes as i64)
        .bind(t.total_chunks as i64)
        .bind(t.completed_chunks as i64)
        .bind(t.status.as_str())
        .bind(&t.error_message)
        .bind(t.attempt_count as i64)
        .bind(t.created_at.to_rfc3339())
        .bind(t.updated_at.to_rfc3339())
        .bind(t.completed_at.map(|d| d.to_rfc3339()))
        .execute(self.pool())
        .await
        .map_err(map_err)?;
        Ok(())
    }

    pub async fn list_transfers(&self, limit: i64) -> Result<Vec<TransferRecord>> {
        let rows = sqlx::query("SELECT * FROM transfers ORDER BY updated_at DESC LIMIT ?")
            .bind(limit)
            .fetch_all(self.pool())
            .await
            .map_err(map_err)?;
        Ok(rows.into_iter().map(row_to_transfer).collect())
    }

    pub async fn list_resumable_transfers(&self) -> Result<Vec<TransferRecord>> {
        let rows = sqlx::query(
            "SELECT * FROM transfers WHERE status IN ('pending', 'running', 'paused', 'failed') ORDER BY updated_at ASC",
        )
        .fetch_all(self.pool())
        .await
        .map_err(map_err)?;
        Ok(rows.into_iter().map(row_to_transfer).collect())
    }

    // ------------------------------------------------------------------
    // Encryption metadata
    // ------------------------------------------------------------------
    pub async fn upsert_encryption_metadata(&self, m: &EncryptionMetadata) -> Result<()> {
        if m.active {
            sqlx::query("UPDATE encryption_metadata SET active = 0 WHERE account_id = ?")
                .bind(&m.account_id)
                .execute(self.pool())
                .await
                .map_err(map_err)?;
        }
        sqlx::query(
            r#"
            INSERT INTO encryption_metadata (
                id, account_id, label, kdf_algorithm, kdf_memory_kib,
                kdf_iterations, kdf_parallelism, kdf_salt, cipher,
                key_check_nonce, key_check_ciphertext,
                wrapped_master_key_nonce, wrapped_master_key,
                recovery_hint, created_at, active
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                kdf_memory_kib = excluded.kdf_memory_kib,
                kdf_iterations = excluded.kdf_iterations,
                kdf_parallelism = excluded.kdf_parallelism,
                kdf_salt = excluded.kdf_salt,
                key_check_nonce = excluded.key_check_nonce,
                key_check_ciphertext = excluded.key_check_ciphertext,
                wrapped_master_key_nonce = excluded.wrapped_master_key_nonce,
                wrapped_master_key = excluded.wrapped_master_key,
                recovery_hint = excluded.recovery_hint,
                active = excluded.active
            "#,
        )
        .bind(&m.id)
        .bind(&m.account_id)
        .bind(&m.label)
        .bind(&m.kdf_algorithm)
        .bind(m.kdf_memory_kib as i64)
        .bind(m.kdf_iterations as i64)
        .bind(m.kdf_parallelism as i64)
        .bind(&m.kdf_salt)
        .bind(&m.cipher)
        .bind(&m.key_check_nonce)
        .bind(&m.key_check_ciphertext)
        .bind(&m.wrapped_master_key_nonce)
        .bind(&m.wrapped_master_key)
        .bind(&m.recovery_hint)
        .bind(m.created_at.to_rfc3339())
        .bind(m.active as i32)
        .execute(self.pool())
        .await
        .map_err(map_err)?;
        Ok(())
    }

    pub async fn get_active_encryption_metadata(
        &self,
        account_id: &str,
    ) -> Result<Option<EncryptionMetadata>> {
        let row = sqlx::query(
            "SELECT * FROM encryption_metadata WHERE account_id = ? AND active = 1 LIMIT 1",
        )
        .bind(account_id)
        .fetch_optional(self.pool())
        .await
        .map_err(map_err)?;
        Ok(row.map(row_to_encryption))
    }

    pub async fn list_encryption_metadata(
        &self,
        account_id: &str,
    ) -> Result<Vec<EncryptionMetadata>> {
        let rows = sqlx::query(
            "SELECT * FROM encryption_metadata WHERE account_id = ? ORDER BY created_at DESC",
        )
        .bind(account_id)
        .fetch_all(self.pool())
        .await
        .map_err(map_err)?;
        Ok(rows.into_iter().map(row_to_encryption).collect())
    }

    // ------------------------------------------------------------------
    // Sync state & settings
    // ------------------------------------------------------------------
    pub async fn get_or_create_sync_state(
        &self,
        channel_id: &str,
        device_id: &str,
    ) -> Result<SyncStateRecord> {
        if let Some(row) = sqlx::query("SELECT * FROM sync_state WHERE channel_id = ?")
            .bind(channel_id)
            .fetch_optional(self.pool())
            .await
            .map_err(map_err)?
        {
            return Ok(SyncStateRecord {
                id: row.get("id"),
                channel_id: row.get("channel_id"),
                local_revision: row.get("local_revision"),
                remote_revision: row.get("remote_revision"),
                remote_index_message_id: row.get("remote_index_message_id"),
                last_snapshot_sha256: row.get("last_snapshot_sha256"),
                device_id: row.get("device_id"),
                last_synced_at: parse_opt_dt(row.get("last_synced_at")),
                pending_conflicts_json: row.get("pending_conflicts_json"),
                status: row.get("status"),
            });
        }
        let rec = SyncStateRecord {
            id: Uuid::new_v4().to_string(),
            channel_id: channel_id.to_string(),
            local_revision: 0,
            remote_revision: 0,
            remote_index_message_id: None,
            last_snapshot_sha256: None,
            device_id: device_id.to_string(),
            last_synced_at: None,
            pending_conflicts_json: None,
            status: "idle".to_string(),
        };
        self.upsert_sync_state(&rec).await?;
        Ok(rec)
    }

    pub async fn upsert_sync_state(&self, s: &SyncStateRecord) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO sync_state (
                id, channel_id, local_revision, remote_revision,
                remote_index_message_id, last_snapshot_sha256, device_id,
                last_synced_at, pending_conflicts_json, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(channel_id) DO UPDATE SET
                local_revision = excluded.local_revision,
                remote_revision = excluded.remote_revision,
                remote_index_message_id = excluded.remote_index_message_id,
                last_snapshot_sha256 = excluded.last_snapshot_sha256,
                device_id = excluded.device_id,
                last_synced_at = excluded.last_synced_at,
                pending_conflicts_json = excluded.pending_conflicts_json,
                status = excluded.status
            "#,
        )
        .bind(&s.id)
        .bind(&s.channel_id)
        .bind(s.local_revision)
        .bind(s.remote_revision)
        .bind(s.remote_index_message_id)
        .bind(&s.last_snapshot_sha256)
        .bind(&s.device_id)
        .bind(s.last_synced_at.map(|d| d.to_rfc3339()))
        .bind(&s.pending_conflicts_json)
        .bind(&s.status)
        .execute(self.pool())
        .await
        .map_err(map_err)?;
        Ok(())
    }

    pub async fn bump_local_revision(&self, channel_id: &str) -> Result<i64> {
        let state = self.get_or_create_sync_state(channel_id, "local").await?;
        let next = state.local_revision + 1;
        sqlx::query("UPDATE sync_state SET local_revision = ? WHERE channel_id = ?")
            .bind(next)
            .bind(channel_id)
            .execute(self.pool())
            .await
            .map_err(map_err)?;
        Ok(next)
    }

    pub async fn set_setting(&self, key: &str, value_json: &str) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO application_settings (key, value_json, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET
                value_json = excluded.value_json,
                updated_at = excluded.updated_at
            "#,
        )
        .bind(key)
        .bind(value_json)
        .bind(Utc::now().to_rfc3339())
        .execute(self.pool())
        .await
        .map_err(map_err)?;
        Ok(())
    }

    pub async fn get_setting(&self, key: &str) -> Result<Option<String>> {
        let row = sqlx::query("SELECT value_json FROM application_settings WHERE key = ?")
            .bind(key)
            .fetch_optional(self.pool())
            .await
            .map_err(map_err)?;
        Ok(row.map(|r| r.get("value_json")))
    }

    // ------------------------------------------------------------------
    // Snapshot export / restore (used by backup & Telegram sync)
    // ------------------------------------------------------------------
    pub async fn export_snapshot(
        &self,
        account_id: &str,
        channel_id: &str,
        device_id: &str,
    ) -> Result<IndexSnapshot> {
        let sync = self.get_or_create_sync_state(channel_id, device_id).await?;
        let folders =
            sqlx::query("SELECT * FROM folders WHERE channel_id = ? ORDER BY virtual_path ASC")
                .bind(channel_id)
                .fetch_all(self.pool())
                .await
                .map_err(map_err)?
                .into_iter()
                .map(row_to_folder)
                .collect::<Vec<_>>();

        let files =
            sqlx::query("SELECT * FROM files WHERE channel_id = ? ORDER BY virtual_path ASC")
                .bind(channel_id)
                .fetch_all(self.pool())
                .await
                .map_err(map_err)?
                .into_iter()
                .map(row_to_file)
                .collect::<Vec<_>>();

        let chunks = sqlx::query(
            r#"
            SELECT fc.* FROM file_chunks fc
            JOIN files f ON f.id = fc.file_id
            WHERE f.channel_id = ?
            ORDER BY fc.file_id ASC, fc.chunk_index ASC
            "#,
        )
        .bind(channel_id)
        .fetch_all(self.pool())
        .await
        .map_err(map_err)?
        .into_iter()
        .map(row_to_chunk)
        .collect::<Vec<_>>();

        let encryption_metadata = self.list_encryption_metadata(account_id).await?;

        Ok(IndexSnapshot {
            schema_version: 1,
            revision: sync.local_revision,
            device_id: device_id.to_string(),
            channel_id: channel_id.to_string(),
            created_at: Utc::now(),
            folders,
            files,
            chunks,
            encryption_metadata,
        })
    }

    pub async fn restore_snapshot(&self, snap: &IndexSnapshot) -> Result<()> {
        for enc in &snap.encryption_metadata {
            self.upsert_encryption_metadata(enc).await?;
        }
        // Sort folders by path depth so parent FKs always exist
        let mut folders = snap.folders.clone();
        folders.sort_by_key(|f| f.virtual_path.matches('/').count());
        for f in &folders {
            self.upsert_folder(f).await?;
        }
        for file in &snap.files {
            self.upsert_file(file).await?;
        }
        for chunk in &snap.chunks {
            self.upsert_chunk(chunk).await?;
        }
        Ok(())
    }

    pub async fn storage_summary(&self, channel_id: &str) -> Result<(u64, u64, u64)> {
        let frow = sqlx::query(
            "SELECT COUNT(*) as cnt, COALESCE(SUM(plain_size_bytes), 0) as total FROM files WHERE channel_id = ? AND is_deleted = 0",
        )
        .bind(channel_id)
        .fetch_one(self.pool())
        .await
        .map_err(map_err)?;
        let drow = sqlx::query(
            "SELECT COUNT(*) as cnt FROM folders WHERE channel_id = ? AND is_deleted = 0",
        )
        .bind(channel_id)
        .fetch_one(self.pool())
        .await
        .map_err(map_err)?;
        Ok((
            frow.get::<i64, _>("cnt") as u64,
            drow.get::<i64, _>("cnt") as u64,
            frow.get::<i64, _>("total") as u64,
        ))
    }
}

fn row_to_channel(r: sqlx::sqlite::SqliteRow) -> StorageChannel {
    StorageChannel {
        id: r.get("id"),
        account_id: r.get("account_id"),
        telegram_channel_id: r.get("telegram_channel_id"),
        access_hash: r.get("access_hash"),
        title: r.get("title"),
        index_message_id: r.get("index_message_id"),
        is_default: r.get::<i32, _>("is_default") != 0,
        last_verified_at: parse_opt_dt(r.get("last_verified_at")),
        created_at: parse_dt(r.get("created_at")),
    }
}

fn row_to_folder(r: sqlx::sqlite::SqliteRow) -> FolderRecord {
    FolderRecord {
        id: r.get("id"),
        channel_id: r.get("channel_id"),
        parent_id: r.get("parent_id"),
        name: r.get("name"),
        virtual_path: r.get("virtual_path"),
        version: r.get("version"),
        is_deleted: r.get::<i32, _>("is_deleted") != 0,
        created_at: parse_dt(r.get("created_at")),
        modified_at: parse_dt(r.get("modified_at")),
    }
}

fn row_to_file(r: sqlx::sqlite::SqliteRow) -> FileRecord {
    FileRecord {
        id: r.get("id"),
        channel_id: r.get("channel_id"),
        folder_id: r.get("folder_id"),
        name: r.get("name"),
        virtual_path: r.get("virtual_path"),
        size_bytes: r.get::<i64, _>("size_bytes") as u64,
        plain_size_bytes: r.get::<i64, _>("plain_size_bytes") as u64,
        mime_type: r.get("mime_type"),
        sha256: r.get("sha256"),
        chunk_size: r.get::<i64, _>("chunk_size") as u64,
        chunk_count: r.get::<i64, _>("chunk_count") as u32,
        is_encrypted: r.get::<i32, _>("is_encrypted") != 0,
        encryption_id: r.get("encryption_id"),
        telegram_message_id: r.get("telegram_message_id"),
        version: r.get("version"),
        is_deleted: r.get::<i32, _>("is_deleted") != 0,
        imported: r.get::<i32, _>("imported") != 0,
        created_at: parse_dt(r.get("created_at")),
        modified_at: parse_dt(r.get("modified_at")),
        accessed_at: parse_dt(r.get("accessed_at")),
    }
}

fn row_to_chunk(r: sqlx::sqlite::SqliteRow) -> FileChunkRecord {
    FileChunkRecord {
        id: r.get("id"),
        file_id: r.get("file_id"),
        chunk_index: r.get::<i64, _>("chunk_index") as u32,
        plain_offset: r.get::<i64, _>("plain_offset") as u64,
        plain_size: r.get::<i64, _>("plain_size") as u64,
        cipher_size: r.get::<i64, _>("cipher_size") as u64,
        telegram_channel_id: r.get("telegram_channel_id"),
        telegram_message_id: r.get("telegram_message_id"),
        telegram_file_id: r.get("telegram_file_id"),
        sha256_plain: r.get("sha256_plain"),
        sha256_cipher: r.get("sha256_cipher"),
        nonce: r.get("nonce"),
        status: ChunkStatus::from_db(r.get::<&str, _>("status")),
        created_at: parse_dt(r.get("created_at")),
    }
}

fn row_to_transfer(r: sqlx::sqlite::SqliteRow) -> TransferRecord {
    TransferRecord {
        id: r.get("id"),
        account_id: r.get("account_id"),
        file_id: r.get("file_id"),
        direction: TransferDirection::from_db(r.get::<&str, _>("direction")),
        local_path: r.get("local_path"),
        remote_path: r.get("remote_path"),
        total_bytes: r.get::<i64, _>("total_bytes") as u64,
        transferred_bytes: r.get::<i64, _>("transferred_bytes") as u64,
        total_chunks: r.get::<i64, _>("total_chunks") as u32,
        completed_chunks: r.get::<i64, _>("completed_chunks") as u32,
        status: TransferStatus::from_db(r.get::<&str, _>("status")),
        error_message: r.get("error_message"),
        attempt_count: r.get::<i64, _>("attempt_count") as u32,
        created_at: parse_dt(r.get("created_at")),
        updated_at: parse_dt(r.get("updated_at")),
        completed_at: parse_opt_dt(r.get("completed_at")),
    }
}

fn row_to_encryption(r: sqlx::sqlite::SqliteRow) -> EncryptionMetadata {
    EncryptionMetadata {
        id: r.get("id"),
        account_id: r.get("account_id"),
        label: r.get("label"),
        kdf_algorithm: r.get("kdf_algorithm"),
        kdf_memory_kib: r.get::<i64, _>("kdf_memory_kib") as u32,
        kdf_iterations: r.get::<i64, _>("kdf_iterations") as u32,
        kdf_parallelism: r.get::<i64, _>("kdf_parallelism") as u32,
        kdf_salt: r.get("kdf_salt"),
        cipher: r.get("cipher"),
        key_check_nonce: r.get("key_check_nonce"),
        key_check_ciphertext: r.get("key_check_ciphertext"),
        wrapped_master_key_nonce: r.get("wrapped_master_key_nonce"),
        wrapped_master_key: r.get("wrapped_master_key"),
        recovery_hint: r.get("recovery_hint"),
        created_at: parse_dt(r.get("created_at")),
        active: r.get::<i32, _>("active") != 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn full_metadata_lifecycle_and_snapshot_roundtrip() {
        let db = Database::open_in_memory().await.unwrap();
        let now = Utc::now();
        let acc = Account {
            id: "acc1".into(),
            telegram_user_id: Some(123),
            phone_masked: Some("+155***00".into()),
            username: Some("alice".into()),
            display_name: Some("Alice".into()),
            api_id: 999,
            session_ref: "telegram.session".into(),
            active: true,
            created_at: now,
            updated_at: now,
        };
        db.upsert_account(&acc).await.unwrap();

        let ch = StorageChannel {
            id: "ch1".into(),
            account_id: "acc1".into(),
            telegram_channel_id: 1001,
            access_hash: 42,
            title: "Vault".into(),
            index_message_id: None,
            is_default: true,
            last_verified_at: Some(now),
            created_at: now,
        };
        db.upsert_channel(&ch).await.unwrap();

        let folder = db
            .ensure_folder("ch1", &VirtualPath::parse("/docs/work").unwrap())
            .await
            .unwrap()
            .unwrap();

        let file = FileRecord {
            id: "f1".into(),
            channel_id: "ch1".into(),
            folder_id: Some(folder.id.clone()),
            name: "a.txt".into(),
            virtual_path: "/docs/work/a.txt".into(),
            size_bytes: 5,
            plain_size_bytes: 5,
            mime_type: "text/plain".into(),
            sha256: "abc".into(),
            chunk_size: 16 * 1024 * 1024,
            chunk_count: 1,
            is_encrypted: false,
            encryption_id: None,
            telegram_message_id: Some(77),
            version: 1,
            is_deleted: false,
            imported: false,
            created_at: now,
            modified_at: now,
            accessed_at: now,
        };
        db.upsert_file(&file).await.unwrap();

        // Rename parent folder updates descendants
        db.rename_entry(
            "ch1",
            &VirtualPath::parse("/docs").unwrap(),
            &VirtualPath::parse("/archive").unwrap(),
        )
        .await
        .unwrap();
        assert!(
            db.get_file_by_path("ch1", "/archive/work/a.txt")
                .await
                .unwrap()
                .is_some()
        );

        // Export and restore into a brand new DB
        let snap = db.export_snapshot("acc1", "ch1", "dev1").await.unwrap();
        let db2 = Database::open_in_memory().await.unwrap();
        db2.upsert_account(&acc).await.unwrap();
        db2.upsert_channel(&ch).await.unwrap();
        db2.restore_snapshot(&snap).await.unwrap();
        assert!(
            db2.get_file_by_path("ch1", "/archive/work/a.txt")
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn rename_file_replaces_existing_target_atomically() {
        let db = Database::open_in_memory().await.unwrap();
        let now = Utc::now();
        let acc = Account {
            id: "acc1".into(),
            telegram_user_id: Some(123),
            phone_masked: Some("+1***".into()),
            username: Some("u".into()),
            display_name: Some("U".into()),
            api_id: 1,
            session_ref: "s".into(),
            active: true,
            created_at: now,
            updated_at: now,
        };
        db.upsert_account(&acc).await.unwrap();
        db.upsert_channel(&StorageChannel {
            id: "ch1".into(),
            account_id: "acc1".into(),
            telegram_channel_id: 99,
            access_hash: 1,
            title: "T".into(),
            index_message_id: None,
            is_default: true,
            last_verified_at: None,
            created_at: now,
        })
        .await
        .unwrap();

        let make_file = |id: &str, name: &str, path: &str, size: u64| FileRecord {
            id: id.into(),
            channel_id: "ch1".into(),
            folder_id: None,
            name: name.into(),
            virtual_path: path.into(),
            size_bytes: size,
            plain_size_bytes: size,
            mime_type: "image/jpeg".into(),
            sha256: id.into(),
            chunk_size: 16 * 1024 * 1024,
            chunk_count: 1,
            is_encrypted: true,
            encryption_id: None,
            telegram_message_id: None,
            version: 1,
            is_deleted: false,
            imported: false,
            created_at: now,
            modified_at: now,
            accessed_at: now,
        };
        db.upsert_file(&make_file("old", "photo.jpg", "/photo.jpg", 10))
            .await
            .unwrap();
        db.upsert_file(&make_file("tmp", "photo.jpg.part", "/photo.jpg.part", 20))
            .await
            .unwrap();

        db.rename_entry(
            "ch1",
            &VirtualPath::parse("/photo.jpg.part").unwrap(),
            &VirtualPath::parse("/photo.jpg").unwrap(),
        )
        .await
        .unwrap();

        let replaced = db
            .get_file_by_path("ch1", "/photo.jpg")
            .await
            .unwrap()
            .expect("replaced file should exist");
        assert_eq!(replaced.id, "tmp");
        assert_eq!(replaced.plain_size_bytes, 20);
        assert!(
            db.get_file_by_path("ch1", "/photo.jpg.part")
                .await
                .unwrap()
                .is_none()
        );
    }
}
