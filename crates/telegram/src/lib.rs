mod session;

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use grammers_client::Client;
use grammers_mtsender::SenderPool;
use grammers_session::Session;
use grammers_session::types::{PeerAuth, PeerInfo};
use grammers_tl_types as tl;
use session::FileSession;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tele2drive_core::traits::BlobTransport;
use tele2drive_core::{ChannelInfo, Error, RemoteDocumentInfo, Result, UploadedBlob};
use tele2drive_security::restrict_file_permissions;
use tokio::task::JoinHandle;
use tracing::{debug, info};

/// Result of starting a phone-number login flow.
pub struct LoginCodeToken {
    pub phone: String,
    pub phone_code_hash: String,
}

/// Result of calling Telegram's `auth.exportLoginToken` for QR login.
#[derive(Debug, Clone)]
pub enum QrLoginStep {
    /// Display `login_url` as a QR code; expires at `expires_unix`.
    Pending {
        login_url: String,
        expires_unix: i32,
    },
    /// Account has 2FA enabled; call `complete_2fa` next.
    PasswordRequired,
    /// Login completed successfully.
    Authorized(TelegramUserInfo),
}

#[derive(Debug, Clone)]
pub struct TelegramUserInfo {
    pub user_id: i64,
    pub username: Option<String>,
    pub first_name: String,
    pub last_name: Option<String>,
    pub phone: Option<String>,
}

/// Production Telegram MTProto client built on `grammers` 0.12.x.
/// Maintains a persistent owner-restricted session file and a background `SenderPool` runner.
pub struct TelegramClient {
    client: Client,
    session: Arc<FileSession>,
    api_id: i32,
    api_hash: String,
    session_path: PathBuf,
    _runner: JoinHandle<()>,
}

impl TelegramClient {
    pub async fn connect(
        api_id: i32,
        api_hash: String,
        session_path: impl AsRef<Path>,
    ) -> Result<Self> {
        let session_path = session_path.as_ref().to_path_buf();
        if let Some(parent) = session_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let session = Arc::new(FileSession::open(&session_path)?);
        restrict_file_permissions(&session_path);

        let pool = SenderPool::new(Arc::clone(&session), api_id);
        let client = Client::new(pool.handle);
        let runner = tokio::spawn(pool.runner.run());

        Ok(Self {
            client,
            session,
            api_id,
            api_hash,
            session_path,
            _runner: runner,
        })
    }

    pub fn session_path(&self) -> &Path {
        &self.session_path
    }

    pub async fn is_authorized(&self) -> Result<bool> {
        self.client.is_authorized().await.map_err(map_tg_error)
    }

    pub async fn get_me(&self) -> Result<TelegramUserInfo> {
        let me = self.client.get_me().await.map_err(map_tg_error)?;
        let user_id = me
            .id()
            .bare_id()
            .ok_or_else(|| Error::Telegram("Telegram returned no bare user ID".into()))?;
        Ok(TelegramUserInfo {
            user_id,
            username: me.username().map(str::to_string),
            first_name: me.first_name().unwrap_or_default().to_string(),
            last_name: me.last_name().map(str::to_string),
            phone: me.phone().map(str::to_string),
        })
    }

    /// Step 1 of phone login: request login verification code via Telegram.
    pub async fn request_login_code(&self, phone: &str) -> Result<LoginCodeToken> {
        let phone_code_hash = self.send_login_code_raw(phone).await?;
        Ok(LoginCodeToken {
            phone: phone.to_string(),
            phone_code_hash,
        })
    }

    /// Complete phone login (using raw TL `auth.signIn` or `grammers` token API).
    /// Returns `Ok(None)` if 2FA password is required (`SESSION_PASSWORD_NEEDED`).
    pub async fn sign_in_with_code(
        &self,
        phone: &str,
        code: &str,
        phone_code_hash: &str,
    ) -> Result<Option<TelegramUserInfo>> {
        let res = self
            .client
            .invoke(&tl::functions::auth::SignIn {
                phone_number: phone.to_string(),
                phone_code_hash: phone_code_hash.to_string(),
                phone_code: Some(code.to_string()),
                email_verification: None,
            })
            .await;

        match res {
            Ok(auth) => Ok(Some(self.finish_login(auth).await?)),
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("SESSION_PASSWORD_NEEDED") {
                    Ok(None)
                } else {
                    Err(map_tg_error(e))
                }
            }
        }
    }

    /// Complete phone login using raw `auth.sendCode` returning exact `phone_code_hash`.
    pub async fn send_login_code_raw(&self, phone: &str) -> Result<String> {
        let res = self
            .client
            .invoke(&tl::functions::auth::SendCode {
                phone_number: phone.to_string(),
                api_id: self.api_id,
                api_hash: self.api_hash.clone(),
                settings: tl::enums::CodeSettings::Settings(tl::types::CodeSettings {
                    allow_flashcall: false,
                    current_number: false,
                    allow_app_hash: false,
                    allow_missed_call: false,
                    allow_firebase: false,
                    unknown_number: false,
                    logout_tokens: None,
                    token: None,
                    app_sandbox: None,
                }),
            })
            .await
            .map_err(map_tg_error)?;

        restrict_file_permissions(&self.session_path);
        match res {
            tl::enums::auth::SentCode::Code(c) => Ok(c.phone_code_hash),
            tl::enums::auth::SentCode::Success(_) => Ok(String::new()),
            tl::enums::auth::SentCode::PaymentRequired(_) => Err(Error::Telegram(
                "Telegram requires payment for SMS login code".into(),
            )),
        }
    }

    /// Complete 2FA password verification via `grammers-client` SRP handshake.
    pub async fn check_2fa_password(&self, password: &str) -> Result<TelegramUserInfo> {
        let pwd = self
            .client
            .invoke(&tl::functions::account::GetPassword {})
            .await
            .map_err(map_tg_error)?;
        let tl::enums::account::Password::Password(p) = pwd;
        let token = grammers_client::client::PasswordToken::new(p);
        self.client
            .check_password(token, password.as_bytes())
            .await
            .map_err(map_tg_error)?;
        restrict_file_permissions(&self.session_path);
        self.get_me().await
    }

    async fn finish_login(&self, auth: tl::enums::auth::Authorization) -> Result<TelegramUserInfo> {
        match auth {
            tl::enums::auth::Authorization::Authorization(a) => match a.user {
                tl::enums::User::User(u) => {
                    self.session
                        .cache_peer(PeerInfo::User {
                            id: u.id,
                            auth: u.access_hash.map(PeerAuth::from_hash),
                            bot: Some(u.bot),
                            is_self: Some(true),
                        })
                        .await
                        .map_err(|e| {
                            Error::Telegram(format!("failed to persist user peer: {e}"))
                        })?;
                    restrict_file_permissions(&self.session_path);
                    Ok(TelegramUserInfo {
                        user_id: u.id,
                        username: u.username,
                        first_name: u.first_name.unwrap_or_default(),
                        last_name: u.last_name,
                        phone: u.phone,
                    })
                }
                tl::enums::User::Empty(_) => self.get_me().await,
            },
            tl::enums::auth::Authorization::SignUpRequired(_) => Err(Error::AuthRequired(
                "Telegram account sign-up is required before logging in".into(),
            )),
        }
    }

    /// Poll or initiate QR-code authentication using MTProto `auth.exportLoginToken`.
    pub async fn poll_qr_login(&self) -> Result<QrLoginStep> {
        let res = self
            .client
            .invoke(&tl::functions::auth::ExportLoginToken {
                api_id: self.api_id,
                api_hash: self.api_hash.clone(),
                except_ids: vec![],
            })
            .await;

        match res {
            Ok(tl::enums::auth::LoginToken::Token(t)) => {
                let encoded = URL_SAFE_NO_PAD.encode(&t.token);
                Ok(QrLoginStep::Pending {
                    login_url: format!("tg://login?token={encoded}"),
                    expires_unix: t.expires,
                })
            }
            Ok(tl::enums::auth::LoginToken::MigrateTo(m)) => {
                debug!(target_dc = m.dc_id, "migrating home DC for QR login");
                let imported = self
                    .client
                    .invoke_in_dc(
                        m.dc_id,
                        &tl::functions::auth::ImportLoginToken { token: m.token },
                    )
                    .await;
                match imported {
                    Ok(tl::enums::auth::LoginToken::Success(s)) => {
                        self.session.set_home_dc_id(m.dc_id).await.map_err(|e| {
                            Error::Telegram(format!("failed to update home DC: {e}"))
                        })?;
                        Ok(QrLoginStep::Authorized(
                            self.finish_login(s.authorization).await?,
                        ))
                    }
                    Err(e) if e.to_string().contains("SESSION_PASSWORD_NEEDED") => {
                        self.session.set_home_dc_id(m.dc_id).await.map_err(|e| {
                            Error::Telegram(format!("failed to update home DC: {e}"))
                        })?;
                        Ok(QrLoginStep::PasswordRequired)
                    }
                    Ok(_) => Ok(QrLoginStep::PasswordRequired),
                    Err(e) => Err(map_tg_error(e)),
                }
            }
            Ok(tl::enums::auth::LoginToken::Success(s)) => Ok(QrLoginStep::Authorized(
                self.finish_login(s.authorization).await?,
            )),
            Err(e) if e.to_string().contains("SESSION_PASSWORD_NEEDED") => {
                Ok(QrLoginStep::PasswordRequired)
            }
            Err(e) => Err(map_tg_error(e)),
        }
    }

    /// Sign out on Telegram servers and securely wipe the local session file.
    pub async fn sign_out(&self) -> Result<()> {
        let _ = self.client.sign_out().await;
        let _ = tele2drive_security::secure_delete_file(&self.session_path);
        Ok(())
    }

    /// Create a new private broadcast channel for Tele2Drive storage.
    pub async fn create_private_channel(&self, title: &str, about: &str) -> Result<ChannelInfo> {
        let updates = self
            .client
            .invoke(&tl::functions::channels::CreateChannel {
                broadcast: true,
                megagroup: false,
                for_import: false,
                forum: false,
                title: title.to_string(),
                about: about.to_string(),
                geo_point: None,
                address: None,
                ttl_period: None,
            })
            .await
            .map_err(map_tg_error)?;

        let chats = match updates {
            tl::enums::Updates::Updates(u) => u.chats,
            tl::enums::Updates::Combined(u) => u.chats,
            _ => {
                return Err(Error::Telegram(
                    "unexpected updates payload after CreateChannel".into(),
                ));
            }
        };

        for chat in chats {
            if let tl::enums::Chat::Channel(c) = chat {
                let info = ChannelInfo {
                    telegram_channel_id: c.id,
                    access_hash: c.access_hash.unwrap_or(0),
                    title: c.title,
                    is_broadcast: c.broadcast,
                };
                info!(channel_id = info.telegram_channel_id, title = %info.title, "created private Telegram storage channel");
                return Ok(info);
            }
        }
        Err(Error::Telegram(
            "created channel not returned in Telegram response".into(),
        ))
    }

    /// List accessible broadcast channels so the user can pick an existing storage channel.
    pub async fn list_channels(&self) -> Result<Vec<ChannelInfo>> {
        let mut dialogs = self.client.iter_dialogs();
        let mut out = Vec::new();
        while let Some(dialog) = dialogs.next().await.map_err(map_tg_error)? {
            if let grammers_client::peer::Peer::Channel(ch) = dialog.peer() {
                out.push(ChannelInfo {
                    telegram_channel_id: ch.raw.id,
                    access_hash: ch.raw.access_hash.unwrap_or(0),
                    title: ch.title().to_string(),
                    is_broadcast: ch.raw.broadcast,
                });
            }
        }
        Ok(out)
    }

    pub fn underlying(&self) -> &Client {
        &self.client
    }
}

fn input_channel(ch: &ChannelInfo) -> tl::enums::InputChannel {
    tl::enums::InputChannel::Channel(tl::types::InputChannel {
        channel_id: ch.telegram_channel_id,
        access_hash: ch.access_hash,
    })
}

fn input_peer(ch: &ChannelInfo) -> tl::enums::InputPeer {
    tl::enums::InputPeer::Channel(tl::types::InputPeerChannel {
        channel_id: ch.telegram_channel_id,
        access_hash: ch.access_hash,
    })
}

#[async_trait]
impl BlobTransport for TelegramClient {
    async fn upload_bytes(
        &self,
        channel: &ChannelInfo,
        filename: &str,
        caption: &str,
        data: Bytes,
    ) -> Result<UploadedBlob> {
        let size = data.len();
        let mut cursor = Cursor::new(data.to_vec());
        let uploaded_file = self
            .client
            .upload_stream(&mut cursor, size, filename.to_string())
            .await
            .map_err(map_tg_error)?;

        let mime_type = if filename.ends_with(".chunk") {
            "application/octet-stream".to_string()
        } else {
            mime_guess::from_path(filename)
                .first_or_octet_stream()
                .to_string()
        };

        let msg = self
            .client
            .invoke(&tl::functions::messages::SendMedia {
                silent: true,
                background: false,
                clear_draft: false,
                noforwards: false,
                update_stickersets_order: false,
                invert_media: false,
                allow_paid_floodskip: false,
                peer: input_peer(channel),
                reply_to: None,
                media: tl::enums::InputMedia::UploadedDocument(
                    tl::types::InputMediaUploadedDocument {
                        nosound_video: false,
                        force_file: true,
                        spoiler: false,
                        file: uploaded_file.raw,
                        thumb: None,
                        mime_type,
                        attributes: vec![tl::enums::DocumentAttribute::Filename(
                            tl::types::DocumentAttributeFilename {
                                file_name: filename.to_string(),
                            },
                        )],
                        stickers: None,
                        video_cover: None,
                        video_timestamp: None,
                        ttl_seconds: None,
                    },
                ),
                message: caption.to_string(),
                random_id: rand_i64(),
                reply_markup: None,
                entities: None,
                schedule_date: None,
                schedule_repeat_period: None,
                send_as: None,
                quick_reply_shortcut: None,
                effect: None,
                allow_paid_stars: None,
                suggested_post: None,
            })
            .await
            .map_err(map_tg_error)?;

        let msg_id = extract_sent_message_id(&msg).unwrap_or(0);
        debug!(
            channel_id = channel.telegram_channel_id,
            msg_id, size, "uploaded blob to Telegram"
        );
        Ok(UploadedBlob {
            telegram_channel_id: channel.telegram_channel_id,
            telegram_message_id: msg_id,
            telegram_file_id: None,
            size: size as u64,
        })
    }

    async fn download_message_bytes(
        &self,
        channel: &ChannelInfo,
        message_id: i32,
    ) -> Result<Bytes> {
        let doc = self.fetch_document_location(channel, message_id).await?;
        let mut out = Vec::with_capacity(doc.size as usize);
        let mut offset = 0i64;
        let part_limit = 512 * 1024; // 512 KiB aligned RPC chunks
        loop {
            let res = self
                .client
                .invoke(&tl::functions::upload::GetFile {
                    precise: true,
                    cdn_supported: false,
                    location: doc.location.clone(),
                    offset,
                    limit: part_limit,
                })
                .await
                .map_err(map_tg_error)?;
            match res {
                tl::enums::upload::File::File(f) => {
                    if f.bytes.is_empty() {
                        break;
                    }
                    offset += f.bytes.len() as i64;
                    out.extend_from_slice(&f.bytes);
                    if f.bytes.len() < part_limit as usize {
                        break;
                    }
                }
                tl::enums::upload::File::CdnRedirect(_) => {
                    return Err(Error::Telegram(
                        "CDN redirect not supported for private storage".into(),
                    ));
                }
            }
        }
        Ok(Bytes::from(out))
    }

    async fn download_message_range(
        &self,
        channel: &ChannelInfo,
        message_id: i32,
        offset: u64,
        len: u64,
    ) -> Result<Bytes> {
        let doc = self.fetch_document_location(channel, message_id).await?;
        // Telegram upload.getFile requires 4 KiB-aligned offset and limit <= 1 MiB.
        const ALIGN: u64 = 4096;
        let aligned_start = (offset / ALIGN) * ALIGN;
        let end = offset.saturating_add(len).min(doc.size);
        let mut out = Vec::with_capacity(len as usize);
        let mut cursor = aligned_start;

        while cursor < end {
            let rem = end - cursor;
            let raw_limit = rem.div_ceil(ALIGN) * ALIGN;
            let limit = raw_limit.clamp(ALIGN, 512 * 1024) as i32;
            let res = self
                .client
                .invoke(&tl::functions::upload::GetFile {
                    precise: true,
                    cdn_supported: false,
                    location: doc.location.clone(),
                    offset: cursor as i64,
                    limit,
                })
                .await
                .map_err(map_tg_error)?;
            match res {
                tl::enums::upload::File::File(f) => {
                    if f.bytes.is_empty() {
                        break;
                    }
                    let chunk_start = cursor;
                    let chunk_end = cursor + f.bytes.len() as u64;
                    let slice_start = offset.max(chunk_start) - chunk_start;
                    let slice_end = end.min(chunk_end) - chunk_start;
                    if slice_end > slice_start {
                        out.extend_from_slice(&f.bytes[slice_start as usize..slice_end as usize]);
                    }
                    cursor = chunk_end;
                }
                tl::enums::upload::File::CdnRedirect(_) => {
                    return Err(Error::Telegram("CDN redirect not supported".into()));
                }
            }
        }
        Ok(Bytes::from(out))
    }

    async fn delete_messages(&self, channel: &ChannelInfo, message_ids: &[i32]) -> Result<()> {
        if message_ids.is_empty() {
            return Ok(());
        }
        self.client
            .invoke(&tl::functions::channels::DeleteMessages {
                channel: input_channel(channel),
                id: message_ids.to_vec(),
            })
            .await
            .map_err(map_tg_error)?;
        Ok(())
    }

    async fn edit_message_text(
        &self,
        channel: &ChannelInfo,
        message_id: i32,
        text: &str,
    ) -> Result<()> {
        self.client
            .invoke(&tl::functions::messages::EditMessage {
                no_webpage: true,
                invert_media: false,
                peer: input_peer(channel),
                id: message_id,
                message: Some(text.to_string()),
                media: None,
                reply_markup: None,
                entities: None,
                schedule_date: None,
                schedule_repeat_period: None,
                quick_reply_shortcut_id: None,
                rich_message: None,
            })
            .await
            .map_err(map_tg_error)?;
        Ok(())
    }

    async fn get_message_text(
        &self,
        channel: &ChannelInfo,
        message_id: i32,
    ) -> Result<Option<String>> {
        let res = self
            .client
            .invoke(&tl::functions::channels::GetMessages {
                channel: input_channel(channel),
                id: vec![tl::enums::InputMessage::Id(tl::types::InputMessageId {
                    id: message_id,
                })],
            })
            .await
            .map_err(map_tg_error)?;
        let msgs = match res {
            tl::enums::messages::Messages::ChannelMessages(c) => c.messages,
            tl::enums::messages::Messages::Messages(m) => m.messages,
            tl::enums::messages::Messages::Slice(s) => s.messages,
            tl::enums::messages::Messages::NotModified(_) => return Ok(None),
        };
        for m in msgs {
            if let tl::enums::Message::Message(msg) = m {
                return Ok(Some(msg.message));
            }
        }
        Ok(None)
    }

    async fn list_documents(
        &self,
        channel: &ChannelInfo,
        limit: usize,
    ) -> Result<Vec<RemoteDocumentInfo>> {
        let res = self
            .client
            .invoke(&tl::functions::messages::GetHistory {
                peer: input_peer(channel),
                offset_id: 0,
                offset_date: 0,
                add_offset: 0,
                limit: limit.min(100) as i32,
                max_id: 0,
                min_id: 0,
                hash: 0,
            })
            .await
            .map_err(map_tg_error)?;
        let msgs = match res {
            tl::enums::messages::Messages::ChannelMessages(c) => c.messages,
            tl::enums::messages::Messages::Messages(m) => m.messages,
            tl::enums::messages::Messages::Slice(s) => s.messages,
            tl::enums::messages::Messages::NotModified(_) => vec![],
        };
        let mut out = Vec::new();
        for m in msgs {
            if let tl::enums::Message::Message(msg) = m
                && let Some(tl::enums::MessageMedia::Document(md)) = msg.media
                && let Some(tl::enums::Document::Document(doc)) = md.document
            {
                let file_name = doc
                    .attributes
                    .iter()
                    .find_map(|a| match a {
                        tl::enums::DocumentAttribute::Filename(f) => Some(f.file_name.clone()),
                        _ => None,
                    })
                    .unwrap_or_else(|| format!("document_{}.bin", msg.id));
                out.push(RemoteDocumentInfo {
                    message_id: msg.id,
                    file_name,
                    size_bytes: doc.size.max(0) as u64,
                    mime_type: doc.mime_type,
                    caption: msg.message,
                    date: DateTime::from_timestamp(msg.date as i64, 0).unwrap_or_else(Utc::now),
                });
            }
        }
        Ok(out)
    }

    async fn verify_channel(&self, channel: &ChannelInfo) -> Result<bool> {
        let res = self
            .client
            .invoke(&tl::functions::channels::GetChannels {
                id: vec![input_channel(channel)],
            })
            .await;
        Ok(res.is_ok())
    }
}

struct DocLocation {
    location: tl::enums::InputFileLocation,
    size: u64,
}

impl TelegramClient {
    async fn fetch_document_location(
        &self,
        channel: &ChannelInfo,
        message_id: i32,
    ) -> Result<DocLocation> {
        let res = self
            .client
            .invoke(&tl::functions::channels::GetMessages {
                channel: input_channel(channel),
                id: vec![tl::enums::InputMessage::Id(tl::types::InputMessageId {
                    id: message_id,
                })],
            })
            .await
            .map_err(map_tg_error)?;
        let msgs = match res {
            tl::enums::messages::Messages::ChannelMessages(c) => c.messages,
            tl::enums::messages::Messages::Messages(m) => m.messages,
            tl::enums::messages::Messages::Slice(s) => s.messages,
            tl::enums::messages::Messages::NotModified(_) => vec![],
        };
        for m in msgs {
            if let tl::enums::Message::Message(msg) = m
                && let Some(tl::enums::MessageMedia::Document(md)) = msg.media
                && let Some(tl::enums::Document::Document(doc)) = md.document
            {
                return Ok(DocLocation {
                    location: tl::enums::InputFileLocation::InputDocumentFileLocation(
                        tl::types::InputDocumentFileLocation {
                            id: doc.id,
                            access_hash: doc.access_hash,
                            file_reference: doc.file_reference,
                            thumb_size: String::new(),
                        },
                    ),
                    size: doc.size.max(0) as u64,
                });
            }
        }
        Err(Error::NotFound(format!(
            "Telegram document message {message_id} not found"
        )))
    }
}

fn extract_sent_message_id(updates: &tl::enums::Updates) -> Option<i32> {
    match updates {
        tl::enums::Updates::Updates(u) => {
            for upd in &u.updates {
                match upd {
                    tl::enums::Update::MessageId(m) => return Some(m.id),
                    tl::enums::Update::NewChannelMessage(m) => {
                        if let tl::enums::Message::Message(msg) = &m.message {
                            return Some(msg.id);
                        }
                    }
                    _ => {}
                }
            }
            None
        }
        tl::enums::Updates::UpdateShortSentMessage(s) => Some(s.id),
        _ => None,
    }
}

fn rand_i64() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    (nanos as i64) ^ (std::process::id() as i64).rotate_left(17)
}

pub fn map_tg_error<E: std::fmt::Display>(err: E) -> Error {
    let s = err.to_string();
    if let Some(secs) = parse_flood_wait(&s) {
        return Error::RateLimited { seconds: secs };
    }
    if s.contains("AUTH_KEY_UNREGISTERED") || s.contains("USER_DEACTIVATED") {
        return Error::AuthRequired(s);
    }
    Error::Telegram(s)
}

pub fn parse_flood_wait(msg: &str) -> Option<u64> {
    for token in msg.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        if let Some(rest) = token.strip_prefix("FLOOD_WAIT_")
            && let Ok(secs) = rest.parse::<u64>()
        {
            return Some(secs);
        }
    }
    if msg.to_ascii_lowercase().contains("flood wait") {
        for word in msg.split_whitespace() {
            let digits: String = word.chars().filter(|c| c.is_ascii_digit()).collect();
            if let Ok(secs) = digits.parse::<u64>()
                && secs > 0
            {
                return Some(secs);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_flood_wait_variants() {
        assert_eq!(parse_flood_wait("RPC error 420: FLOOD_WAIT_37"), Some(37));
        assert_eq!(parse_flood_wait("flood wait for 12s"), Some(12));
        assert_eq!(parse_flood_wait("some other error"), None);
    }
}
