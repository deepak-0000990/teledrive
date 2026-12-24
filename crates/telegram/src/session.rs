//! Persistent, owner-restricted file-backed `grammers_session::Session`.
//!
//! Replaces `grammers-session`'s default `sqlite-storage` backend (`libsql-ffi`)
//! to avoid linking two competing SQLite C libraries alongside `sqlx-sqlite`.

use grammers_session::types::{
    ChannelState, DcOption, PeerId, PeerInfo, UpdateState, UpdatesState,
};
use grammers_session::{BoxFuture, Session, SessionData};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use tele2drive_core::{Error, Result};
use tele2drive_security::secure_write_file;

#[derive(Serialize, Deserialize)]
struct SerializedSession {
    version: u32,
    home_dc: i32,
    dc_options: Vec<DcOption>,
    peer_infos: Vec<PeerInfo>,
    updates_state: UpdatesState,
}

impl From<&SessionData> for SerializedSession {
    fn from(data: &SessionData) -> Self {
        Self {
            version: 1,
            home_dc: data.home_dc,
            dc_options: data.dc_options.values().cloned().collect(),
            peer_infos: data.peer_infos.values().cloned().collect(),
            updates_state: data.updates_state.clone(),
        }
    }
}

impl From<SerializedSession> for SessionData {
    fn from(s: SerializedSession) -> Self {
        let mut data = SessionData {
            home_dc: s.home_dc,
            updates_state: s.updates_state,
            ..SessionData::default()
        };
        for dc in s.dc_options {
            data.dc_options.insert(dc.id, dc);
        }
        for peer in s.peer_infos {
            data.peer_infos.insert(peer.id(), peer);
        }
        data
    }
}

#[derive(Debug)]
pub struct FileSessionError(String);

impl fmt::Display for FileSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FileSessionError {}

pub struct FileSession {
    path: PathBuf,
    data: Mutex<SessionData>,
}

impl FileSession {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let data = if path.exists() {
            let bytes = std::fs::read(&path)?;
            if bytes.is_empty() {
                SessionData::default()
            } else {
                let saved: SerializedSession = serde_json::from_slice(&bytes).map_err(|e| {
                    Error::Telegram(format!(
                        "corrupt Telegram session file {}: {e}",
                        path.display()
                    ))
                })?;
                saved.into()
            }
        } else {
            SessionData::default()
        };
        Ok(Self {
            path,
            data: Mutex::new(data),
        })
    }

    fn lock(&self) -> std::result::Result<MutexGuard<'_, SessionData>, FileSessionError> {
        self.data
            .lock()
            .map_err(|_| FileSessionError("session lock poisoned".into()))
    }

    fn persist_locked(&self, data: &SessionData) -> std::result::Result<(), FileSessionError> {
        let serialized = SerializedSession::from(data);
        let bytes = serde_json::to_vec(&serialized)
            .map_err(|e| FileSessionError(format!("failed to serialize session: {e}")))?;
        secure_write_file(&self.path, &bytes)
            .map_err(|e| FileSessionError(format!("failed to persist session: {e}")))
    }
}

impl Session for FileSession {
    type Error = FileSessionError;

    fn home_dc_id(&self) -> std::result::Result<i32, Self::Error> {
        Ok(self.lock()?.home_dc)
    }

    fn set_home_dc_id(&self, dc_id: i32) -> BoxFuture<'_, std::result::Result<(), Self::Error>> {
        Box::pin(async move {
            let mut data = self.lock()?;
            data.home_dc = dc_id;
            self.persist_locked(&data)
        })
    }

    fn dc_option(&self, dc_id: i32) -> std::result::Result<Option<DcOption>, Self::Error> {
        Ok(self.lock()?.dc_options.get(&dc_id).cloned())
    }

    fn set_dc_option(
        &self,
        dc_option: &DcOption,
    ) -> BoxFuture<'_, std::result::Result<(), Self::Error>> {
        let dc_option = dc_option.clone();
        Box::pin(async move {
            let mut data = self.lock()?;
            data.dc_options.insert(dc_option.id, dc_option);
            self.persist_locked(&data)
        })
    }

    fn peer(
        &self,
        peer: PeerId,
    ) -> BoxFuture<'_, std::result::Result<Option<PeerInfo>, Self::Error>> {
        Box::pin(async move { Ok(self.lock()?.peer_infos.get(&peer).cloned()) })
    }

    fn cache_peer(&self, peer: PeerInfo) -> BoxFuture<'_, std::result::Result<(), Self::Error>> {
        Box::pin(async move {
            let mut data = self.lock()?;
            data.peer_infos
                .entry(peer.id())
                .or_insert_with(|| peer.clone())
                .extend_info(&peer);
            self.persist_locked(&data)
        })
    }

    fn cache_peers(
        &self,
        peers: Vec<PeerInfo>,
    ) -> BoxFuture<'_, std::result::Result<(), Self::Error>> {
        Box::pin(async move {
            let mut data = self.lock()?;
            for peer in peers {
                data.peer_infos
                    .entry(peer.id())
                    .or_insert_with(|| peer.clone())
                    .extend_info(&peer);
            }
            self.persist_locked(&data)
        })
    }

    fn updates_state(&self) -> BoxFuture<'_, std::result::Result<UpdatesState, Self::Error>> {
        Box::pin(async move { Ok(self.lock()?.updates_state.clone()) })
    }

    fn set_update_state(
        &self,
        update: UpdateState,
    ) -> BoxFuture<'_, std::result::Result<(), Self::Error>> {
        Box::pin(async move {
            let mut data = self.lock()?;
            match update {
                UpdateState::All(updates_state) => {
                    data.updates_state = updates_state;
                }
                UpdateState::Primary { pts, date, seq } => {
                    data.updates_state.pts = pts;
                    data.updates_state.date = date;
                    data.updates_state.seq = seq;
                }
                UpdateState::Secondary { qts } => {
                    data.updates_state.qts = qts;
                }
                UpdateState::Channel { id, pts } => {
                    data.updates_state.channels.retain(|c| c.id != id);
                    data.updates_state.channels.push(ChannelState { id, pts });
                }
            }
            self.persist_locked(&data)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn file_session_roundtrips_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tg.session");

        {
            let s = FileSession::open(&path).unwrap();
            s.set_home_dc_id(4).await.unwrap();
            s.set_update_state(UpdateState::Primary {
                pts: 42,
                date: 1700000000,
                seq: 7,
            })
            .await
            .unwrap();
            s.set_update_state(UpdateState::Channel { id: 999, pts: 12 })
                .await
                .unwrap();
        }

        let reloaded = FileSession::open(&path).unwrap();
        assert_eq!(reloaded.home_dc_id().unwrap(), 4);
        let st = reloaded.updates_state().await.unwrap();
        assert_eq!(st.pts, 42);
        assert_eq!(st.seq, 7);
        assert_eq!(st.channels.len(), 1);
        assert_eq!(st.channels[0].id, 999);
        assert_eq!(st.channels[0].pts, 12);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
