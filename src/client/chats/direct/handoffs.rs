//! Handing direct events a session missed from one of the account's devices to another.

use super::receive::arrival_id;
use crate::client::chats::{Chats, HANDOFF};
use crate::client::history::HANDOFF_LIFETIME;
use crate::crypto::uuid_v7;
use crate::encoding::{Encoding, decode_typed, encode_typed};
use crate::error::{Error, Result, StandardError};
use crate::locks::Lock;
use crate::objects::{ChatMessage, FileReference, KeptDirectEvent, stream};
use crate::protocol::now_ms;
use serde::{Deserialize, Serialize};

const MAX_REQUESTED_EVENTS: usize = 10_000;

/// A request of a session that missed direct envelopes, answered by another session with a file of them.
#[serde_with::skip_serializing_none]
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Handoff {
    session: String,
    after: Option<i64>,
    /// The arrival ids of the events asked for, instead of everything after a position.
    pub(super) events: Option<Vec<String>>,
    #[serde(default)]
    pub(super) created: i64,
    file: Option<FileReference>,
}

impl Chats<'_> {
    fn session_id(&self) -> Result<String> {
        self.client
            .session_info()
            .map(|s| s.session_uuid.to_string())
            .ok_or_else(|| Error::protocol(StandardError::Unauthorized, "not signed in"))
    }

    pub(super) async fn request_handoff(&self, after: i64) -> Result<()> {
        self.request(Some(after), None).await
    }

    /// Asks the account's other devices for direct events by their arrival ids.
    pub(crate) async fn request_events(&self, ids: &[String]) -> Result<()> {
        let events = ids.iter().take(MAX_REQUESTED_EVENTS).cloned().collect();
        self.request(None, Some(events)).await
    }

    async fn request(&self, after: Option<i64>, events: Option<Vec<String>>) -> Result<()> {
        let request = Handoff {
            session: self.session_id()?,
            after,
            events,
            created: now_ms(),
            file: None,
        };
        let value = encode_typed(Encoding::Msgpack, &request)?;
        self.client
            .sync()
            .put(HANDOFF, &uuid_v7().to_string(), value)
            .await
    }

    /// Answers other sessions' handoff requests with the direct envelopes this session still holds; returns how many.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the local
    /// history cannot be read.
    pub async fn answer_handoffs(&self) -> Result<usize> {
        let mine = self.session_id()?;
        let mut answered = 0;
        for (id, value) in self.client.sync().get_all(HANDOFF).await? {
            let Ok(request) = decode_typed::<Handoff>(Encoding::Msgpack, &value) else {
                continue;
            };
            if request.created > 0 && now_ms() - request.created > HANDOFF_LIFETIME {
                let files = self.client.files();
                files.drop_handoff(HANDOFF, &id, &value).await?;
                continue;
            }
            if request.file.is_some() || request.session == mine {
                continue;
            }
            let envelopes = self.kept_events(&request)?;
            if envelopes.is_empty() {
                continue;
            }
            let data = encode_typed(Encoding::Msgpack, &envelopes)?;
            let entry = self
                .client
                .files()
                .upload_bytes(&data, "chat-handoff", "application/octet-stream", None)
                .await?;
            let answer = Handoff {
                file: Some(entry.reference.clone()),
                ..request
            };
            let encoded = encode_typed(Encoding::Msgpack, &answer)?;
            let files = self.client.files();
            let stands = files
                .answer_handoff(HANDOFF, &id, encoded, &entry, |current| {
                    decode_typed::<Handoff>(Encoding::Msgpack, current)
                        .map_or(true, |standing| standing.file.is_some())
                })
                .await?;
            answered += usize::from(stands);
        }
        Ok(answered)
    }

    /// The direct events this device holds of those a request asks for.
    fn kept_events(&self, request: &Handoff) -> Result<Vec<KeptDirectEvent>> {
        let after = request.after.unwrap_or(-1);
        let wanted = |event: &KeptDirectEvent| match &request.events {
            Some(ids) => ids.contains(&arrival_id(&event.envelope)),
            None => event.envelope.seq > after,
        };
        let mut envelopes: Vec<KeptDirectEvent> = {
            let relayed = self.state().relayed.locked();
            relayed.iter().filter(|e| wanted(e)).cloned().collect()
        };
        let incomplete = match &request.events {
            Some(ids) => envelopes.len() < ids.len(),
            None => envelopes.first().is_none_or(|e| e.envelope.seq > after + 1),
        };
        // what this run of the device did not see itself comes from the history it kept on disk
        if let Some(history) = self.client.history()
            && incomplete
            && history.has(stream::DIRECT)?
        {
            let kept = history.with_archive(stream::DIRECT, |a| a.latest())?;
            let mut kept: Vec<KeptDirectEvent> = kept
                .iter()
                .filter_map(|r| r.object().ok().flatten())
                .filter(wanted)
                .collect();
            if kept.len() > envelopes.len() {
                kept.sort_by_key(|e| e.envelope.seq);
                envelopes = kept;
            }
        }
        Ok(envelopes)
    }

    /// Applies the envelopes other sessions handed this one; returns the messages applied.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or as the sync store
    /// does.
    pub async fn complete_handoffs(&self) -> Result<Vec<ChatMessage>> {
        let mut position = self.state().direct.lock().await;
        let mine = self.session_id()?;
        let mut applied = Vec::new();
        for (id, value) in self.client.sync().get_all(HANDOFF).await? {
            let Ok(request) = decode_typed::<Handoff>(Encoding::Msgpack, &value) else {
                continue;
            };
            let Some(file) = request.file.filter(|_| request.session == mine) else {
                continue;
            };
            let envelopes: Vec<KeptDirectEvent> = decode_typed(
                Encoding::Msgpack,
                &self.client.files().download_bytes(&file).await?,
            )?;
            applied.extend(
                self.apply_envelopes(envelopes.clone(), &mut position, false)
                    .await?,
            );
            if let Some(history) = self.client.history() {
                history.keep_direct(envelopes)?;
            }
            // the entry is read first, deleting the file takes it along
            let files = self.client.files();
            let entry = files.get_entry(file.host(), &file.file_uuid).await?;
            files.delete(&[file.file_uuid]).await?;
            if let Some(entry) = entry {
                files.delete_entry(&entry).await?;
            }
            self.client.sync().delete(HANDOFF, &id).await?;
        }
        Ok(applied)
    }
}
