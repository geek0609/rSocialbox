//! Messages that are still being written, on every device of the account.

use super::{Chats, DRAFTS};
use crate::encoding::{Encoding, decode_typed, encode_typed};
use crate::error::Result;
use crate::objects::{ChatDraft, ChatMessage, ChatMessageType, SpaceAddress, is_direct_chat};
use crate::protocol::now_ms;
use std::collections::HashMap;
use uuid::Uuid;

impl Chats<'_> {
    /// Keeps what is being written in a chat (its address, or `direct:<id>`). Nothing written deletes the draft.
    ///
    /// # Errors
    ///
    /// Fails when `chat` is no chat, or the draft cannot be stored.
    pub async fn save_draft(&self, chat: &str, text: &str, reply_to: Option<Uuid>) -> Result<()> {
        if !is_direct_chat(chat) {
            SpaceAddress::parse(chat)?;
        }
        if text.is_empty() && reply_to.is_none() {
            return self.delete_draft(chat).await.map(drop);
        }
        let draft = ChatDraft {
            text: (!text.is_empty()).then(|| text.to_owned()),
            reply_to_uuid: reply_to,
            modified: now_ms(),
        };
        let value = encode_typed(Encoding::Msgpack, &draft)?;
        self.client.sync().put(DRAFTS, chat, value).await
    }

    /// What is being written in a chat.
    ///
    /// # Errors
    ///
    /// Fails when it cannot be read.
    pub async fn get_draft(&self, chat: &str) -> Result<Option<ChatDraft>> {
        let value = self.client.sync().get(DRAFTS, chat).await?;
        value
            .map(|v| decode_typed(Encoding::Msgpack, &v))
            .transpose()
    }

    /// Every draft, by chat.
    ///
    /// # Errors
    ///
    /// Fails when they cannot be read.
    pub async fn list_drafts(&self) -> Result<HashMap<String, ChatDraft>> {
        let drafts = self.client.sync().get_all(DRAFTS).await?;
        drafts
            .into_iter()
            .map(|(chat, v)| Ok((chat, decode_typed(Encoding::Msgpack, &v)?)))
            .collect()
    }

    /// Deletes a chat's draft, and whether there was one.
    ///
    /// # Errors
    ///
    /// Fails when it cannot be deleted.
    pub async fn delete_draft(&self, chat: &str) -> Result<bool> {
        self.client.sync().delete(DRAFTS, chat).await
    }

    /// The message was sent, so a draft that cannot be removed now must not fail it.
    pub(super) async fn drop_sent_draft(&self, message: &ChatMessage) {
        if message.kind == ChatMessageType::Message
            && let Ok(Some(_)) = self.get_draft(&message.chat).await
        {
            let _ = self.delete_draft(&message.chat).await;
        }
    }
}
