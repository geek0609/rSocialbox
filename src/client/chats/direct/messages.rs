//! Writing in direct chats: messages, edits, reactions and read markers.

use crate::client::chats::Chats;
use crate::client::spaces::Space;
use crate::crypto::spaces as space_crypto;
use crate::encoding::Received;
use crate::error::{Error, Result, StandardError};
use crate::objects::{
    ChatCall, ChatContent, ChatMessage, ChatMessageType, DirectChat, DirectChatResult, DirectEvent,
    PeerAddress, direct_chat,
};
use crate::params;
use crate::protocol::method;
use crate::verify::chat_rules;
use std::collections::BTreeSet;
use uuid::Uuid;

impl Chats<'_> {
    /// Writes the record of a call of the chat that ended: the calling device writes it, so call history reaches every
    /// device and export of the chat like any message.
    ///
    /// # Errors
    ///
    /// Fails when the chat is not known or its key is missing, or the event cannot be sent.
    pub async fn record_direct_call(
        &self,
        chat_uuid: &Uuid,
        call: ChatCall,
    ) -> Result<ChatMessage> {
        self.write_direct(
            &self.require_active(chat_uuid).await?,
            ChatMessageType::Call,
            None,
            None,
            Some(ChatContent::for_call(call)),
        )
        .await
    }

    /// Sends a direct message. The account that started the chat may write before the peer accepts; its server holds
    /// those messages and delivers them once the peer did.
    ///
    /// # Errors
    ///
    /// Fails when the chat is not known or not open for writing, the content is not valid, or the event cannot be sent.
    pub async fn send_direct(
        &self,
        chat_uuid: &Uuid,
        content: ChatContent,
        reply_to: Option<Uuid>,
    ) -> Result<ChatMessage> {
        self.write_direct(
            &self.require_writable(chat_uuid).await?,
            ChatMessageType::Message,
            None,
            reply_to,
            Some(content),
        )
        .await
    }

    /// Edits an own direct message.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::send_direct`] does.
    pub async fn edit_direct(
        &self,
        chat_uuid: &Uuid,
        message_uuid: Uuid,
        content: ChatContent,
    ) -> Result<ChatMessage> {
        self.write_direct(
            &self.require_writable(chat_uuid).await?,
            ChatMessageType::Edit,
            Some(message_uuid),
            None,
            Some(content),
        )
        .await
    }

    /// Deletes an own direct message.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::send_direct`] does.
    pub async fn delete_direct(&self, chat_uuid: &Uuid, message_uuid: Uuid) -> Result<ChatMessage> {
        self.write_direct(
            &self.require_writable(chat_uuid).await?,
            ChatMessageType::Delete,
            Some(message_uuid),
            None,
            None,
        )
        .await
    }

    /// Reacts to a direct message.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::send_direct`] does.
    pub async fn react_direct(
        &self,
        chat_uuid: &Uuid,
        message_uuid: Uuid,
        reaction: &str,
    ) -> Result<ChatMessage> {
        let content = ChatContent::reaction(reaction);
        self.write_direct(
            &self.require_active(chat_uuid).await?,
            ChatMessageType::Reaction,
            Some(message_uuid),
            None,
            Some(content),
        )
        .await
    }

    /// Tells the peer how far this account read.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::send_direct`] does.
    pub async fn mark_read_direct(
        &self,
        chat_uuid: &Uuid,
        message_uuid: Uuid,
    ) -> Result<ChatMessage> {
        self.write_direct(
            &self.require_active(chat_uuid).await?,
            ChatMessageType::Read,
            Some(message_uuid),
            None,
            None,
        )
        .await
    }

    pub(super) async fn write_direct(
        &self,
        chat: &DirectChat,
        kind: ChatMessageType,
        target: Option<Uuid>,
        reply_to: Option<Uuid>,
        mut content: Option<ChatContent>,
    ) -> Result<ChatMessage> {
        if let Some(content) = &mut content {
            // sent as it is now, not as it was read
            content.received = Received::default();
        }
        let gone = || {
            let text = format!("The account {} no longer exists", chat.peer);
            Error::protocol(StandardError::PeerNotFound, text)
        };
        if self.is_peer_gone(chat).await? && self.check_peer(chat).await? {
            return Err(gone());
        }
        let message = ChatMessage::create(
            &direct_chat(&chat.chat_uuid),
            &self.own_address()?,
            kind,
            target,
            reply_to,
            content.as_ref(),
            self.session_key()?,
        )?;
        if target.is_some()
            && self
                .with_cache(&message.chat, |c| c.target(target))
                .is_none()
        {
            Box::pin(self.sync_direct()).await?;
        }
        let participants: BTreeSet<PeerAddress> = [self.own_address()?, chat.peer.clone()].into();
        let known = self.with_cache(&message.chat, |c| c.target(target));
        if let Some(refusal) =
            chat_rules::check_direct(&participants, &message, content.as_ref(), known.as_ref())
                .filter(|_| kind != ChatMessageType::Join)
        {
            return Err(Error::forbidden(refusal));
        }
        let key = chat
            .current()
            .ok_or_else(|| Error::not_found("The direct chat has no key"))?;
        let envelope = space_crypto::seal_event(
            &key.key.0,
            &chat.chat_uuid,
            key.epoch,
            &DirectEvent {
                message: message.clone(),
                content,
            },
        )?;
        let params = params! {"envelopes" => [envelope]};
        let results: Vec<DirectChatResult> = self
            .client
            .call_kept(self.client, method::CHATS_SEND_DIRECT, params)
            .await?;
        if let Some(first) = results.first().filter(|r| r.error != 0) {
            let error = match StandardError::from_code(i64::from(first.error)) {
                StandardError::Unknown => StandardError::RecipientRejected,
                e => e,
            };
            let checked = error == StandardError::RecipientNotFound;
            if (checked && self.check_peer(chat).await?) || self.is_peer_gone(chat).await? {
                return Err(gone());
            }
            return Err(Error::protocol(
                error,
                first.message.clone().unwrap_or_default(),
            ));
        }
        if kind != ChatMessageType::Rekey && kind != ChatMessageType::Join {
            self.rekey_when_due(chat, key.epoch);
        }
        self.drop_sent_draft(&message).await;
        Ok(message)
    }

    /// A chat this account may write in: an active one, or one it started that still waits for the peer.
    async fn require_writable(&self, chat_uuid: &Uuid) -> Result<DirectChat> {
        match self.get_direct(chat_uuid).await? {
            Some(chat) if chat.initiator && chat.state == DirectChat::PENDING => Ok(chat),
            _ => self.require_active(chat_uuid).await,
        }
    }

    pub(crate) async fn require_active(&self, chat_uuid: &Uuid) -> Result<DirectChat> {
        self.get_direct(chat_uuid)
            .await?
            .filter(|c| c.state == DirectChat::ACTIVE)
            .ok_or_else(|| Error::not_found("No such active direct chat"))
    }
}
