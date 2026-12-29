//! Sending, editing and reading the messages of public chats.

use super::Chats;
use crate::client::spaces::{Authors, PublicLogs};
use crate::error::Result;
use crate::objects::{
    AuthorStatus, ChatChanges, ChatContent, ChatCursor, ChatMessage, ChatMessageType,
    ChatMessageView, DirectChatInfo, Signed, SpaceAddress,
};
use crate::params;
use crate::protocol::method;
use uuid::Uuid;

impl<'a> Chats<'a> {
    /// Sends a message.
    ///
    /// # Errors
    ///
    /// Fails when the content is not valid, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn send(
        &self,
        chat: &SpaceAddress,
        content: ChatContent,
        reply_to: Option<Uuid>,
    ) -> Result<ChatMessage> {
        self.write(
            chat,
            ChatMessageType::Message,
            None,
            reply_to,
            Some(content),
        )
        .await
    }

    /// Edits an own message.
    ///
    /// # Errors
    ///
    /// Fails when the content is not valid, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn edit(
        &self,
        chat: &SpaceAddress,
        message_uuid: Uuid,
        content: ChatContent,
    ) -> Result<ChatMessage> {
        self.write(
            chat,
            ChatMessageType::Edit,
            Some(message_uuid),
            None,
            Some(content),
        )
        .await
    }

    /// Deletes an own message.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn delete_message(
        &self,
        chat: &SpaceAddress,
        message_uuid: Uuid,
    ) -> Result<ChatMessage> {
        self.write(
            chat,
            ChatMessageType::Delete,
            Some(message_uuid),
            None,
            None,
        )
        .await
    }

    /// Reacts to a message (an empty reaction takes it back).
    ///
    /// # Errors
    ///
    /// Fails when the reaction is too long, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn react(
        &self,
        chat: &SpaceAddress,
        message_uuid: Uuid,
        reaction: &str,
    ) -> Result<ChatMessage> {
        self.write(
            chat,
            ChatMessageType::Reaction,
            Some(message_uuid),
            None,
            Some(ChatContent::reaction(reaction)),
        )
        .await
    }

    /// Messages carrying files, newest first.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn list_files(
        &self,
        chat: &SpaceAddress,
        before: Option<i64>,
        limit: Option<i64>,
    ) -> Result<Vec<ChatMessageView>> {
        let views = self
            .origin(chat)
            .await?
            .call(
                method::CHATS_LIST_FILES,
                params! {"chat" => chat, "before" => before, "limit" => limit},
            )
            .await?;
        self.genuine(chat, views).await
    }

    /// The direct chats this account's server knows of.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn list_registered_direct(&self) -> Result<Vec<DirectChatInfo>> {
        self.client
            .call(method::CHATS_LIST_DIRECT, params! {})
            .await
    }

    /// A page of history before a position (`None`: the newest).
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn list_history(
        &self,
        chat: &SpaceAddress,
        before: Option<i64>,
        limit: i64,
    ) -> Result<Vec<ChatMessageView>> {
        let before = before.unwrap_or(i64::MAX);
        let views = self
            .origin(chat)
            .await?
            .call(
                method::CHATS_LIST_HISTORY,
                params! {"chat" => chat, "before" => before, "limit" => limit},
            )
            .await?;
        self.genuine(chat, views).await
    }

    /// A page of history after a position.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn list_history_after(
        &self,
        chat: &SpaceAddress,
        after: i64,
        limit: i64,
    ) -> Result<Vec<ChatMessageView>> {
        let views = self
            .origin(chat)
            .await?
            .call(
                method::CHATS_LIST_HISTORY,
                params! {"chat" => chat, "after" => after, "limit" => limit},
            )
            .await?;
        self.genuine(chat, views).await
    }

    /// A chat's changes after a position.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn list_changes(
        &self,
        chat: &SpaceAddress,
        after: i64,
        limit: i64,
    ) -> Result<ChatChanges> {
        let cursors = [ChatCursor {
            chat: chat.clone(),
            after,
        }];
        let changes: Vec<ChatChanges> = self
            .origin(chat)
            .await?
            .call(
                method::CHATS_LIST_CHANGES,
                params! {"cursors" => cursors, "limit" => limit},
            )
            .await?;
        let changes = changes
            .into_iter()
            .find(|c| c.chat == *chat)
            .unwrap_or_else(|| ChatChanges {
                chat: chat.clone(),
                entries: vec![],
                messages: vec![],
                cursor: after,
                more: false,
            });
        Ok(ChatChanges {
            messages: self.genuine(chat, changes.messages).await?,
            ..changes
        })
    }

    /// Messages by id.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn get_messages(
        &self,
        chat: &SpaceAddress,
        message_uuids: &[Uuid],
    ) -> Result<Vec<ChatMessageView>> {
        let views = self
            .origin(chat)
            .await?
            .call(
                method::CHATS_GET_MESSAGES,
                params! {"chat" => chat, "message_uuids" => message_uuids},
            )
            .await?;
        self.genuine(chat, views).await
    }

    /// Whether a view's author is proven, and its content, edit or deletion is the author's own.
    ///
    /// # Errors
    ///
    /// Fails when the account's data cannot be read.
    pub async fn verify(&self, view: &ChatMessageView) -> Result<bool> {
        if let Some(service) = &view.service {
            let chat = match (&service.entry, &service.roster) {
                (Some(entry), _) => &entry.chat,
                (None, Some(batch)) => &batch.chat,
                _ => return Ok(false),
            };
            let one = std::slice::from_ref(view);
            return Ok(!self.read_service_messages(chat, one).await?.is_empty());
        }
        let Some(message) = &view.message else {
            return Ok(false);
        };
        let status = self
            .status_of(&SpaceAddress::parse(&message.chat)?, view)
            .await?;
        Ok(status.is_some_and(AuthorStatus::is_proven))
    }

    /// What is known of a message's author, `None` when the view does not hold together.
    pub(super) async fn status_of(
        &self,
        chat: &SpaceAddress,
        view: &ChatMessageView,
    ) -> Result<Option<AuthorStatus>> {
        let (Some(message), edit) = (&view.message, view.edit.as_ref()) else {
            return Ok(None);
        };
        // an origin that withheld a message says so; one that claims a deletion must show the author's
        let deleted = view.deleted && !view.withheld;
        if !message.verify_signature() || (deleted && edit.is_none()) {
            return Ok(None);
        }
        let content = view.content.as_ref().filter(|_| !deleted);
        if let Some(content) = content
            && (!content.files().iter().all(|f| f.is_at(chat))
                || !edit.unwrap_or(message).matches_content(Some(content)))
        {
            return Ok(None);
        }
        let changed = edit.filter(|_| deleted || content.is_some());
        let kind = if deleted {
            ChatMessageType::Delete
        } else {
            ChatMessageType::Edit
        };
        if changed.is_some_and(|e| {
            e.kind != kind
                || e.target_uuid != Some(message.message_uuid)
                || e.chat != message.chat
                || e.author != message.author
                || !e.verify_signature()
        }) {
            return Ok(None);
        }
        let authors = Authors::new(self.client, chat);
        let mut status = authors
            .author_in(&message.author, &message.signer, message.time, &[])
            .await?;
        if let (Some(held), Some(edit)) = (status, changed) {
            status = authors
                .author_in(&edit.author, &edit.signer, edit.time, &[])
                .await?
                .map(|s| s.weaker(held));
        }
        match content {
            Some(content) => {
                self.witnessed(chat, status, content.log_head.as_ref())
                    .await
            }
            None => Ok(status),
        }
    }
}
