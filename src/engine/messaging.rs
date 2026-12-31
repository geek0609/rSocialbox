//! A signed-in client's mail and direct chats. They need the account's local history: receiving a direct message lets
//! the server forget it, so it is kept on this device first.

use super::api::{ChatMessageEntry, DirectChatEntry, MailEntry, MailSent, Object, OpenedMail};
use crate::client::history::LocalHistory;
use crate::client::inbox::{MailDraft, MailboxEntry, OpenedMessage};
use crate::objects::{ChatContent, PeerAddress, parse_direct_chat, stream};
use crate::{Error, Result, SocialboxClient, StandardError};
use std::collections::BTreeMap;
use std::path::PathBuf;
use tokio::sync::{Mutex, MutexGuard};
use uuid::Uuid;

/// How many kept direct events are read back when the history opens.
const MAX_RESTORED: usize = 10_000;

pub(crate) struct Messaging {
    client: SocialboxClient,
    directory: PathBuf,
    /// Whether it was closed. Held while the history opens, closes or takes messages in.
    closed: Mutex<bool>,
}

impl Messaging {
    pub(crate) fn new(client: SocialboxClient, directory: PathBuf) -> Self {
        Self {
            client,
            directory,
            closed: Mutex::new(false),
        }
    }

    /// The account's history, opened the first time.
    async fn open(&self) -> Result<(LocalHistory, MutexGuard<'_, bool>)> {
        let closed = self.closed.lock().await;
        if *closed {
            return Err(Error::Closed);
        }
        if let Some(history) = self.client.history() {
            return Ok((history, closed));
        }
        let history = self.client.open_history(&self.directory).await?;
        let restored = if history.is_unlocked() {
            let chats = self.client.chats();
            chats.restore_kept(MAX_RESTORED, i64::MAX).await.map(drop)
        } else {
            let problem = history.problem().unwrap_or_default();
            Err(Error::invalid(format!(
                "the local history does not open: {problem}"
            )))
        };
        if let Err(e) = restored {
            // the next request tries again
            let _ = history.close().await;
            return Err(e);
        }
        Ok((history, closed))
    }

    /// Writes the history and lets go of it.
    pub(crate) async fn close(&self) -> Result<()> {
        *self.closed.lock().await = true;
        match self.client.history() {
            Some(history) => history.close().await,
            None => Ok(()),
        }
    }

    pub(crate) async fn sync_mail(&self) -> Result<Object> {
        drop(self.open().await?);
        let entries = self.client.inbox().sync().await?;
        Ok(mail_entries(&entries))
    }

    pub(crate) async fn list_mail(&self) -> Result<Object> {
        Ok(mail_entries(&self.client.inbox().list_entries().await))
    }

    async fn mail(&self, delivery_uuid: Uuid) -> Result<OpenedMessage> {
        drop(self.open().await?);
        let inbox = self.client.inbox();
        let entries = inbox.list_entries().await;
        let entry = entries
            .iter()
            .find(|e| e.item.delivery_uuid == delivery_uuid)
            .ok_or_else(|| {
                Error::protocol(
                    StandardError::NotFound,
                    "no such mail is known here: send syncMail first",
                )
            })?;
        inbox.open(entry).await
    }

    pub(crate) async fn open_mail(&self, delivery_uuid: Uuid) -> Result<Object> {
        let opened = self.mail(delivery_uuid).await?;
        let mut message = opened.message;
        message.items = opened.items;
        Ok(Object::OpenedMail(Box::new(OpenedMail {
            entry: MailEntry::from(&opened.entry),
            message,
            mail: opened.mail,
        })))
    }

    pub(crate) async fn send_mail(&self, draft: &MailDraft) -> Result<Object> {
        drop(self.open().await?);
        let sent = self.client.inbox().send(draft).await?;
        Ok(Object::MailSent(MailSent {
            message_uuid: sent.message_uuid,
            sent_delivery_uuid: sent.sent_delivery_uuid,
            results: sent.results,
        }))
    }

    pub(crate) async fn answer_invitation(
        &self,
        delivery_uuid: Uuid,
        accept: bool,
    ) -> Result<Object> {
        let message = self.mail(delivery_uuid).await?;
        // the future is large
        let chat = Box::pin(self.client.chats().answer(&message, accept)).await?;
        Ok(Object::ChatAnswered { chat })
    }

    pub(crate) async fn start_direct(&self, peer: &PeerAddress) -> Result<Object> {
        drop(self.open().await?);
        let chat = self.client.chats().start_direct(peer, None).await?;
        Ok(Object::DirectChat(DirectChatEntry::from(&chat)))
    }

    pub(crate) async fn list_direct(&self) -> Result<Object> {
        let chats = self.client.chats().list_direct_chats().await?;
        Ok(Object::DirectChats {
            chats: chats.iter().map(DirectChatEntry::from).collect(),
        })
    }

    pub(crate) async fn get_direct(&self, chat_uuid: Uuid) -> Result<Object> {
        drop(self.open().await?);
        let view = self.client.chats().direct(&chat_uuid).await?;
        let view = view.ok_or_else(|| {
            Error::protocol(StandardError::NotFound, "no such direct chat is known here")
        })?;
        Ok(Object::DirectChatView {
            chat: DirectChatEntry::from(&view.chat),
            messages: view
                .messages
                .into_iter()
                .filter_map(ChatMessageEntry::of)
                .collect(),
            read_markers: view
                .read_markers
                .into_iter()
                .map(|(peer, message)| (peer.to_string(), message))
                .collect(),
        })
    }

    pub(crate) async fn sync_direct(&self) -> Result<Object> {
        let (history, _open) = self.open().await?;
        // chats another device accepted
        self.client.sync().pull().await?;
        history.keep_direct_pages().await?;
        let mut messages = Vec::new();
        // without a kept position nothing would hold back what the server may forget, and nothing arrived either
        if history.cursors().contains_key(stream::DIRECT) {
            let mut changed: BTreeMap<Uuid, Vec<Uuid>> = BTreeMap::new();
            for message in self.client.chats().sync_direct().await? {
                if let Some(chat) = parse_direct_chat(&message.chat) {
                    let shown = message.target_uuid.unwrap_or(message.message_uuid);
                    changed.entry(chat).or_default().push(shown);
                }
            }
            for (chat, shown) in changed {
                let Some(view) = self.client.chats().direct(&chat).await? else {
                    continue;
                };
                messages.extend(
                    view.messages
                        .into_iter()
                        .filter_map(ChatMessageEntry::of)
                        .filter(|m| shown.contains(&m.message.message_uuid)),
                );
            }
        }
        Ok(Object::ChatMessages { messages })
    }

    pub(crate) async fn send_direct(
        &self,
        chat_uuid: Uuid,
        content: ChatContent,
        reply_to: Option<Uuid>,
    ) -> Result<Object> {
        drop(self.open().await?);
        let chats = self.client.chats();
        let message = chats.send_direct(&chat_uuid, content, reply_to).await?;
        Ok(Object::ChatMessage { message })
    }
}

fn mail_entries(entries: &[MailboxEntry]) -> Object {
    Object::MailEntries {
        entries: entries.iter().map(MailEntry::from).collect(),
    }
}
