//! Read positions and chat subscriptions.

use super::{Chats, READ, READ_INTERVAL};
use crate::client::spaces::{Following, PrivateSpaces};
use crate::encoding::{Encoding, decode_typed, encode_typed};
use crate::error::Result;
use crate::locks::Lock;
use crate::objects::{AccountLogHead, ChatSubscription, PeerAddress, SpaceAddress, SpaceRole};
use crate::protocol::now_ms;
use crate::verify::space_roles::SpaceState;
use uuid::Uuid;

impl<'a> Chats<'a> {
    /// Marks a chat read up to a position (writes are spaced out; the newest position wins).
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written.
    pub async fn mark_read(&self, chat: &str, position: i64) -> Result<()> {
        if position <= self.get_read(chat).await? {
            return Ok(());
        }
        self.client.notifications().dismiss_read(chat, position);
        let now = now_ms();
        let last = self
            .state()
            .read_written
            .locked()
            .get(chat)
            .copied()
            .unwrap_or(0);
        let pending = self.state().pending_reads.locked().contains_key(chat);
        if now - last >= READ_INTERVAL && !pending {
            self.state()
                .read_written
                .locked()
                .insert(chat.to_owned(), now);
            return self.write_read(chat, position).await;
        }
        let first = {
            let mut reads = self.state().pending_reads.locked();
            let first = !reads.contains_key(chat);
            let held = reads.entry(chat.to_owned()).or_insert(0);
            *held = (*held).max(position);
            first
        };
        if first {
            let wait = (last + READ_INTERVAL - now).max(0) as u64;
            let client = self.client.clone();
            let chat = chat.to_owned();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
                let _ = client.chats().flush_read(&chat).await;
            });
        }
        Ok(())
    }

    /// Whether an account may alert about a chat: a member of a private one, or a public one's own server.
    pub(crate) async fn may_alert(
        &self,
        chat: &SpaceAddress,
        sender: &PeerAddress,
    ) -> Result<bool> {
        if self.subscription(chat).await?.is_none() {
            return Ok(false);
        }
        if !chat.is_private() {
            return Ok(sender.is_host() && sender.domain() == chat.domain());
        }
        let state = self.private_state(chat).await?;
        Ok(!sender.is_host()
            && matches!(
                state.role_of(Some(sender)),
                SpaceRole::Owner | SpaceRole::Admin | SpaceRole::Member
            ))
    }

    /// The position of a group chat's message, 0 when it is gone.
    pub(crate) async fn position_of(
        &self,
        chat: &SpaceAddress,
        message_uuid: &Uuid,
    ) -> Result<i64> {
        let views = if chat.is_private() {
            self.read_private(chat).await?.messages
        } else {
            self.get_messages(chat, &[*message_uuid]).await?
        };
        Ok(views
            .iter()
            .filter(|v| !v.deleted)
            .find(|v| {
                v.message
                    .as_ref()
                    .is_some_and(|m| m.message_uuid == *message_uuid)
            })
            .map_or(0, |v| v.seq))
    }

    pub(super) async fn flush_read(&self, chat: &str) -> Result<()> {
        let Some(position) = self.state().pending_reads.locked().remove(chat) else {
            return Ok(());
        };
        self.state()
            .read_written
            .locked()
            .insert(chat.to_owned(), now_ms());
        let written = self.write_read(chat, position).await;
        if written.is_err() {
            let mut reads = self.state().pending_reads.locked();
            let held = reads.entry(chat.to_owned()).or_insert(0);
            *held = (*held).max(position);
        }
        written
    }

    async fn write_read(&self, chat: &str, position: i64) -> Result<()> {
        let stored =
            |v: Option<&[u8]>| v.and_then(|v| decode_typed::<i64>(Encoding::Msgpack, v).ok());
        if stored(self.client.sync().get(READ, chat).await?.as_deref())
            .is_some_and(|s| s >= position)
        {
            return Ok(());
        }
        let next = encode_typed(Encoding::Msgpack, &position)?;
        self.client
            .sync()
            .update(READ, chat, |current| {
                if stored(current).is_some_and(|s| s >= position) {
                    current.map(<[u8]>::to_vec)
                } else {
                    Some(next.clone())
                }
            })
            .await
            .map(|_| ())
    }

    /// How far a chat was read.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn get_read(&self, chat: &str) -> Result<i64> {
        let stored = match self.client.sync().get(READ, chat).await? {
            Some(v) => decode_typed::<i64>(Encoding::Msgpack, &v)?,
            None => 0,
        };
        Ok(stored.max(
            self.state()
                .pending_reads
                .locked()
                .get(chat)
                .copied()
                .unwrap_or(0),
        ))
    }
}

impl ChatSubscription {
    pub(super) fn followed(chat: &SpaceAddress, log_head: Option<AccountLogHead>) -> Self {
        Self {
            chat: chat.clone(),
            added: now_ms(),
            log_head,
            nonce: None,
            secrets: vec![],
            owner_secret: None,
        }
    }
}
