//! Renewing direct chat keys, and noticing that the peer's account is gone.

use crate::client::chats::Chats;
use crate::client::spaces::Space;
use crate::crypto::spaces as space_crypto;
use crate::error::{Error, Result};
use crate::locks::Lock;
use crate::objects::{ChatContent, ChatMessageType, DirectChat};
use crate::protocol::now_ms;
use uuid::Uuid;

impl Chats<'_> {
    /// Starts the direct chat's next epoch with a secret sealed to both accounts; returns the new epoch.
    ///
    /// # Errors
    ///
    /// Fails when the chat is not active, or an account cannot be resolved.
    pub async fn rekey_direct(&self, chat_uuid: &Uuid) -> Result<i64> {
        let chat = self.require_active(chat_uuid).await?;
        let current = chat
            .current()
            .ok_or_else(|| Error::not_found("The direct chat has no key"))?;
        let epoch = current.epoch + 1;
        let secret = space_crypto::generate_chat_key();
        let me = self.own_address()?;
        let own = self.client.resolve_own_state().await?;
        let peer = self
            .client
            .contacts()
            .resolve_fresh(&chat.peer, true)
            .await?;
        let mut seals = Vec::with_capacity(2);
        for (account, state) in [(&me, &own), (&chat.peer, &peer)] {
            let generation = state
                .current_generation()
                .ok_or_else(|| Error::crypto(format!("{account} has no encryption key")))?;
            let seal = space_crypto::seal_rekey(chat_uuid, epoch, account, generation, &secret)?;
            seals.push(seal);
        }
        let key = space_crypto::rekey(&current.key, chat_uuid, epoch, &secret);
        let content = ChatContent {
            seals,
            epoch,
            ..Default::default()
        };
        self.write_direct(&chat, ChatMessageType::Rekey, None, None, Some(content))
            .await?;
        self.put_direct(&chat.with_key(epoch, &key)).await?;
        Ok(epoch)
    }

    /// Rekeys every active direct chat in the background, after this account's own keys changed.
    pub fn rekey_direct_chats(&self) {
        let client = self.client.clone();
        tokio::spawn(async move {
            let chats = client.chats();
            for chat in chats.list_direct_chats().await.unwrap_or_default() {
                if chat.state == DirectChat::ACTIVE {
                    chats.try_rekey(&chat.chat_uuid).await;
                }
            }
        });
    }

    /// A rekey that fails is tried again when the next one is due.
    async fn try_rekey(&self, chat_uuid: &Uuid) {
        if let Ok(Some(chat)) = self.get_direct(chat_uuid).await
            && !self.is_peer_gone(&chat).await.unwrap_or(true)
        {
            let _ = self.rekey_direct(chat_uuid).await;
        }
    }

    /// Deletes the keys of epochs that were replaced a month ago, once the local history holds what they opened.
    ///
    /// # Errors
    ///
    /// Fails when the chats or the history cannot be read or written.
    pub async fn expire_direct_keys(&self) -> Result<()> {
        let now = now_ms();
        let mut due = self.list_direct_chats().await?;
        due.retain(|c| c.clone().without_old_keys(now) != *c);
        if due.is_empty() {
            return Ok(());
        }
        if let Some(history) = self.client.history() {
            history.open_sealed_direct().await?;
        }
        for chat in due {
            self.put_direct(&chat.without_old_keys(now)).await?;
        }
        Ok(())
    }

    /// Whether the peer's account no longer exists.
    ///
    /// # Errors
    ///
    /// Fails when the contacts cannot be read.
    pub async fn is_peer_gone(&self, chat: &DirectChat) -> Result<bool> {
        let peer = self.client.contacts().get(&chat.peer).await?;
        Ok(peer.is_some_and(|c| c.is_gone()))
    }

    /// Asks the peer's server again, so that its contact says whether it still exists.
    pub(super) async fn check_peer(&self, chat: &DirectChat) -> Result<bool> {
        let _ = self.client.contacts().resolve_fresh(&chat.peer, true).await;
        self.is_peer_gone(chat).await
    }

    /// Counts an event sealed under the chat's current key and, once the key reached its age or event limit, rekeys
    /// the chat in the background, so a stolen key opens a bounded stretch of the chat. A failed rekey is tried again
    /// with the next event.
    pub(super) fn rekey_when_due(&self, chat: &DirectChat, epoch: i64) {
        let due = {
            let mut counts = self.state().sealed.locked();
            let count = counts.entry(chat.chat_uuid).or_insert((epoch, 0));
            if count.0 != epoch {
                *count = (epoch, 0);
            }
            count.1 += 1;
            let due = count.1 >= DirectChat::REKEY_AFTER_EVENTS || chat.key_expired(now_ms());
            if due {
                // one rekey at a time; the count starts over under the next epoch
                count.1 = 0;
            }
            due
        };
        if due {
            let client = self.client.clone();
            let chat_uuid = chat.chat_uuid;
            tokio::spawn(async move {
                client.chats().try_rekey(&chat_uuid).await;
            });
        }
    }
}
