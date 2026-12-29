//! Direct chats: two accounts, end-to-end sealed envelopes relayed by their servers.

mod handoffs;
mod keys;
mod messages;
mod receive;

use super::{CACHE_CAPACITY, Chats, DIRECT, DIRECT_START_GRACE};
use crate::client::inbox::{MailDraft, to_map};
use crate::client::spaces::Space;
use crate::crypto::spaces as space_crypto;
use crate::crypto::{KEY_LENGTH, uuid_v7};
use crate::encoding::{Bytes, Encoding, decode_typed, from_value};
use crate::error::{Error, Result, StandardError};
use crate::locks::Lock;
use crate::objects::{
    Alias, ChatInvite, ChatMessageType, ChatMessageView, ChatType, DirectChat, DirectKey,
    InboxMessageType, PeerAddress, SpaceRole, TrustGrant, TrustScope, direct_chat,
};
use crate::params;
use crate::protocol::{constant, method, now_ms};
use crate::verify::{ChatCache, ChatCacheSnapshot};
pub(crate) use receive::arrival_id;
use std::collections::BTreeMap;
use std::time::Duration;
use uuid::Uuid;

/// A direct chat with its cached messages and the read markers of both sides.
#[derive(Debug, Clone)]
pub struct DirectChatView {
    /// The direct chat.
    pub chat: DirectChat,
    /// The cached messages, oldest first.
    pub messages: Vec<ChatMessageView>,
    /// The newest message each side read.
    pub read_markers: BTreeMap<PeerAddress, Uuid>,
}

impl DirectChatView {
    /// The alias the chat shows as its other side, with the name and picture of the newest message that speaks for it.
    /// Always show the bot with it.
    #[must_use]
    pub fn alias(&self) -> Option<&Alias> {
        let alias = self.chat.alias.as_ref()?;
        self.messages
            .iter()
            .rev()
            .filter_map(|m| m.content.as_ref()?.alias.as_ref())
            .find(|shown| Alias::is_same(Some(shown), Some(alias)))
            .or(Some(alias))
    }
}

fn is_young(chat_uuid: &Uuid) -> bool {
    let Some((secs, nanos)) = chat_uuid.get_timestamp().map(|t| t.to_unix()) else {
        return false;
    };
    let age = now_ms() - (secs as i64 * 1000 + i64::from(nanos / 1_000_000));
    (-constant::MAX_CLOCK_SKEW_MS..DIRECT_START_GRACE).contains(&age)
}

impl Chats<'_> {
    /// Starts a direct chat with an account (or returns the open one), optionally speaking for an alias (bots only). Each
    /// alias is its own conversation, whatever name and picture it shows.
    ///
    /// A bot starts chats only with accounts that handed it a grant, and those with an alias only where the grant has the
    /// `chats` scope. Without that scope the account answers the invitation.
    ///
    /// # Errors
    ///
    /// Fails for an anonymous session, when the peer has no encryption key or does not take chats from this account, or
    /// as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn start_direct(
        &self,
        peer: &PeerAddress,
        alias: Option<Alias>,
    ) -> Result<DirectChat> {
        if alias.as_ref().is_some_and(|a| !a.is_well_formed()) {
            return Err(Error::invalid("The alias is malformed"));
        }
        let me = self.own_address()?;
        if *peer == me || peer.is_host() {
            return Err(Error::invalid("A direct chat is with another account"));
        }
        self.client.contacts().remember(peer).await?;
        let alias_key = alias.as_ref().map(Alias::key);
        let existing = self
            .list_direct_chats_with(peer)
            .await?
            .into_iter()
            .find(|c| {
                (c.state == DirectChat::ACTIVE || c.state == DirectChat::PENDING)
                    && Alias::is_same(c.alias.as_ref(), alias.as_ref())
            });
        if let Some(existing) = existing {
            let canonical = if alias.is_none() {
                self.direct_with(peer).await?
            } else {
                None
            };
            return Ok(canonical.unwrap_or(existing));
        }
        let grant = if me.is_bot() {
            self.client.contacts().held(peer).await?
        } else {
            None
        };
        let chat_uuid = uuid_v7();
        let key = space_crypto::generate_chat_key();
        if let Some(other) = self
            .register_direct(chat_uuid, peer, alias_key.as_ref(), grant.as_ref())
            .await?
        {
            return Ok(other);
        }
        let chat = DirectChat {
            chat_uuid,
            peer: peer.clone(),
            keys: vec![DirectKey {
                epoch: 1,
                key: Bytes(key.to_vec()),
                taken: now_ms(),
            }],
            state: if grant.is_some_and(|g| g.has(TrustScope::Chats)) {
                DirectChat::ACTIVE
            } else {
                DirectChat::PENDING
            }
            .into(),
            initiator: true,
            created: now_ms(),
            alias: alias.clone(),
            floor: 0,
        };
        self.put_direct(&chat).await?;
        let invite = ChatInvite {
            kind: ChatType::Direct,
            chat: None,
            chat_uuid: Some(chat_uuid),
            key: Some(Bytes(key.to_vec())),
            epoch: 1,
            nonce: None,
            secrets: vec![],
            host_keys: vec![],
            log_head: None,
            role: Some(SpaceRole::Member),
            owner_secret: None,
            inviter: Some(me.clone()),
            alias,
            permissions: vec![],
        };
        let draft = MailDraft::of(
            InboxMessageType::ChatInvite,
            vec![peer.clone()],
            to_map(&invite)?,
        );
        self.client.inbox().send(&draft).await?;
        Ok(chat)
    }

    /// Registers a new direct chat with the server; returns the chat another device of the account has with the peer,
    /// when there is one. A registration no device knows of, or of a declined chat, is closed first.
    async fn register_direct(
        &self,
        chat_uuid: Uuid,
        peer: &PeerAddress,
        alias_key: Option<&String>,
        grant: Option<&TrustGrant>,
    ) -> Result<Option<DirectChat>> {
        let mut attempt = 1;
        loop {
            let opened = self
                .client
                .call::<bool>(
                    method::CHATS_OPEN_DIRECT,
                    params! {"chat_uuid" => chat_uuid, "peer" => peer, "alias_key" => alias_key, "grant" => grant},
                )
                .await;
            let Err(e) = opened else { return Ok(None) };
            let registered = if e.is(StandardError::Conflict) {
                e.data("chat_uuid")
                    .and_then(|v| from_value::<Uuid>(v.clone()).ok())
            } else {
                None
            };
            let Some(other) = registered else {
                return Err(e);
            };
            let mut known = self.get_direct(&other).await?;
            if known.is_none() && is_young(&other) {
                known = self.await_direct(&other).await?;
                if known.is_none() {
                    return Err(Error::protocol(
                        StandardError::Conflict,
                        "Another device of the account is starting this chat; try again shortly",
                    ));
                }
            }
            if let Some(k) = known.filter(|k| k.state != DirectChat::DECLINED) {
                return Ok(Some(k));
            }
            if attempt >= 4 {
                return Err(e);
            }
            attempt += 1;
            self.client
                .call::<bool>(method::CHATS_CLOSE_DIRECT, params! {"chat_uuid" => other})
                .await?;
        }
    }

    async fn await_direct(&self, chat_uuid: &Uuid) -> Result<Option<DirectChat>> {
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            self.client.sync().invalidate();
            if let Some(known) = self.get_direct(chat_uuid).await? {
                return Ok(Some(known));
            }
        }
        Ok(None)
    }

    pub(super) async fn join_direct(
        &self,
        peer: &PeerAddress,
        invite: &ChatInvite,
    ) -> Result<String> {
        let (Some(chat_uuid), Some(key)) = (invite.chat_uuid, invite.key.as_ref()) else {
            return Err(Error::forbidden("The invitation carries no chat"));
        };
        if key.0.len() != KEY_LENGTH || invite.epoch < 1 {
            return Err(Error::forbidden("The invitation carries no chat"));
        }
        if invite
            .alias
            .as_ref()
            .is_some_and(|a| !a.is_well_formed() || !Alias::may_use(peer))
        {
            return Err(Error::forbidden(
                "The invitation speaks for an alias, which only bots do",
            ));
        }
        let alias_key = invite.alias.as_ref().map(Alias::key);
        self.client.call::<bool>(method::CHATS_OPEN_DIRECT, params! {"chat_uuid" => chat_uuid, "peer" => peer, "alias_key" => alias_key, "accept" => true}).await?;
        let chat = DirectChat {
            chat_uuid,
            peer: peer.clone(),
            keys: vec![DirectKey {
                epoch: invite.epoch,
                key: key.clone(),
                taken: now_ms(),
            }],
            state: DirectChat::ACTIVE.into(),
            initiator: false,
            created: now_ms(),
            alias: invite.alias.clone(),
            floor: 0,
        };
        self.put_direct(&chat).await?;
        self.write_direct(&chat, ChatMessageType::Join, None, None, None)
            .await?;
        Ok(direct_chat(&chat_uuid))
    }

    /// Every direct chat.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn list_direct_chats(&self) -> Result<Vec<DirectChat>> {
        self.client
            .sync()
            .get_all(DIRECT)
            .await?
            .values()
            .map(|v| decode_typed(Encoding::Msgpack, v))
            .collect()
    }

    /// The direct chats with an account, oldest first.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn list_direct_chats_with(&self, peer: &PeerAddress) -> Result<Vec<DirectChat>> {
        let mut chats: Vec<DirectChat> = self
            .list_direct_chats()
            .await?
            .into_iter()
            .filter(|c| c.peer == *peer)
            .collect();
        chats.sort_by_key(|c| c.created);
        Ok(chats)
    }

    /// The canonical active direct chat with an account (both sides pick the same one).
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn direct_with(&self, peer: &PeerAddress) -> Result<Option<DirectChat>> {
        Ok(self
            .list_direct_chats_with(peer)
            .await?
            .into_iter()
            .filter(|c| c.alias.is_none() && c.state == DirectChat::ACTIVE)
            .min_by(|a, b| a.chat_uuid.as_bytes().cmp(b.chat_uuid.as_bytes())))
    }

    /// Every direct chat of one conversation: those with the peer under any address it held, and the same alias.
    ///
    /// # Errors
    ///
    /// Fails when the chats or contacts cannot be read.
    pub async fn list_conversation(&self, chat_uuid: &Uuid) -> Result<Vec<DirectChat>> {
        let Some(chat) = self.get_direct(chat_uuid).await? else {
            return Ok(vec![]);
        };
        let contact = self.client.contacts().get(&chat.peer).await?;
        let held = contact.map(|c| c.addresses).unwrap_or_default();
        let mut chats = self.list_direct_chats().await?;
        chats.retain(|c| {
            (c.peer == chat.peer || held.contains(&c.peer))
                && Alias::is_same(c.alias.as_ref(), chat.alias.as_ref())
        });
        Ok(chats)
    }

    fn with_cache<T>(&self, chat: &str, f: impl FnOnce(&mut ChatCache) -> T) -> T {
        let mut caches = self.state().caches.locked();
        f(caches
            .entry(chat.to_owned())
            .or_insert_with(|| ChatCache::new(CACHE_CAPACITY)))
    }

    /// A direct chat's cached messages, to keep them across runs.
    #[must_use]
    pub fn export_direct(&self, chat_uuid: &Uuid) -> ChatCacheSnapshot {
        self.with_cache(&direct_chat(chat_uuid), |c| c.export())
    }

    /// Closes a direct chat for this account: its server stops taking the chat's events, and every device forgets it
    /// (with its keys, so what it held is readable only from exports made before).
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or as the sync store
    /// does.
    pub async fn close_direct(&self, chat_uuid: &Uuid) -> Result<()> {
        self.client
            .call::<bool>(
                method::CHATS_CLOSE_DIRECT,
                params! {"chat_uuid" => chat_uuid},
            )
            .await?;
        self.client
            .sync()
            .delete(DIRECT, &chat_uuid.to_string())
            .await?;
        self.state().caches.locked().remove(&direct_chat(chat_uuid));
        Ok(())
    }

    /// Restores a direct chat's cached messages.
    pub fn restore_direct(&self, chat_uuid: &Uuid, snapshot: &ChatCacheSnapshot) {
        self.with_cache(&direct_chat(chat_uuid), |c| c.restore(snapshot));
    }

    /// A direct chat and its cached messages.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn direct(&self, chat_uuid: &Uuid) -> Result<Option<DirectChatView>> {
        let Some(chat) = self.get_direct(chat_uuid).await? else {
            return Ok(None);
        };
        let (messages, read_markers) = self.with_cache(&direct_chat(chat_uuid), |c| {
            (c.views(None), c.read_markers().clone())
        });
        Ok(Some(DirectChatView {
            chat,
            messages,
            read_markers,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::ChatContent;

    #[test]
    fn a_chat_shows_its_alias_as_the_newest_message_does() {
        let alias = |address: &str, name: &str| Alias {
            address: address.into(),
            name: Some(name.into()),
            network: Some("telegram".into()),
            picture: None,
        };
        let message = |alias| ChatMessageView {
            message: None,
            content: Some(ChatContent {
                alias,
                ..ChatContent::text("hi")
            }),
            edit: None,
            seq: 0,
            deleted: false,
            removed: false,
            pinned: false,
            reactions: BTreeMap::new(),
            modseq: 0,
            withheld: false,
            service: None,
            author: None,
        };
        let mut view = DirectChatView {
            chat: DirectChat {
                chat_uuid: uuid_v7(),
                peer: PeerAddress::parse("bridge.bot@coffee.com").unwrap(),
                keys: vec![],
                state: DirectChat::ACTIVE.into(),
                alias: Some(alias("@john", "John")),
                initiator: false,
                floor: 0,
                created: 0,
            },
            messages: vec![],
            read_markers: BTreeMap::new(),
        };
        let name = |v: &DirectChatView| v.alias().and_then(|a| a.name.clone());
        assert_eq!(name(&view).as_deref(), Some("John"));
        view.messages = vec![
            message(Some(alias("@john", "Johnny"))),
            message(Some(alias("@mallory", "Mallory"))),
            message(None),
        ];
        assert_eq!(name(&view).as_deref(), Some("Johnny"));
        view.chat.alias = None;
        assert_eq!(name(&view), None);
    }
}
