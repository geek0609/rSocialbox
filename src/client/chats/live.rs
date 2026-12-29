//! Live chat updates and typing signals.

use super::Chats;
use crate::client::spaces::{PrivateSpaces, Space};
use crate::client::updates::{StreamList, StreamTarget};
use crate::client::{StreamProver, StreamUpdate};
use crate::crypto::SigningKeyPair;
use crate::crypto::spaces as space_crypto;
use crate::encoding::{Bytes, from_value};
use crate::error::{Error, Result, StandardError};
use crate::locks::Lock;
use crate::objects::{
    ChatChanges, ChatEnvelope, ChatLive, ChatMessageType, ChatSignal, ChatTyping, PeerAddress,
    SealedRecord, Signed, SpaceAddress, SpaceType, UpdatePage, direct_chat, parse_direct_chat,
    stream,
};
use crate::params;
use crate::protocol::{constant, method, now_ms};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use uuid::Uuid;

/// A message counts as ending a typist's typing this much before the typing began (clocks differ).
const MESSAGE_SLACK: i64 = 2_000;

/// Who is typing in each chat.
#[derive(Debug, Default)]
pub struct ChatTypists {
    chats: Mutex<HashMap<String, HashMap<PeerAddress, Typing>>>,
}

/// One typist's signal, in milliseconds since the Unix epoch.
#[derive(Debug, Clone, Copy)]
struct Typing {
    since: i64,
    expires: i64,
}

impl ChatTypists {
    /// Notes a typing signal; true when the typist just started.
    pub fn typing(&self, chat: &str, who: &PeerAddress, ttl: i64) -> bool {
        let now = now_ms();
        let mut chats = self.chats.locked();
        let typists = chats.entry(chat.to_owned()).or_default();
        let previous = typists.get(who).copied();
        let started = previous.is_none_or(|t| t.expires <= now);
        let since = if started {
            now
        } else {
            previous.map_or(now, |t| t.since)
        };
        typists.insert(
            who.clone(),
            Typing {
                since,
                expires: now + ttl,
            },
        );
        started
    }

    /// A typist sent a message at a time: it stopped typing.
    pub fn stopped(&self, chat: &str, who: &PeerAddress, time: i64) -> bool {
        let mut chats = self.chats.locked();
        let Some(typists) = chats.get_mut(chat) else {
            return false;
        };
        match typists.get(who) {
            Some(t) if time >= t.since - MESSAGE_SLACK => typists.remove(who).is_some(),
            _ => false,
        }
    }

    /// Who is typing, longest first.
    pub fn typists(&self, chat: &str) -> Vec<PeerAddress> {
        let now = now_ms();
        let mut chats = self.chats.locked();
        let Some(typists) = chats.get_mut(chat) else {
            return vec![];
        };
        typists.retain(|_, t| t.expires > now);
        if typists.is_empty() {
            chats.remove(chat);
            return vec![];
        }
        let mut entries: Vec<_> = typists.iter().map(|(p, t)| (t.since, p.clone())).collect();
        entries.sort();
        entries.into_iter().map(|(_, p)| p).collect()
    }

    /// When the soonest typist of a chat expires (0: none).
    pub fn next_expiry(&self, chat: &str) -> i64 {
        self.chats
            .locked()
            .get(chat)
            .and_then(|typists| typists.values().map(|t| t.expires).min())
            .unwrap_or(0)
    }
}

/// What a live chat subscription delivers.
#[derive(Debug, Clone)]
pub enum ChatLiveEvent {
    /// New messages, sealed records or direct envelopes.
    Live(ChatLive),
    /// Someone types (opened and checked).
    Signal(ChatSignal),
    /// A chat's stream started over: read it again.
    Reset(String),
    /// A group chat's call started, ended or changed: read it again with [`crate::client::P2p::get_call`].
    Call(SpaceAddress),
}

/// Live updates of a set of chats (and the direct stream), from every server they live on.
pub struct ChatLiveStream {
    rx: mpsc::UnboundedReceiver<ChatLiveEvent>,
    tasks: Vec<JoinHandle<()>>,
}

impl std::fmt::Debug for ChatLiveStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChatLiveStream").finish_non_exhaustive()
    }
}

impl ChatLiveStream {
    /// The next update; `None` once every stream stopped.
    pub async fn next(&mut self) -> Option<ChatLiveEvent> {
        self.rx.recv().await
    }
}

impl Drop for ChatLiveStream {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Chats<'_> {
    /// Follows chats live (and this account's direct stream when `direct`); each server's streams resume after reconnects.
    /// A server that cannot be reached is tried again, and its chats are reset once it answers.
    ///
    /// # Errors
    ///
    /// Fails when a private chat's session cannot be opened.
    pub async fn subscribe_live(
        &self,
        chats: &[SpaceAddress],
        direct: bool,
    ) -> Result<ChatLiveStream> {
        let mut targets: Vec<StreamTarget> = Vec::new();
        let mut public: BTreeMap<String, StreamList> = BTreeMap::new();
        for chat in chats {
            if !chat.is_private() {
                public
                    .entry(chat.domain().to_owned())
                    .or_default()
                    .push((chat.to_string(), None));
                continue;
            }
            let session = self.private_session(chat).await?;
            let opened = session.clone();
            let prover: StreamProver = Arc::new(move |stream: String, method: &'static str| {
                let session = session.clone();
                Box::pin(async move {
                    session
                        .proof(method, &space_crypto::digest_container(&stream), false)
                        .await
                        .map(Some)
                })
            });
            targets.push(StreamTarget {
                open: Box::new(move || {
                    let session = opened.clone();
                    Box::pin(async move { session.client().await })
                }),
                streams: vec![(chat.to_string(), None)],
                prover: Some(prover),
            });
        }
        for (domain, streams) in public {
            let client = self.client.clone();
            targets.push(StreamTarget {
                open: Box::new(move || {
                    let (client, domain) = (client.clone(), domain.clone());
                    Box::pin(async move { client.for_domain(&domain).await })
                }),
                streams,
                prover: None,
            });
        }
        if direct {
            let client = self.client.clone();
            targets.push(StreamTarget {
                open: Box::new(move || {
                    let client = client.clone();
                    Box::pin(async move { Ok(client) })
                }),
                streams: vec![(stream::DIRECT.to_owned(), None)],
                prover: None,
            });
        }
        let (out, rx) = mpsc::unbounded_channel();
        let tasks = targets
            .into_iter()
            .map(|target| {
                let (client, out) = (self.client.clone(), out.clone());
                tokio::spawn(async move {
                    let (mut updates, missed) = target.start().await;
                    for stream in missed {
                        let _ = out.send(ChatLiveEvent::Reset(stream));
                    }
                    while let Some(update) = updates.next().await {
                        let event = match update {
                            StreamUpdate::Page(page)
                                if page.signal.as_ref().is_some_and(ChatSignal::is_call) =>
                            {
                                SpaceAddress::parse(&page.stream)
                                    .ok()
                                    .map(ChatLiveEvent::Call)
                            }
                            StreamUpdate::Page(page)
                                if page
                                    .signal
                                    .as_ref()
                                    .is_some_and(|s| s.kind == ChatSignal::ENDED) =>
                            {
                                // the origin ended the subscription: the space's keys were replaced
                                if let Ok(chat) = SpaceAddress::parse(&page.stream) {
                                    let _ = client.chats().private_state(&chat).await;
                                    updates.resubscribe();
                                }
                                None
                            }
                            StreamUpdate::Page(page) if page.signal.is_some() => client
                                .chats()
                                .accept_signal(&page)
                                .await
                                .map(ChatLiveEvent::Signal),
                            StreamUpdate::Page(page) => client
                                .chats()
                                .deliver_live(page)
                                .await
                                .ok()
                                .flatten()
                                .map(ChatLiveEvent::Live),
                            StreamUpdate::Reset(stream) => Some(ChatLiveEvent::Reset(stream)),
                            StreamUpdate::Event(_) => None,
                        };
                        if let Some(event) = event
                            && out.send(event).is_err()
                        {
                            return;
                        }
                    }
                })
            })
            .collect();
        Ok(ChatLiveStream { rx, tasks })
    }

    async fn deliver_live(&self, page: UpdatePage) -> Result<Option<ChatLive>> {
        if page.items.is_empty() {
            return Ok(None);
        }
        let mut live = ChatLive {
            chat: page.stream.clone(),
            cursor: page.cursor,
            messages: vec![],
            records: vec![],
            envelopes: vec![],
        };
        if page.stream == stream::DIRECT {
            live.envelopes = page
                .items
                .into_iter()
                .map(from_value::<ChatEnvelope>)
                .collect::<Result<_>>()?;
        } else if SpaceAddress::parse(&page.stream)?.is_private() {
            live.records = page
                .items
                .into_iter()
                .map(from_value::<SealedRecord>)
                .collect::<Result<_>>()?;
        } else {
            let changes: ChatChanges = from_value(
                page.items
                    .into_iter()
                    .next()
                    .ok_or_else(|| Error::invalid("empty page"))?,
            )?;
            for message in changes
                .messages
                .iter()
                .filter_map(|v| v.message.as_ref())
                .filter(|m| m.kind == ChatMessageType::Message)
            {
                self.state()
                    .typists
                    .stopped(&page.stream, &message.author, message.time);
            }
            live.messages = changes.messages;
        }
        Ok(Some(live))
    }

    /// Opens and checks a page's typing signal and notes the typist; `None` when it does not hold.
    pub async fn accept_signal(&self, page: &UpdatePage) -> Option<ChatSignal> {
        let signal = page.signal.as_ref()?;
        let opened = self
            .open_signal(&page.stream, signal)
            .await
            .ok()
            .flatten()?;
        if opened.kind != ChatSignal::TYPING {
            return None;
        }
        let from = opened.from.as_ref()?;
        self.state()
            .typists
            .typing(&opened.chat, from, constant::CHATS_TYPING_TTL_MS);
        Some(opened)
    }

    async fn open_signal(&self, stream: &str, signal: &ChatSignal) -> Result<Option<ChatSignal>> {
        let chat = &signal.chat;
        let (from, time) = if stream == stream::DIRECT {
            let (Some(direct_uuid), Some(sealed)) =
                (parse_direct_chat(chat), signal.sealed.as_ref())
            else {
                return Ok(None);
            };
            let Some(direct) = self.get_direct(&direct_uuid).await? else {
                return Ok(None);
            };
            let Some(key) = direct.key(space_crypto::signal_epoch(sealed)?) else {
                return Ok(None);
            };
            let typing = space_crypto::open_signal(key, chat, sealed)?;
            if typing.from != direct.peer
                || self.client.contacts().is_blocked(&typing.from).await?
                || !self.is_signed_typing(chat, &typing).await?
            {
                return Ok(None);
            }
            (typing.from, typing.time)
        } else if SpaceAddress::parse(stream)?.is_private() {
            let Some(sealed) = signal.sealed.as_ref().filter(|_| stream == chat) else {
                return Ok(None);
            };
            let session = self.private_session(&SpaceAddress::parse(stream)?).await?;
            let epoch = space_crypto::signal_epoch(sealed)?;
            let Some(secrets) = session
                .secrets()
                .await
                .into_iter()
                .find(|s| s.epoch == epoch)
            else {
                return Ok(None);
            };
            let key =
                space_crypto::signal_key(SpaceType::Chat, session.nonce(), epoch, &secrets.member);
            let typing = space_crypto::open_signal(&key, chat, sealed)?;
            if !self.is_signed_typing(chat, &typing).await? {
                return Ok(None);
            }
            (typing.from, typing.time)
        } else {
            let Some(from) = signal.from.clone().filter(|_| stream == chat) else {
                return Ok(None);
            };
            (from, now_ms())
        };
        let now = now_ms();
        let skew = constant::MAX_CLOCK_SKEW_MS;
        if from == self.own_address()?
            || time > now + skew
            || time < now - constant::CHATS_TYPING_TTL_MS - skew
        {
            return Ok(None);
        }
        Ok(Some(ChatSignal {
            chat: chat.clone(),
            from: Some(from),
            kind: signal.kind.clone(),
            sealed: signal.sealed.clone(),
        }))
    }

    async fn is_signed_typing(&self, chat: &str, typing: &ChatTyping) -> Result<bool> {
        Ok(typing.chat == chat
            && typing.kind == ChatSignal::TYPING
            && typing.verify_signature()
            && self
                .client
                .contacts()
                .signed_by_session(&typing.from, &typing.signer, typing.time, false)
                .await?)
    }

    /// Tells a group chat this account is typing.
    ///
    /// # Errors
    ///
    /// Fails when the chat's key is missing, or the signal cannot be sent.
    pub async fn typing(&self, chat: &SpaceAddress) -> Result<()> {
        let name = chat.to_string();
        if !chat.is_private() {
            return self
                .origin(chat)
                .await?
                .call::<bool>(method::CHATS_SIGNAL, params! {"chat" => name})
                .await
                .map(|_| ());
        }
        let session = self.private_session(chat).await?;
        let current = session.current().await;
        let key = space_crypto::signal_key(
            SpaceType::Chat,
            session.nonce(),
            current.epoch,
            &current.member,
        );
        let typing = ChatTyping::create(
            &name,
            &self.own_address()?,
            ChatSignal::TYPING,
            self.typing_key()?,
        );
        let sealed = Bytes(space_crypto::seal_signal(
            &key,
            &name,
            current.epoch,
            &typing,
        )?);
        let proof = session
            .proof(
                method::CHATS_SIGNAL,
                &space_crypto::digest_container(&name),
                false,
            )
            .await?;
        session
            .client()
            .await?
            .call::<bool>(
                method::CHATS_SIGNAL,
                params! {"chat" => name, "sealed" => sealed, "proof" => proof},
            )
            .await
            .map(|_| ())
    }

    /// Tells a direct chat's peer this account is typing.
    ///
    /// # Errors
    ///
    /// Fails when the chat is not known, or the signal cannot be sent.
    pub async fn typing_direct(&self, chat_uuid: &Uuid) -> Result<()> {
        let chat = self.require_active(chat_uuid).await?;
        let key = chat
            .current()
            .ok_or_else(|| Error::invalid("The direct chat has no key"))?;
        let name = direct_chat(chat_uuid);
        let typing = ChatTyping::create(
            &name,
            &self.own_address()?,
            ChatSignal::TYPING,
            self.typing_key()?,
        );
        let sealed = Bytes(space_crypto::seal_signal(
            &key.key.0, &name, key.epoch, &typing,
        )?);
        self.client
            .call::<bool>(
                method::CHATS_SIGNAL,
                params! {"chat_uuid" => chat_uuid, "sealed" => sealed},
            )
            .await
            .map(|_| ())
    }

    fn typing_key(&self) -> Result<&SigningKeyPair> {
        self.client.identity_key().ok_or_else(|| {
            Error::protocol(
                StandardError::Unauthorized,
                "Only a session of the account signs its typing signals",
            )
        })
    }

    /// How often to send typing signals while typing, in milliseconds.
    pub const TYPING_INTERVAL_MS: i64 = constant::CHATS_TYPING_TTL_MS * 2 / 3;

    /// Who is typing in a chat, longest first.
    #[must_use]
    pub fn get_typists(&self, chat: &str) -> Vec<PeerAddress> {
        self.state().typists.typists(chat)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typists_expire_and_stop() {
        let typists = ChatTypists::default();
        let alice = PeerAddress::parse("alice@coffee.com").unwrap();
        let bob = PeerAddress::parse("bob@coffee.com").unwrap();
        assert!(typists.typing("c", &alice, 60_000));
        assert!(!typists.typing("c", &alice, 60_000));
        typists.typing("c", &bob, -1);
        assert_eq!(typists.typists("c"), vec![alice.clone()]);
        assert!(typists.stopped("c", &alice, now_ms()));
        assert!(typists.typists("c").is_empty());
    }
}
