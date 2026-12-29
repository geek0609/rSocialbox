//! Direct chats: their keys, deliveries, pulls and signals.

use super::messages::{ChatContent, ChatMessage};
use super::views::ChatEnvelope;
use crate::crypto::SEAL_OVERHEAD;
use crate::encoding::Bytes;
use crate::objects::{Alias, PeerAddress};
use crate::protocol::now_ms;
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use uuid::Uuid;

/// A direct chat as the server lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectChatInfo {
    /// The chat (16 bytes).
    pub chat_uuid: Uuid,
    /// The other account.
    pub peer: PeerAddress,
    /// When it was created, in milliseconds since the Unix epoch.
    #[serde(default)]
    pub created: i64,
}

/// One key of a direct chat.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectKey {
    /// The epoch, from 1.
    pub epoch: i64,
    /// The 32 byte key.
    pub key: Bytes,
    /// When this account's devices took the key, 0 when unknown (records written before it was kept).
    #[serde(default)]
    pub taken: i64,
}

impl std::fmt::Debug for DirectKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectKey")
            .field("epoch", &self.epoch)
            .field("taken", &self.taken)
            .finish_non_exhaustive()
    }
}

/// A direct chat, kept in the `chats.direct` sync collection.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectChat {
    /// The chat (16 bytes).
    pub chat_uuid: Uuid,
    /// The other account.
    pub peer: PeerAddress,
    /// The chat's keys by epoch, the newest last.
    #[serde(default)]
    pub keys: Vec<DirectKey>,
    /// `pending`, `active`, `declined` or `closed`.
    pub state: String,
    /// Whether this account started it.
    #[serde(default)]
    pub initiator: bool,
    /// When it was created, in milliseconds since the Unix epoch.
    #[serde(default)]
    pub created: i64,
    /// Identity of another network.
    pub alias: Option<Alias>,
    /// The first epoch whose key is kept, 0 for all of them.
    #[serde(default)]
    pub floor: i64,
}

impl DirectChat {
    /// Waiting for the peer.
    pub const PENDING: &'static str = "pending";
    /// Both talk.
    pub const ACTIVE: &'static str = "active";
    /// The peer declined.
    pub const DECLINED: &'static str = "declined";
    /// This account closed the chat.
    pub const CLOSED: &'static str = "closed";

    /// The most keys kept for one epoch: both participants may rekey at once, and each key is kept so every event opens.
    pub const MAX_EPOCH_KEYS: usize = 8;

    /// How long a device seals under one key before it rekeys the chat (Telegram's secret chats use a week).
    pub const REKEY_AFTER_MS: i64 = 24 * 60 * 60 * 1000;

    /// How many events one device seals under one key before it rekeys the chat.
    pub const REKEY_AFTER_EVENTS: u32 = 100;
    /// How long a replaced key is kept, for events still under way.
    pub const KEEP_REPLACED_MS: i64 = 30 * 24 * 60 * 60 * 1000;

    /// The key an epoch seals under: the lowest of its keys, so both participants agree when they rekeyed at once.
    #[must_use]
    pub fn key(&self, epoch: i64) -> Option<&[u8]> {
        self.candidates(epoch).into_iter().min()
    }

    /// Every key known for an epoch, for opening events sealed under any of them.
    #[must_use]
    pub fn candidates(&self, epoch: i64) -> Vec<&[u8]> {
        self.keys
            .iter()
            .filter(|k| k.epoch == epoch)
            .map(|k| k.key.0.as_slice())
            .collect()
    }

    /// The newest epoch and the key it seals under.
    #[must_use]
    pub fn current(&self) -> Option<DirectKey> {
        let epoch = self.keys.iter().map(|k| k.epoch).max()?;
        let key = self.key(epoch)?;
        self.keys
            .iter()
            .find(|k| k.epoch == epoch && k.key.0 == key)
            .cloned()
    }

    /// Whether the current key is older than the rekey policy allows (sealed events are counted by the caller).
    #[must_use]
    pub fn key_expired(&self, now: i64) -> bool {
        self.current()
            .is_some_and(|k| k.taken > 0 && now - k.taken >= Self::REKEY_AFTER_MS)
    }

    /// The chat with one more key, taken now.
    #[must_use]
    pub fn with_key(self, epoch: i64, key: &[u8]) -> Self {
        self.with_direct_key(DirectKey {
            epoch,
            key: Bytes(key.to_vec()),
            taken: now_ms(),
        })
    }

    fn with_direct_key(mut self, key: DirectKey) -> Self {
        let held = self.candidates(key.epoch);
        if key.epoch >= self.floor
            && held.len() < Self::MAX_EPOCH_KEYS
            && !held.contains(&key.key.as_slice())
        {
            self.keys.push(key);
            self.keys
                .sort_by(|a, b| a.epoch.cmp(&b.epoch).then_with(|| a.key.0.cmp(&b.key.0)));
        }
        self
    }

    fn with_floor(mut self, floor: i64) -> Self {
        self.floor = floor;
        self.keys.retain(|k| k.epoch >= floor);
        self
    }

    /// The chat without the keys that were replaced long enough ago.
    #[must_use]
    pub fn without_old_keys(self, now: i64) -> Self {
        let old = |k: &&DirectKey| k.taken > 0 && now - k.taken > Self::KEEP_REPLACED_MS;
        let next = self.keys.iter().filter(old).map(|k| k.epoch).max();
        match (next, self.keys.first()) {
            (Some(next), Some(first)) if next > first.epoch => self.with_floor(next),
            _ => self,
        }
    }

    /// With another state.
    #[must_use]
    pub fn with_state(self, state: &str) -> Self {
        Self {
            state: state.to_owned(),
            ..self
        }
    }

    /// Merged with another device's copy: every key of both, and the further state.
    #[must_use]
    pub fn merge(self, other: &DirectChat) -> Self {
        let rank = |s: &str| match s {
            Self::PENDING => 0,
            Self::ACTIVE => 1,
            Self::DECLINED | Self::CLOSED => 2,
            _ => -1,
        };
        let state = if rank(&other.state) > rank(&self.state) {
            other.state.clone()
        } else {
            self.state.clone()
        };
        let floor = self.floor.max(other.floor);
        other
            .keys
            .iter()
            .cloned()
            .fold(self.with_floor(floor), Self::with_direct_key)
            .with_state(&state)
    }
}

/// The outcome of one direct delivery.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectChatResult {
    /// The envelope's event.
    pub event_uuid: Uuid,
    /// Whether the recipient's server stored it (or already had it).
    #[serde(default)]
    pub delivered: bool,
    /// The error code when refused, 0 otherwise.
    #[serde(default)]
    pub error: i32,
    /// The error's description, may be `None`.
    pub message: Option<String>,
}

/// A direct envelope a host relays to another host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectDelivery {
    /// The recipient, an account of the receiving server.
    pub recipient: PeerAddress,
    /// The sender, an account of the delivering server.
    pub sender: PeerAddress,
    /// The sealed envelope.
    pub envelope: ChatEnvelope,
}

/// A direct chat event (sealed in an envelope).
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectEvent {
    /// The signed message (`chat` is `direct:<hex chat id>`).
    pub message: ChatMessage,
    /// Its content, `None` for deletions and read markers.
    #[serde(default, with = "crate::encoding::content::optional")]
    pub content: Option<ChatContent>,
}

/// A direct chat event whose epoch key is or will be deleted, kept opened.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeptDirectEvent {
    /// Its envelope, without the sealed bytes once it was opened.
    pub envelope: ChatEnvelope,
    /// The event, `None` while no key opened it.
    pub event: Option<DirectEvent>,
}

impl KeptDirectEvent {
    /// The kept form of an opened envelope.
    #[must_use]
    pub fn opened(envelope: &ChatEnvelope, event: DirectEvent) -> Self {
        Self {
            envelope: ChatEnvelope {
                sealed: Bytes::default(),
                ..envelope.clone()
            },
            event: Some(event),
        }
    }

    /// An envelope no key opened yet.
    #[must_use]
    pub fn sealed(envelope: ChatEnvelope) -> Self {
        Self {
            envelope,
            event: None,
        }
    }
}

/// Direct envelopes pulled from the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectPull {
    /// The envelopes, oldest first.
    #[serde(default)]
    pub envelopes: Vec<ChatEnvelope>,
    /// Where to continue.
    #[serde(default)]
    pub cursor: i64,
    /// Whether another page follows.
    #[serde(default)]
    pub more: bool,
    /// Oldest position still kept.
    #[serde(default)]
    pub floor: i64,
}

/// Largest sealed direct signal.
pub const MAX_DIRECT_SIGNAL: usize = 8 + 8192 + SEAL_OVERHEAD;
/// Most direct signals per call.
pub const MAX_DIRECT_SIGNALS_PER_CALL: usize = 256;

/// A direct chat signal relayed between hosts.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectSignal {
    /// The account that signals, of the delivering domain.
    pub sender: PeerAddress,
    /// The account of the receiving server.
    pub recipient: PeerAddress,
    /// The direct chat.
    pub chat_uuid: Uuid,
    /// What the signal says, such as typing.
    #[serde(rename = "type")]
    pub kind: Option<String>,
    /// The signal, sealed under the chat's key.
    pub sealed: Bytes,
}

impl DirectSignal {
    /// Whether it is well formed.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        !self.sealed.is_empty()
            && self.sealed.len() <= MAX_DIRECT_SIGNAL
            && crate::objects::is_optional_label(self.kind.as_deref(), 32)
    }
}
