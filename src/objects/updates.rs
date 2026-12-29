//! Sync records, update streams, events, pages and small shared objects.

use super::PeerAddress;
use crate::encoding::{Bytes, LpWriter, Value};
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;

/// A write of `syncPut`.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncWrite {
    /// The opaque identifier of the record.
    pub record_id: Bytes,
    /// Revision expected on the server (0 for new).
    pub expected_revision: i64,
    /// The root secret generation the value is sealed under.
    pub generation: i64,
    /// Sealed value (absent deletes).
    pub value: Option<Bytes>,
}

/// What a `syncPut` changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncChange {
    /// The opaque identifier of the record.
    pub record_id: Bytes,
    /// The record's revision after the change.
    pub revision: i64,
    /// The modification sequence of its last change. It only grows, so a client can ask for what changed after one it knows.
    pub modseq: i64,
}

/// A stored sync record.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncRecord {
    /// The opaque identifier, `MAC(index_key, collection || name)`.
    pub record_id: Bytes,
    /// The revision, starting at 1 and increasing by one per write.
    pub revision: i64,
    /// The root secret generation the value is sealed under.
    #[serde(default)]
    pub generation: i64,
    /// Sealed value (absent: a tombstone).
    pub value: Option<Bytes>,
    /// The modification sequence of its last change. It only grows, so a client can ask for what changed after one it knows.
    #[serde(default)]
    pub modseq: i64,
}

/// A page with a cursor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(bound(deserialize = "T: serde::de::DeserializeOwned"))]
pub struct CursorPage<T> {
    /// The page's items.
    #[serde(default = "Vec::new")]
    pub items: Vec<T>,
    /// Cursor after the last item.
    #[serde(default)]
    pub cursor: i64,
    /// Whether another page follows.
    #[serde(default)]
    pub more: bool,
    /// Whether the client must start over.
    #[serde(default)]
    pub reset: bool,
}

/// A numbered page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(bound(deserialize = "T: serde::de::DeserializeOwned"))]
pub struct Page<T> {
    /// The page's items.
    #[serde(default = "Vec::new")]
    pub items: Vec<T>,
    /// The page's number.
    #[serde(default)]
    pub page: i64,
    /// Whether another page follows.
    #[serde(default)]
    pub more: bool,
}

/// Account event types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[allow(missing_docs)]
pub enum EventType {
    #[serde(rename = "account.log")]
    AccountLog,
    #[serde(rename = "files.changed")]
    FilesChanged,
    #[serde(rename = "inbox.settings")]
    InboxSettings,
    #[serde(rename = "inbox.delivery")]
    InboxDelivery,
    #[serde(rename = "chats.delivery")]
    ChatDelivery,
    #[serde(rename = "boards.changed")]
    BoardChanged,
    #[serde(rename = "bots.press")]
    BotsPress,
    /// The account's erasure was scheduled or cancelled; data `{erase_at}`, 0 once cancelled.
    #[serde(rename = "settings.erase")]
    SettingsErase,
    /// A profile field, the picture or anything else `peersResolve` answers with changed. No data: resolve the account
    /// again.
    #[serde(rename = "profile.changed")]
    ProfileChanged,
    /// The account's reach settings, password or one-time passwords changed. No data.
    #[serde(rename = "settings.changed")]
    SettingsChanged,
    #[serde(other, rename = "unknown.unknown")]
    Unknown,
}

/// An account event (items of the `account` stream).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    /// Id (the stream position).
    pub id: i64,
    /// What happened.
    #[serde(rename = "type")]
    pub kind: EventType,
    /// Details the event type defines.
    #[serde(default)]
    pub data: Option<Value>,
    /// When it was created, in milliseconds since the Unix epoch.
    #[serde(default)]
    pub created: i64,
}

/// A position in one update stream.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdateCursor {
    /// The stream, which is `account`, `inbox`, `sync`, `direct`, a space's address, or an account's address after
    /// `profile:` or `contact:`.
    pub stream: String,
    /// After this position (absent: just learn the position).
    pub after: Option<i64>,
    /// A private space's proof of membership.
    pub proof: Option<super::SpaceProof>,
    /// A reach pass of the account whose profile stream this is.
    #[serde(default)]
    pub pass: Option<super::ReachPass>,
}

impl UpdateCursor {
    /// A cursor.
    #[must_use]
    pub fn of(stream: &str, after: Option<i64>) -> Self {
        Self {
            stream: stream.into(),
            after,
            proof: None,
            pass: None,
        }
    }
}

/// A page of one update stream.
#[skip_serializing_none]
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UpdatePage {
    /// The stream.
    pub stream: String,
    /// The position it follows.
    #[serde(default)]
    pub after: i64,
    /// Items (their shape depends on the stream).
    #[serde(default)]
    pub items: Vec<Value>,
    /// Position after the items.
    #[serde(default)]
    pub cursor: i64,
    /// Whether another page follows.
    #[serde(default)]
    pub more: bool,
    /// Whether the client must start the stream over.
    #[serde(default)]
    pub reset: bool,
    /// The oldest position still held.
    pub floor: Option<i64>,
    /// A chat signal (typing) carried by the page.
    pub signal: Option<super::ChatSignal>,
}

impl UpdatePage {
    /// Whether it carries nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty() && !self.reset && self.signal.is_none()
    }
}

/// The answer of `updatesPoll` and `updatesSubscribe`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdateBatch {
    /// The pages.
    #[serde(default)]
    pub streams: Vec<UpdatePage>,
}

/// The streams and event types pushed to a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateSelection {
    /// The streams; empty for the session's own streams.
    #[serde(default)]
    pub streams: Vec<String>,
    /// The event types of the `account` stream; empty for all of them.
    #[serde(default)]
    pub types: Vec<String>,
}

/// The account's own update streams.
pub mod stream {
    /// The stream of account events.
    pub const ACCOUNT: &str = "account";
    /// The stream of inbox changes.
    pub const INBOX: &str = "inbox";
    /// The stream of device alerts.
    pub const ALERTS: &str = "alerts";
    /// The stream of sync store changes.
    pub const SYNC: &str = "sync";
    /// The stream of direct chat envelopes.
    pub const DIRECT: &str = "direct";
    /// The account's call signals: the envelopes of its direct chats' calls.
    pub const P2P: &str = "p2p";
    /// The prefix of a group call's stream at its scope's origin, `p2p:<scope>`.
    pub const P2P_CALL_PREFIX: &str = "p2p:";
    /// The prefix, before an account's address, of its profile as anyone who may resolve it sees it.
    pub const PROFILE_PREFIX: &str = "profile:";
    /// The prefix, before an account's address, of its profile as its contacts see it.
    pub const CONTACT_PREFIX: &str = "contact:";
    /// The account's own streams.
    pub const OWN: [&str; 6] = [ACCOUNT, INBOX, ALERTS, SYNC, DIRECT, P2P];

    /// Whether a stream is the profile of an account, as anyone or as its contacts see it.
    #[must_use]
    pub fn is_profile(stream: &str) -> bool {
        stream.starts_with(PROFILE_PREFIX) || stream.starts_with(CONTACT_PREFIX)
    }
}

/// A proxy ticket (`proxyOpen`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyTicket {
    /// 32 random bytes.
    pub ticket: Bytes,
    /// The target domain.
    pub domain: String,
    /// When it expires, in milliseconds since the Unix epoch.
    pub expires: i64,
    /// Fingerprints of the target's host keys as the home server found them.
    #[serde(default)]
    pub keys: Vec<Bytes>,
}

impl std::fmt::Debug for ProxyTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyTicket")
            .field("domain", &self.domain)
            .field("expires", &self.expires)
            .finish_non_exhaustive()
    }
}

/// An identity of another network that content speaks for, such as `alice@gmail.com`, `@john` or a phone number. The
/// author signs it with its content and stays the author, so clients always show the signed author with it.
///
/// An alias is never a Socialbox address, even when it reads like one: nothing parses, folds, resolves or links it.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alias {
    /// The network's own name for the identity, literal text.
    pub address: String,
    /// A display name, `None` if none.
    pub name: Option<String>,
    /// The network's name, e.g. `telegram`, `None` if none.
    pub network: Option<String>,
    /// The identity's picture, which the author's own server keeps ([`Bots::put_picture`](crate::client::Bots::put_picture)).
    #[serde(default)]
    pub picture: Option<super::Picture>,
}

impl Alias {
    /// Most characters of an address.
    pub const MAX_ADDRESS: usize = 320;

    /// Whether an author may use aliases (bots and hosts).
    #[must_use]
    pub fn may_use(author: &PeerAddress) -> bool {
        author.is_bot() || author.is_host()
    }

    /// This alias with a picture.
    #[must_use]
    pub fn with_picture(mut self, picture: Option<super::Picture>) -> Self {
        self.picture = picture;
        self
    }

    /// Whether two aliases are the same identity, whatever name and picture they show; no alias is the same as none.
    #[must_use]
    pub fn is_same(first: Option<&Self>, second: Option<&Self>) -> bool {
        first.map(Self::key) == second.map(Self::key)
    }

    /// The key a direct chat is registered by for the alias, `hex(H(str(network, empty for none) || str(address)))`.
    /// Servers see it and never the alias.
    #[must_use]
    pub fn key(&self) -> String {
        hex::encode(crate::crypto::hash(
            &LpWriter::new()
                .str(self.network.as_deref().unwrap_or_default())
                .str(&self.address)
                .finish(),
        ))
    }

    /// Whether a value has the shape of an alias key ([`Self::key`]), 64 lower case hex digits.
    #[must_use]
    pub fn is_key(key: &str) -> bool {
        key.len() == 64 && key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    /// Whether the alias is well formed.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        super::is_label(&self.address, Self::MAX_ADDRESS)
            && super::is_optional_label(self.name.as_deref(), 256)
            && super::is_optional_label(self.network.as_deref(), 64)
            && self
                .picture
                .as_ref()
                .is_none_or(crate::verify::pictures::is_alias_picture)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::Picture;

    fn alias(address: &str, network: Option<&str>) -> Alias {
        Alias {
            address: address.into(),
            name: None,
            network: network.map(str::to_owned),
            picture: None,
        }
    }

    #[test]
    fn an_alias_is_literal_text_with_a_key() {
        let john = alias("@john", Some("telegram"));
        assert_eq!(
            john.key(),
            "d1b22b13f6d03415aeadb3bf12cc537022345e12655ce4214de9c4196f1d139f"
        );
        assert_eq!(
            alias("@john", None).key(),
            "7dfb8b7f7bb41ea002ba8c38431f07149342b3b555fda67bba06d0befae63bd7"
        );
        assert!(Alias::is_key(&john.key()) && !Alias::is_key(&john.key().to_uppercase()));
        for address in ["@john", "+1 555 0100", "Alice@Gmail.com", "48151623"] {
            assert!(alias(address, None).is_well_formed(), "{address}");
        }
        assert!(!alias("", None).is_well_formed());
        assert!(!alias("a\nb", None).is_well_formed());

        let shown = Alias {
            name: Some("John".into()),
            ..john.clone()
        }
        .with_picture(Some(Picture::describe(&[1; 100], None)));
        assert!(shown.is_well_formed());
        assert!(Alias::is_same(Some(&john), Some(&shown)) && Alias::is_same(None, None));
        assert!(!Alias::is_same(Some(&john), None));
        assert!(!Alias::is_same(
            Some(&john),
            Some(&alias("@John", Some("telegram")))
        ));
        assert!(!Alias::is_same(Some(&john), Some(&alias("@john", None))));
        let large = Picture::describe(&vec![0; 32 * 1024 + 1], None);
        assert!(!john.clone().with_picture(Some(large)).is_well_formed());
        let sealed = Picture::describe(&[1; 100], Some(vec![0; 32]));
        assert!(!john.with_picture(Some(sealed)).is_well_formed());
    }

    #[test]
    fn profile_streams_are_told_by_their_prefix() {
        assert!(stream::is_profile("profile:alice@coffee.com"));
        assert!(stream::is_profile("contact:alice@coffee.com"));
        assert!(!stream::is_profile(stream::ACCOUNT) && !stream::is_profile("p2p:x"));
    }
}
