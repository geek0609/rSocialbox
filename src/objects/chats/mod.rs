//! Chat objects (`chats` function set).
//!
//! Message hashes cover the Cap'n Proto encoding of [`ChatContent`], so its fields are declared in their canonical
//! order and must encode byte for byte the same in every implementation.

mod direct;
mod messages;
mod roster;
mod service;
mod settings;
mod state;
mod views;
pub use direct::*;
pub use messages::*;
pub use roster::*;
pub use service::*;
pub use settings::*;
pub use state::*;
pub use views::*;

use super::PeerAddress;
use crate::encoding::Bytes;
use crate::error::Result;
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use uuid::Uuid;

named_enum! {
    /// A chat log entry type.
    pub enum ChatEntryType {
        Unknown = "unknown", Create = "create", Settings = "settings", Role = "role", Transfer = "transfer", Invite = "invite",
        Withdraw = "withdraw", Decline = "decline", Join = "join", Leave = "leave", Ban = "ban", Unban = "unban", Pin = "pin", Unpin = "unpin",
        RemoveMessage = "remove_message", RestoreMessage = "restore_message", Rekey = "rekey", Purge = "purge", Delete = "delete", Mute = "mute",
        Unmute = "unmute",
    } default Unknown
}

named_enum! {
    /// A chat message type.
    pub enum ChatMessageType {
        Unknown = "unknown", Message = "message", Edit = "edit", Delete = "delete", Reaction = "reaction", Read = "read", Join = "join", Rekey = "rekey",
        Call = "call",
    } default Unknown
}

named_enum! {
    /// A public chat roster change.
    pub enum ChatRosterEventType { Unknown = "unknown", Join = "join", Leave = "leave" } default Unknown
}

named_enum! {
    /// A service message shown in a chat's timeline.
    pub enum ChatServiceType {
        Unknown = "unknown", Created = "created", SettingsChanged = "settings_changed", Invited = "invited", Joined = "joined", Left = "left",
        Kicked = "kicked", Promoted = "promoted", Demoted = "demoted", Banned = "banned", Unbanned = "unbanned", Muted = "muted",
        Unmuted = "unmuted", Pinned = "pinned", Unpinned = "unpinned", MessageRemoved = "message_removed", MessageRestored = "message_restored",
        Transferred = "transferred", Deleted = "deleted",
    } default Unknown
}

named_enum! {
    /// A chat's kind.
    pub enum ChatType { Unknown = "unknown", Direct = "direct", Public = "public", Private = "private" } default Unknown
}

/// A transient chat signal (typing), sealed for the chat.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatSignal {
    /// The chat (address, or a direct chat's id).
    pub chat: String,
    /// The sender, in a public chat; `None` otherwise.
    pub from: Option<PeerAddress>,
    /// Signal type (`typing`, or `call` from the origin when the scope's call changed).
    #[serde(rename = "type")]
    pub kind: String,
    /// The sealed signal of a private or direct chat, `None` otherwise.
    pub sealed: Option<Bytes>,
}

impl ChatSignal {
    /// The typing signal type.
    pub const TYPING: &'static str = "typing";
    /// The signal the origin sends when a scope's call starts, ends or changes; only a prompt to read the call again.
    pub const CALL: &'static str = "call";
    /// Says that a call in the chat ended.
    pub const ENDED: &'static str = "ended";

    /// Whether this is the origin's prompt that the scope's call changed.
    #[must_use]
    pub fn is_call(&self) -> bool {
        self.kind == Self::CALL && self.sealed.is_none()
    }
}

/// Prefix of direct chat names (`direct:<uuid>`).
pub const DIRECT_PREFIX: &str = "direct:";

/// Whether a chat name names a direct chat.
#[must_use]
pub fn is_direct_chat(chat: &str) -> bool {
    chat.starts_with(DIRECT_PREFIX)
}

/// The id of a direct chat name.
#[must_use]
pub fn parse_direct_chat(chat: &str) -> Option<Uuid> {
    chat.strip_prefix(DIRECT_PREFIX)
        .and_then(|u| Uuid::parse_str(u).ok())
}

/// The name of a direct chat.
#[must_use]
pub fn direct_chat(chat_uuid: &Uuid) -> String {
    format!("{DIRECT_PREFIX}{chat_uuid}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SigningKeyPair;
    use crate::objects::SpaceAddress;
    use crate::protocol::now_ms;

    fn key(fill: u8) -> Vec<u8> {
        vec![fill; 32]
    }

    fn chat() -> DirectChat {
        DirectChat {
            chat_uuid: crate::crypto::uuid_v7(),
            peer: PeerAddress::parse("bob@teapot.com").unwrap(),
            keys: vec![DirectKey {
                epoch: 1,
                key: Bytes(key(1)),
                taken: 0,
            }],
            state: DirectChat::ACTIVE.into(),
            initiator: true,
            created: 0,
            alias: None,
            floor: 0,
        }
    }

    #[test]
    fn concurrent_rekeys_converge_in_any_order() {
        let base = chat();
        // keys compare as unsigned bytes, so 0xF0 is above 0x20
        let alice = base.clone().with_key(2, &key(0xF0)).with_key(2, &key(0x20));
        let bob = base.with_key(2, &key(0x20)).with_key(2, &key(0xF0));
        assert_eq!(alice.current().unwrap().key.0, key(0x20));
        assert_eq!(bob.current().unwrap().key.0, key(0x20));
        assert_eq!(alice.current().unwrap().epoch, 2);
        assert_eq!(alice.candidates(2).len(), 2);
    }

    #[test]
    fn epoch_keys_are_bounded() {
        let mut chat = chat();
        for i in 0..50u8 {
            chat = chat.with_key(2, &key(i + 10));
        }
        assert_eq!(chat.candidates(2).len(), DirectChat::MAX_EPOCH_KEYS);
        assert_eq!(chat.clone().with_key(2, &key(10)), chat);
    }

    #[test]
    fn replaced_keys_are_deleted_for_good() {
        let now = 100 * DirectChat::KEEP_REPLACED_MS;
        let old = now - DirectChat::KEEP_REPLACED_MS - 1;
        let direct = |epoch, taken| DirectKey {
            epoch,
            key: Bytes(key(epoch as u8)),
            taken,
        };
        let chat = DirectChat {
            keys: vec![direct(1, 1), direct(2, old), direct(3, now)],
            ..chat()
        };
        let kept = chat.clone().without_old_keys(now);
        let epochs: Vec<_> = kept.keys.iter().map(|k| k.epoch).collect();
        assert_eq!(epochs, [2, 3], "epoch 2 was replaced only now");
        assert_eq!(kept.clone().without_old_keys(now), kept);
        assert!(chat.clone().merge(&kept).candidates(1).is_empty());
        assert!(kept.merge(&chat).candidates(1).is_empty());
    }

    #[test]
    fn merge_keeps_every_key_and_the_further_state() {
        let base = chat();
        let rekeyed = base.clone().with_key(2, &key(5));
        let closed = base.clone().with_state(DirectChat::CLOSED);
        let merged = closed.clone().merge(&rekeyed);
        assert_eq!(merged.state, DirectChat::CLOSED);
        assert_eq!(merged.key(2), Some(key(5).as_slice()));
        assert_eq!(rekeyed.merge(&closed).state, DirectChat::CLOSED);
        assert_eq!(
            base.clone()
                .with_state(DirectChat::PENDING)
                .merge(&base)
                .state,
            DirectChat::ACTIVE
        );
    }

    #[test]
    fn service_messages_say_what_changed() {
        use crate::objects::SpacePropertyName as N;
        let key = SigningKeyPair::generate();
        let chat = SpaceAddress::parse("#coffee@coffee.com").unwrap();
        let alice = PeerAddress::parse("alice@coffee.com").unwrap();
        let entry = |state: &ChatState, kind, settings| {
            ChatEntry::create(
                &chat,
                Some(state).filter(|s| s.seq >= 0),
                kind,
                &alice,
                None,
                None,
                vec![],
                settings,
                None,
                0,
                &key,
            )
        };
        let settings = ChatSettings::group("Coffee", Some("Beans"));
        let empty = ChatState::empty(&chat);
        let create = entry(&empty, ChatEntryType::Create, Some(settings.clone()));
        assert_eq!(
            ChatServiceMessage::of(&create, &empty).unwrap().kind,
            ChatServiceType::Created
        );
        let state = empty.apply(&create).unwrap();
        let next = settings
            .with_property(N::Topic, Some("Espresso"))
            .with_property(N::Description, None);
        let says =
            ChatServiceMessage::of(&entry(&state, ChatEntryType::Settings, Some(next)), &state)
                .unwrap();
        assert_eq!(says.kind, ChatServiceType::SettingsChanged);
        assert_eq!(
            says.properties
                .iter()
                .map(|p| (p.name, p.value.as_deref()))
                .collect::<Vec<_>>(),
            [(N::Description, None), (N::Topic, Some("Espresso"))]
        );
        assert!(!says.picture);
        assert!(
            ChatServiceMessage::of(&entry(&state, ChatEntryType::Rekey, None), &state).is_none()
        );

        // a batch makes one message for each run of joins or leaves
        let bob = PeerAddress::parse("bob@teapot.com").unwrap();
        let change = |kind, who: &PeerAddress| ChatRosterChange::create(&chat, kind, who, &key);
        let changes = vec![
            change(ChatRosterEventType::Join, &alice),
            change(ChatRosterEventType::Join, &bob),
            change(ChatRosterEventType::Leave, &alice),
        ];
        let batch = ChatRosterBatch {
            chat: chat.clone(),
            modseq: 1,
            time: now_ms(),
            changes,
            signer: key.public_key().clone(),
            signature: Bytes(vec![]),
        };
        let says = ChatServiceMessage::of_roster(&batch);
        assert_eq!(
            says.iter()
                .map(|s| (s.kind, s.peers.len()))
                .collect::<Vec<_>>(),
            [(ChatServiceType::Joined, 2), (ChatServiceType::Left, 1)]
        );
    }
}
