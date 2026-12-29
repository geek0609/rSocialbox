//! What servers return about chats: listings, cursors, invitations, subscriptions and message views.

use super::ChatType;
use super::messages::{ChatContent, ChatEntry, ChatMessage};
use super::roster::ChatRosterBatch;
use super::settings::ChatSettings;
use crate::crypto::{SealedKey, SigningKeyPair, TypedKey};
use crate::encoding::{Bytes, LpWriter};
use crate::objects::{
    AccountLogHead, Alias, AuthorStatus, HostKey, PeerAddress, ReachPass, SealedRecord, Signed,
    SpaceAddress, SpacePermission, SpaceRole, SpaceSecrets, Standing,
};
use crate::protocol::{label, now_ms};
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use std::collections::BTreeMap;
use uuid::Uuid;

fn is_empty(bytes: &Bytes) -> bool {
    bytes.0.is_empty()
}

/// A sealed direct chat event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatEnvelope {
    /// The direct chat (16 bytes).
    pub chat_uuid: Uuid,
    /// 16 random bytes; servers deduplicate by it.
    pub event_uuid: Uuid,
    /// The epoch of the chat key it is sealed under.
    pub epoch: i64,
    /// The sealed, padded event, empty once its opened form is kept instead.
    #[serde(default, skip_serializing_if = "is_empty")]
    pub sealed: Bytes,
    /// Position in the recipient's direct stream.
    #[serde(default)]
    pub seq: i64,
}

/// Changes of a group chat since a cursor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatChanges {
    /// The chat.
    pub chat: SpaceAddress,
    /// The log entries.
    #[serde(default)]
    pub entries: Vec<ChatEntry>,
    /// The messages.
    #[serde(default)]
    pub messages: Vec<ChatMessageView>,
    /// Where to continue.
    #[serde(default)]
    pub cursor: i64,
    /// Whether another page follows.
    #[serde(default)]
    pub more: bool,
}

impl ChatChanges {
    /// Whether nothing changed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.messages.is_empty()
    }
}

/// A chat change cursor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatCursor {
    /// The chat.
    pub chat: SpaceAddress,
    /// The position after which to read.
    pub after: i64,
}

/// A group chat as listed.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatInfo {
    /// The chat.
    pub chat: SpaceAddress,
    /// Settings (absent for private chats).
    pub settings: Option<ChatSettings>,
    /// The owner.
    pub owner: Option<PeerAddress>,
    /// The number of administrators.
    #[serde(default)]
    pub admins: i32,
    /// The number of members on the roster.
    #[serde(default)]
    pub members: i64,
    /// The newest message's position.
    #[serde(default)]
    pub seq: i64,
    /// The head of the chat's log.
    pub log_head: Option<AccountLogHead>,
    /// When it was created, in milliseconds since the Unix epoch.
    #[serde(default)]
    pub created: i64,
    /// Whether it was deleted.
    #[serde(default)]
    pub deleted: bool,
}

/// A chat invitation, mailed in a `chats.invite` message.
#[skip_serializing_none]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatInvite {
    /// What kind of chat it is.
    #[serde(rename = "type")]
    pub kind: ChatType,
    /// A group chat's address, `None` for a direct chat.
    pub chat: Option<SpaceAddress>,
    /// A direct chat's id, `None` otherwise.
    pub chat_uuid: Option<Uuid>,
    /// A direct chat's key, `None` otherwise.
    pub key: Option<Bytes>,
    /// The direct chat key's epoch.
    #[serde(default)]
    pub epoch: i64,
    /// The space's nonce; only private spaces have one.
    pub nonce: Option<Bytes>,
    /// The space's secrets, one per epoch; only private spaces have them.
    #[serde(default)]
    pub secrets: Vec<SpaceSecrets>,
    /// The origin's host keys.
    #[serde(default)]
    pub host_keys: Vec<HostKey>,
    /// A group's log head at invitation, to pin.
    pub log_head: Option<AccountLogHead>,
    /// The role offered.
    pub role: Option<SpaceRole>,
    /// A private group's owner secret, only when it is handed on.
    pub owner_secret: Option<Bytes>,
    /// The account that invites.
    pub inviter: Option<PeerAddress>,
    /// Identity of another network.
    pub alias: Option<Alias>,
    /// The administrator permissions offered with the administrator role. They are only shown, because the signed `invite` entry in the chat's log is what applies them, and members check it.
    #[serde(default)]
    pub permissions: Vec<SpacePermission>,
}

impl std::fmt::Debug for ChatInvite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChatInvite")
            .field("kind", &self.kind)
            .field("chat", &self.chat)
            .field("chat_uuid", &self.chat_uuid)
            .field("epoch", &self.epoch)
            .field("secrets", &self.secrets)
            .field("role", &self.role)
            .field("inviter", &self.inviter)
            .finish_non_exhaustive()
    }
}

/// What a live chat subscription delivered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatLive {
    /// The chat's address, or `direct` for an account's direct chat relay.
    pub chat: String,
    /// The position after these changes.
    #[serde(default)]
    pub cursor: i64,
    /// A public chat's messages, service messages among them.
    #[serde(default)]
    pub messages: Vec<ChatMessageView>,
    /// Sealed records (private chats).
    #[serde(default)]
    pub records: Vec<SealedRecord>,
    /// The direct chat envelopes that arrived.
    #[serde(default)]
    pub envelopes: Vec<ChatEnvelope>,
}

/// What a service message comes from: one signed log entry, or one signed batch of joins and leaves.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatService {
    /// The log entry, `None` for a roster batch.
    pub entry: Option<ChatEntry>,
    /// Roster batch (public chats).
    pub roster: Option<ChatRosterBatch>,
}

impl ChatService {
    /// Whether it holds exactly one of them.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.entry.is_some() != self.roster.is_some()
    }
}

/// A message as listed, with its content, newest edit, reactions and moderation state, or a service message.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessageView {
    /// Message (none: a service message).
    pub message: Option<ChatMessage>,
    /// Content (of the newest edit, if any).
    #[serde(default, with = "crate::encoding::content::optional")]
    pub content: Option<ChatContent>,
    /// The newest signed edit, `None` if never edited.
    pub edit: Option<ChatMessage>,
    /// Position in the chat.
    #[serde(default)]
    pub seq: i64,
    /// Deleted by its author.
    #[serde(default)]
    pub deleted: bool,
    /// Removed by a moderator.
    #[serde(default)]
    pub removed: bool,
    /// Whether it is pinned.
    #[serde(default)]
    pub pinned: bool,
    /// Reaction counts by emoji.
    #[serde(default)]
    pub reactions: BTreeMap<String, i64>,
    /// The modification sequence of its last change. It only grows, so a client can ask for what changed after one it knows.
    #[serde(default)]
    pub modseq: i64,
    /// Withheld by its server's administrators: the server keeps it but no longer serves its content.
    #[serde(default)]
    pub withheld: bool,
    /// What a service message comes from. Readers check it against the chat's verified log before they show it.
    pub service: Option<ChatService>,
    /// What is known of the author, by this client.
    pub author: Option<AuthorStatus>,
}

impl ChatMessageView {
    /// A view of a message.
    #[must_use]
    pub fn of(message: ChatMessage, content: Option<ChatContent>, seq: i64, modseq: i64) -> Self {
        Self {
            message: Some(message),
            content,
            ..Self::empty(seq, modseq)
        }
    }

    /// A view of a service message.
    #[must_use]
    pub fn of_service(service: ChatService, seq: i64, modseq: i64) -> Self {
        Self {
            service: Some(service),
            ..Self::empty(seq, modseq)
        }
    }

    fn empty(seq: i64, modseq: i64) -> Self {
        Self {
            message: None,
            content: None,
            edit: None,
            seq,
            deleted: false,
            removed: false,
            pinned: false,
            reactions: BTreeMap::new(),
            modseq,
            withheld: false,
            service: None,
            author: None,
        }
    }

    /// The view with what is known of its author; content nobody proves is made inert.
    #[must_use]
    pub fn with_author(mut self, status: AuthorStatus) -> Self {
        if !status.is_proven() {
            self.content = self.content.map(|c| c.inert());
        }
        self.author = Some(status);
        self
    }

    /// Whether it is either a message or a service message, and not both.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        match &self.service {
            Some(service) => {
                service.is_well_formed()
                    && self.message.is_none()
                    && self.content.is_none()
                    && self.edit.is_none()
            }
            None => self.message.is_some(),
        }
    }

    /// Whether it is a service message.
    #[must_use]
    pub fn is_service(&self) -> bool {
        self.service.is_some()
    }

    /// The message's id (none: a service message).
    #[must_use]
    pub fn message_uuid(&self) -> Option<Uuid> {
        self.message.as_ref().map(|m| m.message_uuid)
    }
}

/// A sealed private chat record.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ChatRecord {
    /// A log entry, may be `None`.
    pub entry: Option<ChatEntry>,
    /// A message, may be `None`.
    pub message: Option<ChatMessage>,
    /// The message's content, may be `None`.
    #[serde(default, with = "crate::encoding::content::optional")]
    pub content: Option<ChatContent>,
    /// The standing that proves the author's session, for readers of a deleted account.
    pub standing: Option<Standing>,
    /// The pass that reaches the author from this group.
    pub pass: Option<ReachPass>,
    /// Secrets sealed to the account an entry names.
    pub keys: Option<SealedKey>,
}

/// A joined group chat, kept in the `chats.subscriptions` sync collection.
#[skip_serializing_none]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatSubscription {
    /// The chat.
    pub chat: SpaceAddress,
    /// When it was followed (ms).
    #[serde(default)]
    pub added: i64,
    /// The pinned head of the chat's log, `None` if not seen yet.
    pub log_head: Option<AccountLogHead>,
    /// The space's nonce; only private spaces have one.
    pub nonce: Option<Bytes>,
    /// The space's secrets, one per epoch; only private spaces have them.
    #[serde(default)]
    pub secrets: Vec<SpaceSecrets>,
    /// A private chat's owner secret, held only while this account owns it.
    pub owner_secret: Option<Bytes>,
}

impl std::fmt::Debug for ChatSubscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChatSubscription")
            .field("chat", &self.chat)
            .field("added", &self.added)
            .field("log_head", &self.log_head)
            .field("secrets", &self.secrets)
            .finish_non_exhaustive()
    }
}

/// A typing notice, signed by the typist's session and sealed in a signal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatTyping {
    /// The chat's address, or `direct:<chat_uuid>`.
    pub chat: String,
    /// Who types.
    pub from: PeerAddress,
    /// What the signal says, such as typing.
    #[serde(rename = "type")]
    pub kind: String,
    /// When it happened, in milliseconds since the Unix epoch.
    pub time: i64,
    /// The key that signed it.
    pub signer: TypedKey,
    /// The signature over its signing bytes.
    pub signature: Bytes,
}

impl ChatTyping {
    /// A signed typing notice.
    #[must_use]
    pub fn create(chat: &str, from: &PeerAddress, kind: &str, session: &SigningKeyPair) -> Self {
        let mut typing = Self {
            chat: chat.to_owned(),
            from: from.clone(),
            kind: kind.to_owned(),
            time: now_ms(),
            signer: session.public_key().clone(),
            signature: Bytes::default(),
        };
        typing.signature = Bytes(session.sign(&typing.tbs()));
        typing
    }
}

impl Signed for ChatTyping {
    fn tbs(&self) -> Vec<u8> {
        LpWriter::label(label::CHAT_TYPING)
            .str(&self.chat)
            .str(&self.from.to_string())
            .str(&self.kind)
            .int(self.time)
            .key(Some(&self.signer))
            .finish()
    }
    fn signer(&self) -> Option<&TypedKey> {
        Some(&self.signer)
    }
    fn signature(&self) -> &[u8] {
        &self.signature
    }
    fn is_well_formed(&self) -> bool {
        !self.from.is_host() && crate::objects::utf16_len(&self.kind) <= 32
    }
}

/// A message that is still being written, kept in the `chats.drafts` sync collection.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatDraft {
    /// The text, may be `None`.
    pub text: Option<String>,
    /// The message it replies to, may be `None`.
    pub reply_to_uuid: Option<Uuid>,
    /// When it last changed, in milliseconds since the Unix epoch.
    #[serde(default)]
    pub modified: i64,
}
