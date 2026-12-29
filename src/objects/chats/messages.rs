//! Chat messages, their content and their entries in a chat's log.

use super::settings::ChatSettings;
use super::state::ChatState;
use super::{ChatEntryType, ChatMessageType};
use crate::crypto::spaces::EPOCH_KEYS_LENGTH;
use crate::crypto::{HASH_LENGTH, SealedKey, SigningKeyPair, TypedKey, hash};
use crate::encoding::content::content;
use crate::encoding::{Bytes, LpWriter, Received, encode_content};
use crate::error::Result;
use crate::objects::boards::utf16_len;
use crate::objects::markup::Node;
use crate::objects::{
    Alias, FileReference, MAX_ADDRESS_LENGTH, P2pCallOutcome, P2pMediaType, PeerAddress, Shareable,
    Signed, SpaceAddress, SpaceLogHead, SpacePermission, SpaceRole, TextFormat,
};
use crate::protocol::{label, now_ms};
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use uuid::Uuid;

/// The part of a text between UTF-16 offsets, if they fall on character boundaries.
#[must_use]
pub fn utf16_slice(text: &str, start: usize, end: usize) -> Option<&str> {
    let (mut units, mut from, mut to) = (0, None, None);
    for (i, c) in text.char_indices() {
        if units == start {
            from = Some(i);
        }
        if units == end {
            to = Some(i);
        }
        units += c.len_utf16();
    }
    if units == start {
        from = Some(text.len());
    }
    if units == end {
        to = Some(text.len());
    }
    let (from, to) = (from?, to?);
    (from <= to).then(|| &text[from..to])
}

/// Longest reaction, in bytes.
pub const MAX_REACTION_BYTES: usize = 64;

/// A chat message's content.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ChatContent {
    /// Text, rich markup whose images are files of `items`.
    pub text: Option<String>,
    /// The accounts mentioned.
    #[serde(default)]
    pub mentions: Vec<PeerAddress>,
    /// What the message shares (files, media, contacts, spaces), hosted where the chat keeps its files.
    #[serde(default)]
    pub items: Vec<Shareable>,
    /// A forwarded message, may be `None`.
    pub forward: Option<Box<ChatForward>>,
    /// A reaction, may be `None`.
    pub reaction: Option<String>,
    /// The secret that starts a direct chat's next epoch, sealed to each account's generation, at most two.
    #[serde(default)]
    pub seals: Vec<ChatRekeySeal>,
    /// Epoch of the next key.
    #[serde(default)]
    pub epoch: i64,
    /// Identity of another network.
    pub alias: Option<Alias>,
    /// The direct call a `call` message records.
    pub call: Option<ChatCall>,
    /// How far into the group's log its author had read.
    pub log_head: Option<SpaceLogHead>,
    /// The bytes the content was read from.
    #[serde(skip)]
    pub received: Received,
}

content!(ChatContent, "objects/chats.capnp:ChatContent");

/// The most seals one rekey carries.
pub const MAX_REKEY_SEALS: usize = 2;

/// The secret of a direct chat's next epoch, sealed to one account's generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatRekeySeal {
    /// The generation whose encryption key it is sealed to.
    pub generation: i64,
    /// The sealed secret.
    pub seal: SealedKey,
    /// The secret's check, so both sides see that they got the same one.
    pub check: Bytes,
}

impl ChatRekeySeal {
    /// Whether every part has its shape.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.generation > 0 && self.check.len() == HASH_LENGTH
    }
}

/// A direct call, recorded in its chat once it ended.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatCall {
    /// The call.
    pub call_uuid: Uuid,
    /// The media it used.
    #[serde(default)]
    pub media: Vec<P2pMediaType>,
    /// How it ended.
    pub outcome: Option<P2pCallOutcome>,
    /// How long it lasted (ms).
    #[serde(default)]
    pub duration: i64,
}

impl ChatCall {
    /// The most media.
    pub const MAX_MEDIA: usize = 8;

    /// Whether it is well formed.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        !self.call_uuid.is_nil()
            && self.media.len() <= Self::MAX_MEDIA
            && self.outcome.is_some_and(|o| o != P2pCallOutcome::Unknown)
            && self.duration >= 0
    }
}

impl ChatContent {
    /// The content of a plain text, escaped into markup.
    #[must_use]
    pub fn text(text: &str) -> Self {
        Self {
            text: Some(crate::objects::markup::escape(text)),
            ..Default::default()
        }
    }

    /// A reaction.
    #[must_use]
    pub fn reaction(reaction: &str) -> Self {
        Self {
            reaction: Some(reaction.to_owned()),
            ..Default::default()
        }
    }

    /// The content of a `call` message.
    #[must_use]
    pub fn for_call(call: ChatCall) -> Self {
        Self {
            call: Some(call),
            ..Default::default()
        }
    }

    /// With an alias.
    #[must_use]
    pub fn with_alias(mut self, alias: Option<Alias>) -> Self {
        self.alias = alias;
        self.received = Received::default();
        self
    }

    /// The content with how far into the group's log its author had read.
    #[must_use]
    pub fn with_log_head(mut self, head: Option<SpaceLogHead>) -> Self {
        self.log_head = head;
        self.received = Received::default();
        self
    }

    /// Only the plain text, for content whose author is not proven: nothing in it can be tapped.
    #[must_use]
    pub fn inert(&self) -> Self {
        Self {
            text: self
                .plain_text()
                .map(|t| crate::objects::markup::escape(&t)),
            ..Self::default()
        }
    }

    /// Whether it is well formed within limits.
    pub fn is_well_formed(&self, max_text: usize, max_files: usize, max_mentions: usize) -> bool {
        let length = self.text.as_deref().map_or(0, utf16_len);
        if length > max_text || self.items.len() > max_files || self.mentions.len() > max_mentions {
            return false;
        }
        if self.mentions.iter().any(PeerAddress::is_host)
            || self.items.iter().any(|i| !i.is_well_formed())
            || self.alias.as_ref().is_some_and(|a| !a.is_well_formed())
            || self.call.as_ref().is_some_and(|c| !c.is_well_formed())
        {
            return false;
        }
        if self
            .reaction
            .as_ref()
            .is_some_and(|r| r.len() > MAX_REACTION_BYTES)
        {
            return false;
        }
        self.seals.len() <= MAX_REKEY_SEALS
            && self.seals.iter().all(ChatRekeySeal::is_well_formed)
            && (self.seals.is_empty() || self.epoch > 0)
    }

    /// Whether it says something.
    #[must_use]
    pub fn has_body(&self) -> bool {
        self.text.as_ref().is_some_and(|t| !t.trim().is_empty())
            || !self.items.is_empty()
            || self.forward.is_some()
    }

    /// The files it shares.
    #[must_use]
    pub fn files(&self) -> Vec<&FileReference> {
        Shareable::all_references(&self.items)
    }

    /// The text as a reader shows it, parsed as rich markup, with `author` the message's verified signer (never an
    /// alias), whose being a bot or host keeps buttons live ([`crate::objects::markup::render`]).
    #[must_use]
    pub fn body(&self, author: Option<&PeerAddress>) -> Vec<Node> {
        crate::objects::markup::render(self.text.as_deref(), TextFormat::Rich, &self.items, author)
    }

    /// The text without its markup.
    #[must_use]
    pub fn plain_text(&self) -> Option<String> {
        crate::objects::markup::plain_text(self.text.as_deref(), TextFormat::Rich)
    }

    /// The encoded content a message hashes.
    ///
    /// # Errors
    ///
    /// Fails when the content does not encode.
    pub fn encode(content: Option<&Self>) -> Result<Vec<u8>> {
        content.map_or(Ok(Vec::new()), encode_content)
    }
}

/// A forwarded message.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatForward {
    /// The chat it came from.
    pub chat: Option<String>,
    /// The original signed message.
    pub original: Option<ChatMessage>,
    /// The original content.
    #[serde(default, with = "crate::encoding::content::optional")]
    pub content: Option<ChatContent>,
}

/// A chat message (group or direct).
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    /// Chat address, or `direct:<uuid>`.
    pub chat: String,
    /// 16 random bytes.
    pub message_uuid: Uuid,
    /// The author.
    pub author: PeerAddress,
    /// What the message is.
    #[serde(rename = "type")]
    pub kind: ChatMessageType,
    /// Message it acts on.
    pub target_uuid: Option<Uuid>,
    /// The message it answers, `None` if none.
    pub reply_to_uuid: Option<Uuid>,
    /// Hash of the encoded content.
    pub content_sha256: Bytes,
    /// When it happened, in milliseconds since the Unix epoch.
    pub time: i64,
    /// The key that signed it.
    pub signer: TypedKey,
    /// The signature over its signing bytes.
    pub signature: Bytes,
}

impl ChatMessage {
    /// A signed message.
    ///
    /// # Errors
    ///
    /// Fails when the content holds invalid markup or does not encode.
    pub fn create(
        chat: &str,
        author: &PeerAddress,
        kind: ChatMessageType,
        target_uuid: Option<Uuid>,
        reply_to_uuid: Option<Uuid>,
        content: Option<&ChatContent>,
        session: &SigningKeyPair,
    ) -> Result<Self> {
        let mut message = Self {
            chat: chat.to_owned(),
            message_uuid: crate::crypto::uuid_v7(),
            author: author.clone(),
            kind,
            target_uuid,
            reply_to_uuid,
            content_sha256: Bytes(hash(&ChatContent::encode(content)?).to_vec()),
            time: now_ms(),
            signer: session.public_key().clone(),
            signature: Bytes::default(),
        };
        message.signature = Bytes(session.sign(&message.tbs()));
        Ok(message)
    }

    /// Whether encoded content is the content it signs.
    #[must_use]
    pub fn matches(&self, encoded: &[u8]) -> bool {
        self.content_sha256.0 == hash(encoded)
    }

    /// Whether a decoded content re-encodes to the content it signs.
    #[must_use]
    pub fn matches_content(&self, content: Option<&ChatContent>) -> bool {
        ChatContent::encode(content).is_ok_and(|e| self.matches(&e))
    }
}

impl Signed for ChatMessage {
    fn tbs(&self) -> Vec<u8> {
        LpWriter::label(label::CHAT_MESSAGE)
            .str(&self.chat)
            .uuid(Some(&self.message_uuid))
            .str(&self.author.to_string())
            .str(self.kind.name())
            .uuid(self.target_uuid.as_ref())
            .uuid(self.reply_to_uuid.as_ref())
            .lp(&self.content_sha256)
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
        let valid = |u: &Option<Uuid>| u.is_none_or(|u| !u.is_nil());
        if self.chat.is_empty()
            || self.chat.len() > MAX_ADDRESS_LENGTH
            || self.message_uuid.is_nil()
            || self.author.is_host()
            || self.content_sha256.len() != HASH_LENGTH
            || !valid(&self.reply_to_uuid)
            || !valid(&self.target_uuid)
        {
            return false;
        }
        use ChatMessageType as T;
        match self.kind {
            T::Message => self.target_uuid.is_none(),
            T::Edit | T::Delete | T::Reaction | T::Read => self.target_uuid.is_some(),
            T::Join | T::Rekey | T::Call => {
                self.target_uuid.is_none() && self.reply_to_uuid.is_none()
            }
            T::Unknown => false,
        }
    }
}

/// A group chat log entry.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatEntry {
    /// The chat.
    pub chat: SpaceAddress,
    /// The position, from 0.
    pub seq: i64,
    /// The hash of the previous entry, empty at 0.
    #[serde(default)]
    pub prev: Bytes,
    /// What the entry does.
    #[serde(rename = "type")]
    pub kind: ChatEntryType,
    /// The account that acted.
    pub actor: PeerAddress,
    /// Whom it acts on.
    pub target: Option<PeerAddress>,
    /// The role given (ROLE), or offered (INVITE), may be `None`.
    pub role: Option<SpaceRole>,
    /// The permissions given (ROLE) or offered (INVITE) to an administrator, empty otherwise.
    #[serde(default)]
    pub permissions: Vec<SpacePermission>,
    /// The settings (CREATE, SETTINGS), may be `None`.
    pub settings: Option<ChatSettings>,
    /// Message it acts on.
    pub message_uuid: Option<Uuid>,
    /// When a ban or mute ends (0 never).
    #[serde(default)]
    pub until: i64,
    /// A private chat's create or rekey commitment to the public keys of the epoch it starts (empty otherwise).
    #[serde(default)]
    pub epoch_keys: Bytes,
    /// When it happened, in milliseconds since the Unix epoch.
    pub time: i64,
    /// The key that signed it.
    pub signer: TypedKey,
    /// The signature over its signing bytes.
    pub signature: Bytes,
}

impl ChatEntry {
    /// A signed entry extending a chat's log.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn create(
        chat: &SpaceAddress,
        head: Option<&ChatState>,
        kind: ChatEntryType,
        actor: &PeerAddress,
        target: Option<&PeerAddress>,
        role: Option<SpaceRole>,
        permissions: Vec<SpacePermission>,
        settings: Option<ChatSettings>,
        message_uuid: Option<Uuid>,
        until: i64,
        session: &SigningKeyPair,
    ) -> Self {
        Self::create_committed(
            chat,
            head,
            kind,
            actor,
            target,
            role,
            permissions,
            settings,
            message_uuid,
            until,
            Vec::new(),
            session,
        )
    }

    /// A signed entry extending a chat's log, committing a private chat's create or rekey to its epoch's keys.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn create_committed(
        chat: &SpaceAddress,
        head: Option<&ChatState>,
        kind: ChatEntryType,
        actor: &PeerAddress,
        target: Option<&PeerAddress>,
        role: Option<SpaceRole>,
        permissions: Vec<SpacePermission>,
        settings: Option<ChatSettings>,
        message_uuid: Option<Uuid>,
        until: i64,
        epoch_keys: Vec<u8>,
        session: &SigningKeyPair,
    ) -> Self {
        let mut entry = Self {
            chat: chat.clone(),
            seq: head.map_or(0, |h| h.seq + 1),
            prev: Bytes(head.and_then(|h| h.hash.clone()).unwrap_or_default()),
            kind,
            actor: actor.clone(),
            target: target.cloned(),
            role,
            permissions,
            settings,
            message_uuid,
            until,
            epoch_keys: Bytes(epoch_keys),
            time: now_ms(),
            signer: session.public_key().clone(),
            signature: Bytes::default(),
        };
        entry.signature = Bytes(session.sign(&entry.tbs()));
        entry
    }
}

impl Signed for ChatEntry {
    fn tbs(&self) -> Vec<u8> {
        let mut w = LpWriter::label(label::CHAT_ENTRY)
            .str(&self.chat.to_string())
            .int(self.seq)
            .lp(&self.prev)
            .str(self.kind.name())
            .str(&self.actor.to_string())
            .str(
                &self
                    .target
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_default(),
            )
            .str(self.role.map_or("", SpaceRole::name))
            .int(self.permissions.len() as i64);
        for p in &self.permissions {
            w = w.str(p.name());
        }
        w = w.bool(self.settings.is_some());
        if let Some(s) = &self.settings {
            w = s.write_to(w);
        }
        w.uuid(self.message_uuid.as_ref())
            .int(self.time)
            .int(self.until)
            .lp(&self.epoch_keys)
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
        self.seq >= 0
            && self.kind != ChatEntryType::Unknown
            && !self.actor.is_host()
            && (self.seq == 0) == self.prev.is_empty()
            && self.settings.as_ref().is_none_or(ChatSettings::is_valid)
            && self.message_uuid.is_none_or(|u| !u.is_nil())
            && self.until >= 0
            && (self.until == 0 || matches!(self.kind, ChatEntryType::Ban | ChatEntryType::Mute))
            && (self.epoch_keys.is_empty()
                || (self.epoch_keys.len() == EPOCH_KEYS_LENGTH
                    && matches!(self.kind, ChatEntryType::Create | ChatEntryType::Rekey)))
    }
}
