//! Board objects (`boards` function set).
//!
//! Content hashes cover the Cap'n Proto encoding of [`BoardContent`], so its fields are declared in their canonical
//! order and must encode byte for byte the same in every implementation.

use super::{
    AccountLogHead, Alias, AuthorStatus, FileReference, HostKey, PeerAddress, Picture, ReachPass,
    Shareable, Signed, SpaceAddress, SpaceInvitation, SpaceLogHead, SpaceMembership,
    SpacePermission, SpacePosting, SpaceProperty, SpaceRestriction, SpaceRole, SpaceSecrets,
    Standing, spaces::space_properties,
};
use crate::crypto::spaces::EPOCH_KEYS_LENGTH;
use crate::crypto::{HASH_LENGTH, SealedKey, SigningKeyPair, TypedKey, hash};
use crate::encoding::content::content;
use crate::encoding::{Bytes, LpWriter, Received, encode_content};
use crate::error::{Error, Result, VerificationReason};
use crate::protocol::{constant as limits, label, now_ms};
use crate::verify::{SpaceState, board_rules};
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

named_enum! {
    /// A board log entry type.
    pub enum BoardEntryType {
        Unknown = "unknown", Create = "create", Settings = "settings", Role = "role", Invite = "invite", Join = "join", Leave = "leave",
        Ban = "ban", Unban = "unban", RemoveItem = "remove_item", RestoreItem = "restore_item", Pin = "pin", Unpin = "unpin", Lock = "lock",
        Unlock = "unlock", Rekey = "rekey", Transfer = "transfer", Withdraw = "withdraw", Decline = "decline", Purge = "purge",
        Delete = "delete", Mute = "mute", Unmute = "unmute",
    } default Unknown
}

named_enum! {
    /// A board item type.
    pub enum BoardItemType { Unknown = "unknown", Post = "post", Comment = "comment", Edit = "edit", Delete = "delete" } default Unknown
}

named_enum! {
    /// Whether everyone posts or only administrators do.
    pub enum BoardMode { Discussion = "discussion", Broadcast = "broadcast" }
}

impl BoardMode {
    /// The mode of a posting setting.
    #[must_use]
    pub fn of(posting: SpacePosting) -> Self {
        match posting {
            SpacePosting::Everyone | SpacePosting::Members => Self::Discussion,
            _ => Self::Broadcast,
        }
    }
}

named_enum! {
    /// A post listing order.
    pub enum BoardSort { New = "new", Top = "top", Hot = "hot" } default New
}

named_enum! {
    /// A board's kind.
    pub enum BoardType { Unknown = "unknown", Personal = "personal", Community = "community", Private = "private" } default Unknown
}

space_properties!(BoardSettings);

/// A board's settings.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardSettings {
    /// What people read of the board: its title and other properties.
    #[serde(default)]
    pub properties: Vec<SpaceProperty>,
    /// Who may start posts (and so the board's `mode()`).
    pub posting: SpacePosting,
    /// Whether posts take comments.
    #[serde(default)]
    pub comments: bool,
    /// Whether posts and comments take votes.
    #[serde(default)]
    pub votes: bool,
    /// Whether posts may carry files.
    #[serde(default)]
    pub media: bool,
    /// Accounts of other domains write.
    #[serde(default)]
    pub remote: bool,
    /// Listed in the directory.
    #[serde(default)]
    pub listed: bool,
    /// Cleanup period in milliseconds.
    #[serde(default)]
    pub cleanup: i64,
    /// The board's display picture, `None` if none.
    pub picture: Option<Picture>,
    /// Seconds a newcomer of a public board waits before it may post links or media (0 off).
    #[serde(default)]
    pub newcomer_wait: i32,
}

impl BoardSettings {
    /// Settings with the default cleanup and no picture.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        title: &str,
        description: Option<&str>,
        posting: SpacePosting,
        comments: bool,
        votes: bool,
        media: bool,
        remote: bool,
        listed: bool,
    ) -> Self {
        Self {
            properties: SpaceProperty::of(title, description),
            posting,
            comments,
            votes,
            media,
            remote,
            listed,
            cleanup: limits::SPACE_DEFAULT_CLEANUP_MS,
            picture: None,
            newcomer_wait: 0,
        }
    }

    /// A personal board's settings.
    #[must_use]
    pub fn personal(title: &str) -> Self {
        Self::new(
            title,
            None,
            SpacePosting::Admins,
            true,
            true,
            true,
            true,
            false,
        )
    }

    /// A discussion board's settings.
    #[must_use]
    pub fn community(title: &str, description: Option<&str>) -> Self {
        Self::new(
            title,
            description,
            SpacePosting::Everyone,
            true,
            true,
            true,
            true,
            true,
        )
    }

    /// A broadcast board's settings.
    #[must_use]
    pub fn broadcast(title: &str, description: Option<&str>) -> Self {
        Self::new(
            title,
            description,
            SpacePosting::Admins,
            true,
            true,
            true,
            true,
            true,
        )
    }

    /// The mode.
    #[must_use]
    pub fn mode(&self) -> BoardMode {
        BoardMode::of(self.posting)
    }

    /// With a mode.
    #[must_use]
    pub fn with_mode(mut self, mode: BoardMode) -> Self {
        if mode != self.mode() {
            self.posting = if mode == BoardMode::Broadcast {
                SpacePosting::Admins
            } else {
                SpacePosting::Everyone
            };
        }
        self
    }

    /// Whether the settings are valid.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        SpaceProperty::are_valid(&self.properties)
            && self.cleanup >= 0
            && (0..=super::MAX_NEWCOMER_WAIT).contains(&self.newcomer_wait)
            && self.picture.as_ref().is_none_or(|p| p.is_well_formed())
    }

    /// Writes the signed layout.
    #[must_use]
    pub fn write_to(&self, w: LpWriter) -> LpWriter {
        let w = SpaceProperty::write(w, &self.properties)
            .str(self.posting.name())
            .bool(self.comments)
            .bool(self.votes)
            .bool(self.media)
            .bool(self.remote)
            .bool(self.listed)
            .int(self.cleanup);
        Picture::write_optional(w, self.picture.as_ref()).int(self.newcomer_wait as i64)
    }
}

/// A board item's content.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BoardContent {
    /// Title (posts), plain text.
    pub title: Option<String>,
    /// Text, rich markup whose images are files of `items`.
    pub text: Option<String>,
    /// What the item shares (files, media, contacts, spaces); its files are in the board's container.
    #[serde(default)]
    pub items: Vec<Shareable>,
    /// Identity of another network.
    pub alias: Option<Alias>,
    /// How far into the board's log its author had read.
    pub log_head: Option<SpaceLogHead>,
    /// The bytes the content was read from.
    #[serde(skip)]
    pub received: Received,
}

content!(BoardContent, "objects/boards.capnp:BoardContent");

impl BoardContent {
    /// Content with files.
    pub fn of(title: Option<&str>, text: Option<&str>, files: Vec<FileReference>) -> Self {
        Self {
            title: title.map(str::to_owned),
            text: text.map(str::to_owned),
            items: files.into_iter().map(Shareable::file).collect(),
            ..Self::default()
        }
    }

    /// With an alias.
    #[must_use]
    pub fn with_alias(mut self, alias: Option<Alias>) -> Self {
        self.alias = alias;
        self.received = Received::default();
        self
    }

    /// The content with how far into the board's log its author had read.
    #[must_use]
    pub fn with_log_head(mut self, head: Option<SpaceLogHead>) -> Self {
        self.log_head = head;
        self.received = Received::default();
        self
    }

    /// Only the title and the plain text, for content whose author is not proven: nothing in it can be tapped.
    #[must_use]
    pub fn inert(&self) -> Self {
        Self {
            title: self.title.clone(),
            text: self.plain_text().map(|t| super::markup::escape(&t)),
            ..Self::default()
        }
    }

    /// The files it shares.
    #[must_use]
    pub fn media(&self) -> Vec<&FileReference> {
        Shareable::all_references(&self.items)
    }

    /// The text as a reader shows it, parsed as rich markup, with `author` the item's verified signer (never an alias),
    /// whose being a bot or host keeps buttons live ([`super::markup::render`]).
    #[must_use]
    pub fn body(&self, author: Option<&PeerAddress>) -> Vec<super::markup::Node> {
        super::markup::render(
            self.text.as_deref(),
            super::TextFormat::Rich,
            &self.items,
            author,
        )
    }

    /// The text without its markup.
    #[must_use]
    pub fn plain_text(&self) -> Option<String> {
        super::markup::plain_text(self.text.as_deref(), super::TextFormat::Rich)
    }

    /// The encoded content its item hashes.
    ///
    /// # Errors
    ///
    /// Fails when the content does not encode.
    pub fn encode(content: Option<&Self>) -> Result<Vec<u8>> {
        content.map_or(Ok(Vec::new()), encode_content)
    }

    /// Whether it fits an item of a type and the board's limits.
    #[must_use]
    pub fn fits(
        &self,
        shape: BoardItemType,
        max_title: usize,
        max_text: usize,
        max_media: usize,
    ) -> bool {
        let post = shape == BoardItemType::Post;
        let blank = |s: &Option<String>| s.as_ref().is_none_or(|s| s.trim().is_empty());
        let len = |s: &Option<String>| s.as_ref().map_or(0, |s| utf16_len(s));
        !((post && blank(&self.title))
            || len(&self.title) > max_title
            || (!post && self.title.is_some())
            || (!post && blank(&self.text))
            || !self.is_well_formed()
            || len(&self.text) > max_text
            || self.items.len() > max_media)
    }

    /// Whether its items and alias are well formed.
    pub fn is_well_formed(&self) -> bool {
        self.items.iter().all(Shareable::is_well_formed)
            && self.alias.as_ref().is_none_or(Alias::is_well_formed)
    }
}

/// A board log entry.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardEntry {
    /// The board.
    pub board: SpaceAddress,
    /// The position, from 0.
    pub seq: i64,
    /// The hash of the previous entry, empty at 0.
    #[serde(default)]
    pub prev: Bytes,
    /// What the entry does.
    #[serde(rename = "type")]
    pub kind: BoardEntryType,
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
    pub settings: Option<BoardSettings>,
    /// Item it acts on.
    pub item_uuid: Option<Uuid>,
    /// When a ban or mute ends (0 never).
    #[serde(default)]
    pub until: i64,
    /// A private board's create or rekey commitment to the public keys of the epoch it starts (empty otherwise).
    #[serde(default)]
    pub epoch_keys: Bytes,
    /// When it happened, in milliseconds since the Unix epoch.
    pub time: i64,
    /// The key that signed it.
    pub signer: TypedKey,
    /// The signature over its signing bytes.
    pub signature: Bytes,
}

impl BoardEntry {
    /// A signed entry extending a board's log.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn create(
        board: &SpaceAddress,
        head: Option<&BoardState>,
        kind: BoardEntryType,
        actor: &PeerAddress,
        target: Option<&PeerAddress>,
        role: Option<SpaceRole>,
        permissions: Vec<SpacePermission>,
        settings: Option<BoardSettings>,
        item_uuid: Option<Uuid>,
        until: i64,
        session: &SigningKeyPair,
    ) -> Self {
        Self::create_committed(
            board,
            head,
            kind,
            actor,
            target,
            role,
            permissions,
            settings,
            item_uuid,
            until,
            Vec::new(),
            session,
        )
    }

    /// A signed entry extending a board's log, committing a private board's create or rekey to its epoch's keys.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn create_committed(
        board: &SpaceAddress,
        head: Option<&BoardState>,
        kind: BoardEntryType,
        actor: &PeerAddress,
        target: Option<&PeerAddress>,
        role: Option<SpaceRole>,
        permissions: Vec<SpacePermission>,
        settings: Option<BoardSettings>,
        item_uuid: Option<Uuid>,
        until: i64,
        epoch_keys: Vec<u8>,
        session: &SigningKeyPair,
    ) -> Self {
        let mut entry = Self {
            board: board.clone(),
            seq: head.map_or(0, |h| h.seq + 1),
            prev: Bytes(head.and_then(|h| h.hash.clone()).unwrap_or_default()),
            kind,
            actor: actor.clone(),
            target: target.cloned(),
            role,
            permissions,
            settings,
            item_uuid,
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

impl Signed for BoardEntry {
    fn tbs(&self) -> Vec<u8> {
        let mut w = LpWriter::label(label::BOARD_ENTRY)
            .str(&self.board.to_string())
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
        w.uuid(self.item_uuid.as_ref())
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
            && self.kind != BoardEntryType::Unknown
            && !self.actor.is_host()
            && (self.seq == 0) == self.prev.is_empty()
            && self.settings.as_ref().is_none_or(BoardSettings::is_valid)
            && self.item_uuid.is_none_or(|u| !u.is_nil())
            && self.until >= 0
            && (self.until == 0 || matches!(self.kind, BoardEntryType::Ban | BoardEntryType::Mute))
            && (self.epoch_keys.is_empty()
                || (self.epoch_keys.len() == EPOCH_KEYS_LENGTH
                    && matches!(self.kind, BoardEntryType::Create | BoardEntryType::Rekey)))
    }
}

/// A board item (post, comment, file, edit, delete).
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardItem {
    /// The board.
    pub board: SpaceAddress,
    /// 16 random bytes chosen by the author.
    pub item_uuid: Uuid,
    /// What the item is: a post or a comment.
    #[serde(rename = "type")]
    pub kind: BoardItemType,
    /// Answered or edited item.
    pub parent_uuid: Option<Uuid>,
    /// The thread's post, `None` for posts.
    pub root_uuid: Option<Uuid>,
    /// The author.
    pub author: PeerAddress,
    /// Hash of the encoded content.
    pub content_sha256: Bytes,
    /// When it happened, in milliseconds since the Unix epoch.
    pub time: i64,
    /// The key that signed it.
    pub signer: TypedKey,
    /// The signature over its signing bytes.
    pub signature: Bytes,
}

impl BoardItem {
    /// A signed item.
    ///
    /// # Errors
    ///
    /// Fails when the content holds invalid markup or does not encode.
    pub fn create(
        board: &SpaceAddress,
        kind: BoardItemType,
        parent_uuid: Option<Uuid>,
        root_uuid: Option<Uuid>,
        author: &PeerAddress,
        content: Option<&BoardContent>,
        session: &SigningKeyPair,
    ) -> Result<Self> {
        let mut item = Self {
            board: board.clone(),
            item_uuid: crate::crypto::uuid_v7(),
            kind,
            parent_uuid,
            root_uuid,
            author: author.clone(),
            content_sha256: Bytes(hash(&BoardContent::encode(content)?).to_vec()),
            time: now_ms(),
            signer: session.public_key().clone(),
            signature: Bytes::default(),
        };
        item.signature = Bytes(session.sign(&item.tbs()));
        Ok(item)
    }

    /// Whether encoded content is the content it signs.
    #[must_use]
    pub fn matches(&self, encoded: &[u8]) -> bool {
        self.content_sha256.0 == hash(encoded)
    }

    /// Whether a decoded content re-encodes to the content it signs.
    #[must_use]
    pub fn matches_content(&self, content: Option<&BoardContent>) -> bool {
        BoardContent::encode(content).is_ok_and(|e| self.matches(&e))
    }
}

impl Signed for BoardItem {
    fn tbs(&self) -> Vec<u8> {
        LpWriter::label(label::BOARD_ITEM)
            .str(&self.board.to_string())
            .uuid(Some(&self.item_uuid))
            .str(self.kind.name())
            .uuid(self.parent_uuid.as_ref())
            .uuid(self.root_uuid.as_ref())
            .str(&self.author.to_string())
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
        if self.item_uuid.is_nil()
            || self.author.is_host()
            || self.content_sha256.len() != HASH_LENGTH
        {
            return false;
        }
        let parent = self.parent_uuid.is_some_and(|u| !u.is_nil());
        let root = self.root_uuid.is_some_and(|u| !u.is_nil());
        match self.kind {
            BoardItemType::Post => self.parent_uuid.is_none() && self.root_uuid.is_none(),
            BoardItemType::Comment | BoardItemType::Edit | BoardItemType::Delete => parent && root,
            BoardItemType::Unknown => false,
        }
    }
}

/// A vote on an item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardVote {
    /// The board.
    pub board: SpaceAddress,
    /// The item voted on.
    pub item_uuid: Uuid,
    /// The voter.
    pub voter: PeerAddress,
    /// 1, -1 or 0.
    pub value: i32,
    /// When it happened, in milliseconds since the Unix epoch.
    pub time: i64,
    /// The key that signed it.
    pub signer: TypedKey,
    /// The signature over its signing bytes.
    pub signature: Bytes,
}

impl BoardVote {
    /// A signed vote.
    #[must_use]
    pub fn create(
        board: &SpaceAddress,
        item_uuid: Uuid,
        voter: &PeerAddress,
        value: i32,
        session: &SigningKeyPair,
    ) -> Self {
        let mut vote = Self {
            board: board.clone(),
            item_uuid,
            voter: voter.clone(),
            value,
            time: now_ms(),
            signer: session.public_key().clone(),
            signature: Bytes::default(),
        };
        vote.signature = Bytes(session.sign(&vote.tbs()));
        vote
    }
}

impl Signed for BoardVote {
    fn tbs(&self) -> Vec<u8> {
        LpWriter::label(label::BOARD_VOTE)
            .str(&self.board.to_string())
            .uuid(Some(&self.item_uuid))
            .str(&self.voter.to_string())
            .int(self.value as i64)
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
        !self.item_uuid.is_nil() && !self.voter.is_host() && (-1..=1).contains(&self.value)
    }
}

/// An item as listed: content, newest edit, score and moderation state.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardItemView {
    /// The signed item.
    pub item: BoardItem,
    /// Content (of the newest edit, if any).
    #[serde(default, with = "crate::encoding::content::optional")]
    pub content: Option<BoardContent>,
    /// The signed edit the content comes from, `None` if never edited.
    pub edit: Option<BoardItem>,
    /// Up votes minus down votes.
    #[serde(default)]
    pub score: i64,
    /// The up votes.
    #[serde(default)]
    pub upvotes: i64,
    /// The down votes.
    #[serde(default)]
    pub downvotes: i64,
    /// The comments under a post (all depths).
    #[serde(default)]
    pub comments: i64,
    /// The depth of a comment (1 for answers to the post), 0 for posts.
    #[serde(default)]
    pub depth: i32,
    /// Whether pinned.
    #[serde(default)]
    pub pinned: bool,
    /// Whether locked.
    #[serde(default)]
    pub locked: bool,
    /// Removed by a moderator.
    #[serde(default)]
    pub removed: bool,
    /// Deleted by its author.
    #[serde(default)]
    pub deleted: bool,
    /// The modification sequence of its last change. It only grows, so a client can ask for what changed after one it knows.
    #[serde(default)]
    pub modseq: i64,
    /// Withheld by its server's administrators: the server keeps it but no longer serves its content.
    #[serde(default)]
    pub withheld: bool,
    /// What is known of the author, by this client.
    pub author: Option<AuthorStatus>,
}

impl BoardItemView {
    /// The view with what is known of its author; content nobody proves is made inert.
    #[must_use]
    pub fn with_author(mut self, status: AuthorStatus) -> Self {
        if !status.is_proven() {
            self.content = self.content.map(|c| c.inert());
        }
        self.author = Some(status);
        self
    }
}

/// Changes of a board since a cursor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardChanges {
    /// The board.
    pub board: SpaceAddress,
    /// The new log entries.
    #[serde(default)]
    pub entries: Vec<BoardEntry>,
    /// The new or changed items.
    #[serde(default)]
    pub items: Vec<BoardItemView>,
    /// The cursor to continue from.
    #[serde(default)]
    pub cursor: i64,
    /// Whether another page follows.
    #[serde(default)]
    pub more: bool,
}

/// A board change cursor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardCursor {
    /// The board.
    pub board: SpaceAddress,
    /// The last change seen, 0 for everything.
    pub after: i64,
}

/// A board as listed.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardInfo {
    /// The board.
    pub board: SpaceAddress,
    /// What kind of board it is.
    #[serde(rename = "type")]
    pub kind: BoardType,
    /// Settings (absent for private boards).
    pub settings: Option<BoardSettings>,
    /// The owner.
    pub owner: Option<PeerAddress>,
    /// The number of administrators.
    #[serde(default)]
    pub admins: i32,
    /// The number of posts.
    #[serde(default)]
    pub posts: i64,
    /// The head of the board's log, `None` while it is empty.
    pub log_head: Option<AccountLogHead>,
    /// When it was created, in milliseconds since the Unix epoch.
    #[serde(default)]
    pub created: i64,
    /// Whether it was deleted.
    #[serde(default)]
    pub deleted: bool,
}

/// A private board invitation, mailed in a `boards.invite` message.
#[skip_serializing_none]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardInvite {
    /// The board.
    pub board: SpaceAddress,
    /// The space's nonce; only private spaces have one.
    pub nonce: Option<Bytes>,
    /// The secrets of the epochs the invitee may read, the newest last.
    #[serde(default)]
    pub secrets: Vec<SpaceSecrets>,
    /// The origin's host keys.
    #[serde(default)]
    pub host_keys: Vec<HostKey>,
    /// The board log's head at invitation, to pin.
    pub log_head: Option<AccountLogHead>,
    /// The role offered.
    pub role: Option<SpaceRole>,
    /// The board's owner secret, only when the board is handed on to the recipient (with transfer); `None` otherwise. The new owner replaces the owner key at once with one of its own.
    pub owner_secret: Option<Bytes>,
    /// The administrator permissions offered with the administrator role. They are only shown, because the signed `invite` entry in the board's log is what applies them, and members check it.
    #[serde(default)]
    pub permissions: Vec<SpacePermission>,
}

impl std::fmt::Debug for BoardInvite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoardInvite")
            .field("board", &self.board)
            .field("secrets", &self.secrets)
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

/// A notice that someone answered or mentioned an item.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardNotice {
    /// The board.
    pub board: SpaceAddress,
    /// Who replied or acted.
    pub actor: PeerAddress,
    /// The reply (or the item acted on), `None` for log changes.
    pub item_uuid: Uuid,
    /// The item that was answered, `None` if none.
    pub parent_uuid: Option<Uuid>,
}

/// A sealed private board record.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BoardRecord {
    /// A log entry, may be `None`.
    pub entry: Option<BoardEntry>,
    /// An item, may be `None`.
    pub item: Option<BoardItem>,
    /// The item's content, may be `None`.
    #[serde(default, with = "crate::encoding::content::optional")]
    pub content: Option<BoardContent>,
    /// A vote, may be `None`.
    pub vote: Option<BoardVote>,
    /// The standing that proves the author's session, for readers of a deleted account.
    pub standing: Option<Standing>,
    /// The pass that reaches the author from this space.
    pub pass: Option<ReachPass>,
    /// Secrets sealed to the account an entry names.
    pub keys: Option<SealedKey>,
}

/// A followed board, kept in the `boards.subscriptions` sync collection.
#[skip_serializing_none]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardSubscription {
    /// The board.
    pub board: SpaceAddress,
    /// What kind of board it is.
    #[serde(rename = "type")]
    pub kind: BoardType,
    /// When it was followed (ms).
    #[serde(default)]
    pub added: i64,
    /// The pinned head of the board's log, `None` if not seen yet.
    pub log_head: Option<AccountLogHead>,
    /// The space's nonce; only private spaces have one.
    pub nonce: Option<Bytes>,
    /// The space's secrets, one per epoch; only private spaces have them.
    #[serde(default)]
    pub secrets: Vec<SpaceSecrets>,
    /// A private board's owner secret, held only while this account owns the board; `None` otherwise.
    pub owner_secret: Option<Bytes>,
}

impl std::fmt::Debug for BoardSubscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoardSubscription")
            .field("board", &self.board)
            .field("kind", &self.kind)
            .field("added", &self.added)
            .field("log_head", &self.log_head)
            .field("secrets", &self.secrets)
            .finish_non_exhaustive()
    }
}

/// A board's state, replayed from its log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardState {
    /// The board's address.
    pub board: SpaceAddress,
    /// What kind of board it is.
    pub kind: BoardType,
    /// Settings (absent before `create`).
    pub settings: Option<BoardSettings>,
    /// Who holds which role, and who is banned, muted or invited.
    pub membership: SpaceMembership,
    /// The items moderators pinned.
    pub pinned: BTreeSet<Uuid>,
    /// The items moderators locked.
    pub locked: BTreeSet<Uuid>,
    /// The items moderators removed.
    pub removed: BTreeSet<Uuid>,
    /// Whether it was deleted.
    pub deleted: bool,
    /// Head sequence (-1 empty).
    pub seq: i64,
    /// The hash of the newest log entry, `None` before the first.
    pub hash: Option<Vec<u8>>,
    /// When the newest log entry was written, in milliseconds since the Unix epoch.
    pub time: i64,
    clock: i64,
}

impl BoardState {
    /// The state before any entry.
    #[must_use]
    pub fn empty(board: &SpaceAddress, kind: BoardType) -> Self {
        Self {
            board: board.clone(),
            kind,
            settings: None,
            membership: SpaceMembership::default(),
            pinned: BTreeSet::new(),
            locked: BTreeSet::new(),
            removed: BTreeSet::new(),
            deleted: false,
            seq: -1,
            hash: None,
            time: 0,
            clock: 0,
        }
    }

    /// A personal board's state (it has no log of its own until an entry).
    #[must_use]
    pub fn personal(board: &SpaceAddress) -> Self {
        let mut state = Self::empty(board, BoardType::Personal);
        if let Some(owner) = board.owner_if_personal() {
            state.settings = Some(BoardSettings::personal(&owner.to_string()));
            state.membership = SpaceMembership::owned(owner);
        }
        state
    }

    /// The state judged at a fixed time.
    #[must_use]
    pub fn at(&self, time: i64) -> Self {
        Self {
            clock: time.max(0),
            ..self.clone()
        }
    }

    /// The state after entries.
    ///
    /// # Errors
    ///
    /// Fails at the first entry [`Self::apply`] refuses.
    pub fn apply_all(&self, entries: &[BoardEntry]) -> Result<Self> {
        let mut state = self.clone();
        for e in entries {
            state = state.apply(e)?;
        }
        Ok(state)
    }

    /// The state after an entry, or `SPACE_LOG_INVALID`.
    ///
    /// # Errors
    ///
    /// Fails with `SPACE_LOG_INVALID` when the entry is malformed, for another board, not signed, not the next in
    /// sequence, or not allowed by the board's rules.
    pub fn apply(&self, entry: &BoardEntry) -> Result<Self> {
        if entry.board != self.board || !entry.verify_signature() {
            return Err(invalid(
                "The entry is malformed, for another board, or not signed",
            ));
        }
        if entry.seq != self.seq + 1
            || entry.seq >= limits::SPACE_LOG_MAX_ENTRIES
            || entry.prev.0 != self.hash.clone().unwrap_or_default()
        {
            return Err(invalid("The entry does not extend the board's log"));
        }
        if entry.time < self.time {
            return Err(invalid("The entry is older than the log's head"));
        }
        if let Some(refusal) =
            self.membership
                .check_epoch(self.is_private(), entry.kind.name(), &entry.epoch_keys)
        {
            return Err(invalid(refusal));
        }
        if let Some(refusal) = board_rules::check_entry(&self.at(entry.time), entry) {
            return Err(invalid(refusal));
        }
        let mut next = self.clone();
        if matches!(
            entry.kind,
            BoardEntryType::Create | BoardEntryType::Settings
        ) {
            next.settings = entry.settings.clone();
        }
        next.membership = self.membership.apply(
            entry.kind.name(),
            &entry.actor,
            entry.target.as_ref(),
            entry.role,
            &entry.permissions,
            entry.time,
            entry.until,
            true,
        );
        if !entry.epoch_keys.is_empty() {
            next.membership = next.membership.with_epoch(&entry.epoch_keys, entry.time);
        }
        next.deleted |= entry.kind == BoardEntryType::Delete;
        if let Some(item) = entry.item_uuid {
            match entry.kind {
                BoardEntryType::RemoveItem => next.removed.insert(item),
                BoardEntryType::RestoreItem => next.removed.remove(&item),
                BoardEntryType::Pin => next.pinned.insert(item),
                BoardEntryType::Unpin => next.pinned.remove(&item),
                BoardEntryType::Lock => next.locked.insert(item),
                BoardEntryType::Unlock => next.locked.remove(&item),
                _ => false,
            };
        }
        next.seq = entry.seq;
        next.hash = Some(entry.hash().to_vec());
        next.time = entry.time;
        Ok(next)
    }

    /// Whether the board was created.
    #[must_use]
    pub fn exists(&self) -> bool {
        self.settings.is_some()
    }

    /// Whether an item is pinned.
    #[must_use]
    pub fn is_pinned(&self, item: &Uuid) -> bool {
        self.pinned.contains(item)
    }

    /// Whether an item is locked.
    #[must_use]
    pub fn is_locked(&self, item: &Uuid) -> bool {
        self.locked.contains(item)
    }

    /// Whether an item is removed.
    #[must_use]
    pub fn is_removed(&self, item: &Uuid) -> bool {
        self.removed.contains(item)
    }

    /// Bans holding now.
    #[must_use]
    pub fn bans(&self) -> BTreeMap<PeerAddress, SpaceRestriction> {
        self.membership.bans_at(self.now())
    }

    /// Mutes holding now.
    #[must_use]
    pub fn mutes(&self) -> BTreeMap<PeerAddress, SpaceRestriction> {
        self.membership.mutes_at(self.now())
    }

    /// The log head.
    #[must_use]
    pub fn head(&self) -> Option<AccountLogHead> {
        self.hash.as_ref().map(|h| AccountLogHead {
            seq: self.seq,
            hash: Bytes(h.clone()),
        })
    }

    /// Since when an account holds its role or invitation.
    #[must_use]
    pub fn since(&self, account: &PeerAddress) -> Option<i64> {
        self.membership.since.get(account).copied()
    }

    /// An open invitation.
    #[must_use]
    pub fn invitation(&self, account: &PeerAddress) -> Option<&SpaceInvitation> {
        self.membership.invited.get(account)
    }
}

impl SpaceState for BoardState {
    fn membership(&self) -> &SpaceMembership {
        &self.membership
    }
    fn is_private(&self) -> bool {
        self.kind == BoardType::Private
    }
    fn is_deleted(&self) -> bool {
        self.deleted
    }
    fn now(&self) -> i64 {
        if self.clock > 0 { self.clock } else { now_ms() }
    }
}

/// A string's length in UTF-16 code units, which the limits are defined in.
pub(crate) fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// Whether a value is a label: not blank, at most `max` UTF-16 code units, and free of control characters and bidi
/// controls, which could hide or reorder what readers see.
///
/// Zero-width joiners stay allowed.
#[must_use]
pub fn is_label(value: &str, max: usize) -> bool {
    super::validate::text(value, max)
}

/// Whether a value is absent or a label.
#[must_use]
pub fn is_optional_label(value: Option<&str>, max: usize) -> bool {
    value.is_none_or(|v| is_label(v, max))
}

pub(crate) fn invalid(message: impl Into<String>) -> Error {
    Error::verification(VerificationReason::SpaceLogInvalid, message)
}
