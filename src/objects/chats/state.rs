//! A chat's state, replayed from its log.

use super::ChatEntryType;
use super::messages::ChatEntry;
use super::settings::ChatSettings;
use crate::encoding::Bytes;
use crate::error::Result;
use crate::objects::boards::invalid;
use crate::objects::{
    AccountLogHead, PeerAddress, Signed, SpaceAddress, SpaceInvitation, SpaceMembership,
    SpaceRestriction,
};
use crate::protocol::constant;
use crate::protocol::now_ms;
use crate::verify::{SpaceState, chat_rules};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

/// A group chat's state, replayed from its log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatState {
    /// The chat's address.
    pub chat: SpaceAddress,
    /// Settings (absent before `create`).
    pub settings: Option<ChatSettings>,
    /// Who holds which role, and who is banned, muted or invited.
    pub membership: SpaceMembership,
    /// The messages moderators pinned.
    pub pinned: BTreeSet<Uuid>,
    /// The messages moderators removed.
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

impl ChatState {
    /// The state before any entry.
    #[must_use]
    pub fn empty(chat: &SpaceAddress) -> Self {
        Self {
            chat: chat.clone(),
            settings: None,
            membership: SpaceMembership::default(),
            pinned: BTreeSet::new(),
            removed: BTreeSet::new(),
            deleted: false,
            seq: -1,
            hash: None,
            time: 0,
            clock: 0,
        }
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
    pub fn apply_all(&self, entries: &[ChatEntry]) -> Result<Self> {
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
    /// Fails with `SPACE_LOG_INVALID` when the entry is malformed, for another chat, not signed, not the next in
    /// sequence, or not allowed by the chat's rules.
    pub fn apply(&self, entry: &ChatEntry) -> Result<Self> {
        if entry.chat != self.chat || !entry.verify_signature() {
            return Err(invalid(
                "The entry is malformed, for another chat, or not signed",
            ));
        }
        if entry.seq != self.seq + 1
            || entry.seq >= constant::SPACE_LOG_MAX_ENTRIES
            || entry.prev.0 != self.hash.clone().unwrap_or_default()
        {
            return Err(invalid("The entry does not extend the chat's log"));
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
        if let Some(refusal) = chat_rules::check_entry(&self.at(entry.time), entry) {
            return Err(invalid(refusal));
        }
        let mut next = self.clone();
        if matches!(entry.kind, ChatEntryType::Create | ChatEntryType::Settings) {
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
            self.is_private(),
        );
        if !entry.epoch_keys.is_empty() {
            next.membership = next.membership.with_epoch(&entry.epoch_keys, entry.time);
        }
        next.deleted |= entry.kind == ChatEntryType::Delete;
        if let Some(message) = entry.message_uuid {
            match entry.kind {
                ChatEntryType::Pin => next.pinned.insert(message),
                ChatEntryType::Unpin => next.pinned.remove(&message),
                ChatEntryType::RemoveMessage => next.removed.insert(message),
                ChatEntryType::RestoreMessage => next.removed.remove(&message),
                _ => false,
            };
        }
        next.seq = entry.seq;
        next.hash = Some(entry.hash().to_vec());
        next.time = entry.time;
        Ok(next)
    }

    /// Whether the chat was created.
    #[must_use]
    pub fn exists(&self) -> bool {
        self.settings.is_some()
    }

    /// Whether a message is pinned.
    #[must_use]
    pub fn is_pinned(&self, message: &Uuid) -> bool {
        self.pinned.contains(message)
    }

    /// Whether a message is removed.
    #[must_use]
    pub fn is_removed(&self, message: &Uuid) -> bool {
        self.removed.contains(message)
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

    /// Owner, administrators and members.
    #[must_use]
    pub fn size(&self) -> usize {
        self.membership.size()
    }
}

impl SpaceState for ChatState {
    fn membership(&self) -> &SpaceMembership {
        &self.membership
    }
    fn is_private(&self) -> bool {
        self.chat.is_private()
    }
    fn is_deleted(&self) -> bool {
        self.deleted
    }
    fn now(&self) -> i64 {
        if self.clock > 0 { self.clock } else { now_ms() }
    }
}
