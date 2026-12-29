//! Routing preferences, contact rules and muted threads.

use super::entries::mail_folder;
use super::entries::{MailboxEntry, MailboxState};
use super::rules::MailRule;
use crate::objects::{InboxCategory, PeerAddress, Shareable, ShareableType, SharedCategory};
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use std::collections::{BTreeMap, HashMap, HashSet};
use uuid::Uuid;

/// A rule for a sender.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactRule {
    /// The sender the rule applies to.
    pub address: PeerAddress,
    /// Categories dropped on arrival.
    #[serde(default)]
    pub blocked_categories: Vec<InboxCategory>,
    /// Folder the sender's messages go to.
    pub folder_uuid: Option<Uuid>,
}

impl ContactRule {
    /// Whether a category is dropped.
    #[must_use]
    pub fn blocks(&self, category: InboxCategory) -> bool {
        self.blocked_categories.contains(&category)
    }

    /// Whether it does nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.blocked_categories.is_empty() && self.folder_uuid.is_none()
    }
}

/// Where categories are filed.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct InboxPreferences {
    /// Category (or `share:<kind>`) to folder.
    #[serde(default)]
    pub routing: BTreeMap<String, Uuid>,
}

pub(super) const SHARED_PREFIX: &str = "share:";

pub(crate) fn shared_name(category: SharedCategory) -> &'static str {
    match category {
        SharedCategory::Files => "files",
        SharedCategory::Media => "media",
        SharedCategory::Contacts => "contacts",
        SharedCategory::Links => "links",
        SharedCategory::Unknown => "unknown",
    }
}

impl InboxPreferences {
    /// The folder of a category.
    #[must_use]
    pub fn folder_for(&self, category: InboxCategory) -> Uuid {
        self.routing
            .get(category.name())
            .copied()
            .unwrap_or_else(|| Self::default_folder(category))
    }

    /// Routes a category (none or its default: the default).
    #[must_use]
    pub fn with_route(&self, category: InboxCategory, folder_uuid: Option<Uuid>) -> Self {
        let mut routing = self.routing.clone();
        match folder_uuid.filter(|f| *f != Self::default_folder(category)) {
            Some(f) => routing.insert(category.name().into(), f),
            None => routing.remove(category.name()),
        };
        Self { routing }
    }

    /// The folder of shared things of a kind.
    pub fn folder_for_shared(&self, category: SharedCategory) -> Uuid {
        self.routing
            .get(&format!("{SHARED_PREFIX}{}", shared_name(category)))
            .copied()
            .unwrap_or_else(mail_folder::shared)
    }

    /// Routes shared things of a kind.
    #[must_use]
    pub fn with_shared_route(&self, category: SharedCategory, folder_uuid: Option<Uuid>) -> Self {
        let mut routing = self.routing.clone();
        let key = format!("{SHARED_PREFIX}{}", shared_name(category));
        match folder_uuid.filter(|f| *f != mail_folder::shared()) {
            Some(f) => routing.insert(key, f),
            None => routing.remove(&key),
        };
        Self { routing }
    }

    /// A category's default folder.
    #[must_use]
    pub fn default_folder(category: InboxCategory) -> Uuid {
        match category {
            InboxCategory::Notification => mail_folder::notifications(),
            InboxCategory::Invitation => mail_folder::invitations(),
            InboxCategory::Share => mail_folder::shared(),
            _ => mail_folder::inbox(),
        }
    }
}

/// A muted notification thread.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutedThread {
    /// The muted thread.
    pub thread_uuid: Uuid,
    /// The account that sends the thread.
    pub sender: PeerAddress,
    /// When it was muted, in milliseconds since the Unix epoch.
    pub muted: i64,
}

/// What kind of things a list of items shares (its first item's).
#[must_use]
pub fn shared_category_of(items: &[Shareable]) -> Option<SharedCategory> {
    let first = items.first()?;
    Some(match first.kind {
        ShareableType::File if first.media.is_some() => SharedCategory::Media,
        ShareableType::File => SharedCategory::Files,
        ShareableType::Contact => SharedCategory::Contacts,
        ShareableType::Link => SharedCategory::Links,
        ShareableType::Unknown => SharedCategory::Unknown,
    })
}

/// The folder a message is in: where it was moved, or where its contact's rule, the filter rules or the routing put it.
/// Folders not among `folders` are passed over (`None`: every folder exists).
#[must_use]
pub fn folder_of(
    entry: &MailboxEntry,
    state: &MailboxState,
    preferences: &InboxPreferences,
    rules: &HashMap<PeerAddress, ContactRule>,
    filters: &[MailRule],
    folders: Option<&HashSet<Uuid>>,
) -> Uuid {
    let exists =
        |f: &Uuid| mail_folder::is_standard(f) || folders.is_none_or(|held| held.contains(f));
    if let Some(f) = state.folder_uuid {
        return if exists(&f) {
            f
        } else {
            mail_folder::archive()
        };
    }
    let rule = entry.stamp.as_ref().and_then(|s| rules.get(&s.sender));
    if let Some(f) = rule.and_then(|r| r.folder_uuid).filter(exists) {
        return f;
    }
    if let Some(f) = MailRule::apply(filters, entry, folders).folder_uuid {
        return f;
    }
    let category = entry.category();
    let mut routed = preferences.folder_for(category);
    // shared things are filed under Shared, unless the account routes their kind to a folder of its own
    if routed == mail_folder::shared()
        && let Some(shared) = entry.summary.as_ref().and_then(|s| s.shared)
    {
        routed = preferences.folder_for_shared(shared);
    }
    if exists(&routed) {
        routed
    } else {
        InboxPreferences::default_folder(category)
    }
}
