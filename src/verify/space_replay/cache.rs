//! The newest messages of a chat, with everything folded in.

use crate::objects::{
    AuthorStatus, ChatContent, ChatMessage, ChatMessageType, ChatMessageView, ChatState,
    PeerAddress,
};
use crate::verify::chat_rules;
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use std::collections::{BTreeMap, HashMap, VecDeque};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub(super) struct Folded {
    pub(super) message: ChatMessage,
    pub(super) seq: i64,
    pub(super) author: AuthorStatus,
    pub(super) content: Option<ChatContent>,
    pub(super) edit: Option<ChatMessage>,
    pub(super) deleted: bool,
    pub(super) reactions: BTreeMap<PeerAddress, String>,
}

/// A chat message kept in a [`ChatCacheSnapshot`].
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchivedChatMessage {
    /// The message as signed.
    pub message: ChatMessage,
    /// The opened content, `None` when it was deleted or did not open.
    pub content: Option<ChatContent>,
    /// Newest edit or the delete.
    pub edit: Option<ChatMessage>,
    /// The message's position in the chat.
    pub seq: i64,
    /// Whether it was deleted.
    #[serde(default)]
    pub deleted: bool,
    /// The reactions to the message, by author address.
    #[serde(default)]
    pub reactions: BTreeMap<String, String>,
    /// What was known of the author.
    pub author: AuthorStatus,
}

/// A [`ChatCache`] as written to disk.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ChatCacheSnapshot {
    /// The cached messages, oldest first.
    #[serde(default)]
    pub messages: Vec<ArchivedChatMessage>,
    /// Read markers by author.
    #[serde(default)]
    pub read: BTreeMap<String, Uuid>,
    /// The position the cache has read to.
    #[serde(default)]
    pub cursor: i64,
}

/// The newest messages of a chat with their edits, deletes, reactions and read markers folded in.
#[derive(Debug, Clone)]
pub struct ChatCache {
    pub(super) capacity: usize,
    order: VecDeque<Uuid>,
    messages: HashMap<Uuid, Folded>,
    pub(super) read: BTreeMap<PeerAddress, Uuid>,
    cursor: i64,
}

impl ChatCache {
    /// A cache of at most `capacity` messages.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            order: VecDeque::new(),
            messages: HashMap::new(),
            read: BTreeMap::new(),
            cursor: 0,
        }
    }

    /// Whether a message type folds into the cache.
    #[must_use]
    pub fn folds(kind: ChatMessageType) -> bool {
        matches!(
            kind,
            ChatMessageType::Message
                | ChatMessageType::Edit
                | ChatMessageType::Delete
                | ChatMessageType::Reaction
                | ChatMessageType::Read
        )
    }

    /// The rule target of a kept message.
    #[must_use]
    pub fn target(&self, message: Option<Uuid>) -> Option<chat_rules::Target> {
        let f = self.messages.get(&message?)?;
        Some(chat_rules::Target {
            author: f.message.author.clone(),
            kind: f.message.kind,
            deleted: f.deleted,
        })
    }

    /// Folds a message in.
    pub fn apply(
        &mut self,
        message: &ChatMessage,
        content: Option<&ChatContent>,
        seq: i64,
        author: AuthorStatus,
    ) {
        self.cursor = self.cursor.max(seq);
        if !author.is_proven() && message.kind != ChatMessageType::Message {
            return;
        }
        let target = message.target_uuid.and_then(|t| self.messages.get_mut(&t));
        match message.kind {
            // a call's record shows in its direct chat like a message (no group's rules let one in)
            ChatMessageType::Message | ChatMessageType::Call => {
                if !self.messages.contains_key(&message.message_uuid) {
                    self.order.push_back(message.message_uuid);
                    self.messages.insert(
                        message.message_uuid,
                        Folded {
                            message: message.clone(),
                            seq,
                            author,
                            content: content.cloned(),
                            edit: None,
                            deleted: false,
                            reactions: BTreeMap::new(),
                        },
                    );
                    self.evict();
                }
            }
            ChatMessageType::Edit => {
                if let Some(t) = target
                    && !t.deleted
                    && t.message.author == message.author
                    && t.edit.as_ref().is_none_or(|e| e.time <= message.time)
                {
                    t.content = content.cloned();
                    t.edit = Some(message.clone());
                    t.author = t.author.weaker(author);
                }
            }
            ChatMessageType::Delete => {
                if let Some(t) = target.filter(|t| t.message.author == message.author) {
                    t.deleted = true;
                    t.content = None;
                    t.edit = Some(message.clone());
                    t.reactions.clear();
                }
            }
            ChatMessageType::Reaction => {
                if let (Some(t), Some(c)) = (target, content)
                    && !t.deleted
                {
                    match c.reaction.as_deref().filter(|r| !r.is_empty()) {
                        Some(r) => t.reactions.insert(message.author.clone(), r.to_owned()),
                        None => t.reactions.remove(&message.author),
                    };
                }
            }
            ChatMessageType::Read => {
                if let Some(t) = message.target_uuid {
                    self.read.insert(message.author.clone(), t);
                }
            }
            _ => {}
        }
    }

    fn evict(&mut self) {
        while self.messages.len() > self.capacity {
            match self.order.pop_front() {
                Some(id) => self.messages.remove(&id),
                None => break,
            };
        }
    }

    /// The kept messages as views, oldest first.
    #[must_use]
    pub fn views(&self, state: Option<&ChatState>) -> Vec<ChatMessageView> {
        let mut views: Vec<ChatMessageView> = self
            .order
            .iter()
            .filter_map(|id| self.messages.get(id))
            .map(|f| {
                let id = f.message.message_uuid;
                let mut counts = BTreeMap::new();
                for r in f.reactions.values() {
                    *counts.entry(r.clone()).or_insert(0) += 1;
                }
                let removed = state.is_some_and(|s| s.is_removed(&id));
                ChatMessageView {
                    message: Some(f.message.clone()),
                    content: if removed { None } else { f.content.clone() },
                    edit: f.edit.clone(),
                    seq: f.seq,
                    deleted: f.deleted,
                    removed,
                    pinned: state.is_some_and(|s| s.is_pinned(&id)),
                    reactions: counts,
                    modseq: f.seq,
                    withheld: false,
                    service: None,
                    author: None,
                }
                .with_author(f.author)
            })
            .collect();
        views.sort_by_key(|v| v.seq);
        views
    }

    /// The newest message each account read.
    #[must_use]
    pub fn read_markers(&self) -> &BTreeMap<PeerAddress, Uuid> {
        &self.read
    }

    /// The newest position folded.
    #[must_use]
    pub fn cursor(&self) -> i64 {
        self.cursor
    }

    /// Whether a message is kept.
    #[must_use]
    pub fn contains(&self, message: &Uuid) -> bool {
        self.messages.contains_key(message)
    }

    /// An export of the kept messages.
    #[must_use]
    pub fn export(&self) -> ChatCacheSnapshot {
        ChatCacheSnapshot {
            messages: self
                .order
                .iter()
                .filter_map(|id| self.messages.get(id))
                .map(|f| ArchivedChatMessage {
                    message: f.message.clone(),
                    content: f.content.clone(),
                    edit: f.edit.clone(),
                    seq: f.seq,
                    deleted: f.deleted,
                    author: f.author,
                    reactions: f
                        .reactions
                        .iter()
                        .map(|(a, r)| (a.to_string(), r.clone()))
                        .collect(),
                })
                .collect(),
            read: self.read.iter().map(|(a, u)| (a.to_string(), *u)).collect(),
            cursor: self.cursor,
        }
    }

    /// Merges an export under the kept messages (kept ones win).
    pub fn restore(&mut self, snapshot: &ChatCacheSnapshot) {
        let mut merged: HashMap<Uuid, Folded> = HashMap::new();
        for a in &snapshot.messages {
            let reactions = a
                .reactions
                .iter()
                .filter_map(|(k, v)| PeerAddress::parse(k).ok().map(|p| (p, v.clone())))
                .collect();
            merged.insert(
                a.message.message_uuid,
                Folded {
                    message: a.message.clone(),
                    seq: a.seq,
                    author: a.author,
                    content: a.content.clone(),
                    edit: a.edit.clone(),
                    deleted: a.deleted,
                    reactions,
                },
            );
        }
        merged.extend(self.messages.drain());
        let mut all: Vec<Folded> = merged.into_values().collect();
        all.sort_by_key(|f| f.seq);
        self.order = all.iter().map(|f| f.message.message_uuid).collect();
        self.messages = all
            .into_iter()
            .map(|f| (f.message.message_uuid, f))
            .collect();
        self.evict();
        for (author, id) in &snapshot.read {
            if let Ok(author) = PeerAddress::parse(author) {
                self.read.entry(author).or_insert(*id);
            }
        }
        self.cursor = self.cursor.max(snapshot.cursor);
    }
}
