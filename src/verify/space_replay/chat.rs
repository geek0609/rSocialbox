//! The chat part of a replay.

use super::cache::ChatCache;
use super::{Marking, Opened, ReplayKind, SpaceReplay};
use crate::objects::{
    AccountLogHead, AuthorStatus, ChatEntry, ChatMessage, ChatMessageType, ChatMessageView,
    ChatRecord, ChatService, ChatServiceMessage, ChatState, Signed, SpaceAddress,
};
use crate::protocol::constant as limits;
use crate::verify::chat_rules;
use std::collections::BTreeMap;
use uuid::Uuid;

/// The private chat kind of [`SpaceReplay`].
pub struct ChatReplay {
    pub(super) chat: SpaceAddress,
    pub(super) capacity: usize,
    service_views: Vec<ChatMessageView>,
    pub(super) services: BTreeMap<i64, Vec<ChatServiceMessage>>,
    /// The messages folded so far.
    pub cache: ChatCache,
    /// Messages folded since the last call to [`ChatReplay::take_folded`].
    folded: Vec<ChatMessage>,
}

impl std::fmt::Debug for ChatReplay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChatReplay")
            .field("chat", &self.chat)
            .finish_non_exhaustive()
    }
}

impl ChatReplay {
    /// A private chat's replay keeping at most `capacity` messages.
    #[must_use]
    pub fn new(chat: SpaceAddress, capacity: usize) -> SpaceReplay<Self> {
        SpaceReplay::new(Self {
            chat,
            capacity,
            service_views: Vec::new(),
            services: BTreeMap::new(),
            cache: ChatCache::new(capacity),
            folded: Vec::new(),
        })
    }

    /// What the service messages of the replayed log say, by their view's `seq`.
    #[must_use]
    pub fn services(&self) -> &BTreeMap<i64, Vec<ChatServiceMessage>> {
        &self.services
    }

    /// The kept messages with the service messages among them, oldest first.
    #[must_use]
    pub fn views(&self, state: &ChatState) -> Vec<ChatMessageView> {
        let mut views = self.cache.views(Some(state));
        views.extend(self.service_views.iter().cloned());
        views.sort_by_key(|v| v.seq);
        views
    }

    /// New messages folded since the last call.
    pub fn take_folded(&mut self) -> Vec<ChatMessage> {
        std::mem::take(&mut self.folded)
    }
}

impl ReplayKind for ChatReplay {
    type Record = ChatRecord;
    type State = ChatState;

    fn space(&self) -> &SpaceAddress {
        &self.chat
    }
    fn head(state: &ChatState) -> Option<AccountLogHead> {
        state.head()
    }
    fn title(state: &ChatState) -> Option<&str> {
        state.settings.as_ref().and_then(|s| s.title())
    }
    fn empty(&self) -> ChatState {
        ChatState::empty(&self.chat)
    }
    fn reset_log(&mut self) {
        self.service_views.clear();
        self.services.clear();
    }
    fn reset_fold(&mut self) {
        self.cache = ChatCache::new(self.capacity);
    }
    fn acted_on(entry: &ChatEntry) -> Option<Uuid> {
        entry.message_uuid
    }
    fn written_uuid(&self, record: &ChatRecord) -> Option<Uuid> {
        record
            .message
            .as_ref()
            .filter(|m| m.kind == ChatMessageType::Message && m.verify_signature())
            .map(|m| m.message_uuid)
    }
    fn allows(&self, entry: &ChatEntry, target: Option<&ChatRecord>) -> bool {
        let rule_target = target
            .and_then(|t| t.message.as_ref())
            .map(|m| chat_rules::Target {
                author: m.author.clone(),
                kind: m.kind,
                deleted: false,
            });
        chat_rules::check_message_entry(entry, rule_target.as_ref()).is_none()
    }
    fn apply(state: &ChatState, entry: &ChatEntry) -> Option<ChatState> {
        state.apply(entry).ok()
    }
    fn applied(&mut self, entry: &ChatEntry, modseq: i64, before: &ChatState) {
        if let Some(service) = ChatServiceMessage::of(entry, before) {
            let service_of = ChatService {
                entry: Some(entry.clone()),
                roster: None,
            };
            let view = ChatMessageView::of_service(service_of, modseq, modseq);
            self.service_views
                .push(view.with_author(AuthorStatus::Verified));
            self.services.insert(modseq, vec![service]);
        }
    }
    fn mark<'r>(&self, opened: &'r Opened<ChatRecord>) -> Option<Marking<'r>> {
        let message = opened.record.message.as_ref()?;
        (message.chat == self.chat.to_string()
            && message.verify_signature()
            && ChatCache::folds(message.kind)
            && message.matches_content(opened.record.content.as_ref()))
        .then(|| Marking {
            author: &message.author,
            signer: &message.signer,
            time: message.time,
            head: opened.record.content.as_ref().map(|c| c.log_head.as_ref()),
        })
    }
    fn fold(
        &mut self,
        state: &ChatState,
        opened: &Opened<ChatRecord>,
        status: AuthorStatus,
        timely: bool,
    ) {
        let Some(message) = &opened.record.message else {
            return;
        };
        if !status.is_proven() && message.kind != ChatMessageType::Message {
            return;
        }
        if !opened.is_stored_after(message.time, limits::MAX_CLOCK_SKEW_MS) || !timely {
            return;
        }
        let content = opened.record.content.as_ref();
        let target = self.cache.target(message.target_uuid);
        if chat_rules::check_message(
            &state.at(message.time),
            message,
            content,
            target.as_ref(),
            true,
        )
        .is_none()
        {
            self.cache.apply(message, content, opened.modseq, status);
            if message.kind == ChatMessageType::Message && status.is_proven() {
                self.folded.push(message.clone());
            }
        }
    }
}
