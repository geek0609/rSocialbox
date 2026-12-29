//! The board part of a replay: posts, comments and votes.

use super::{Marking, Opened, ReplayKind, SpaceReplay};
use crate::objects::{
    AccountLogHead, Alias, AuthorStatus, BoardContent, BoardEntry, BoardItemType, BoardItemView,
    BoardRecord, BoardState, BoardType, BoardVote, PeerAddress, Signed, SpaceAddress,
};
use crate::protocol::constant as limits;
use crate::verify::board_rules;
use std::collections::HashMap;
use uuid::Uuid;

/// The board kind of [`SpaceReplay`].
pub struct BoardReplay {
    pub(super) board: SpaceAddress,
    items: Vec<Uuid>,
    pub(super) views: HashMap<Uuid, BoardItemView>,
    votes: HashMap<Uuid, HashMap<PeerAddress, BoardVote>>,
}

impl std::fmt::Debug for BoardReplay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoardReplay")
            .field("board", &self.board)
            .finish_non_exhaustive()
    }
}

impl BoardReplay {
    /// A private board's replay.
    #[must_use]
    pub fn new(board: SpaceAddress) -> SpaceReplay<Self> {
        SpaceReplay::new(Self {
            board,
            items: Vec::new(),
            views: HashMap::new(),
            votes: HashMap::new(),
        })
    }

    /// The folded items with scores, comment counts and moderation state.
    #[must_use]
    pub fn views(&self, state: &BoardState) -> Vec<BoardItemView> {
        let mut comments: HashMap<Uuid, i64> = HashMap::new();
        for v in self.views.values() {
            if let Some(root) = v.item.root_uuid {
                *comments.entry(root).or_default() += 1;
            }
        }
        self.items
            .iter()
            .filter_map(|id| self.views.get(id).map(|v| (id, v)))
            .map(|(id, view)| {
                let votes = self.votes.get(id);
                let count = |value| {
                    votes.map_or(0, |v| {
                        v.values().filter(|x| x.value == value).count() as i64
                    })
                };
                let (up, down) = (count(1), count(-1));
                let uuid = view.item.item_uuid;
                let removed = state.is_removed(&uuid);
                BoardItemView {
                    content: if removed { None } else { view.content.clone() },
                    score: up - down,
                    upvotes: up,
                    downvotes: down,
                    comments: comments.get(&uuid).copied().unwrap_or(0),
                    pinned: state.is_pinned(&uuid),
                    locked: state.is_locked(&uuid),
                    removed,
                    ..view.clone()
                }
            })
            .collect()
    }

    fn put(&mut self, key: Uuid, view: BoardItemView, replace: bool) {
        if !self.views.contains_key(&key) {
            self.items.push(key);
        } else if !replace {
            return;
        }
        self.views.insert(key, view);
    }

    fn apply_item(
        &mut self,
        state: &BoardState,
        record: &BoardRecord,
        modseq: i64,
        status: AuthorStatus,
    ) {
        let Some(item) = &record.item else { return };
        let content = record.content.as_ref();
        if item.kind != BoardItemType::Delete
            && !content.is_some_and(|c| item.matches_content(Some(c)))
        {
            return;
        }
        if content.is_some_and(|c| c.alias.is_some()) && !Alias::may_use(&item.author) {
            return;
        }
        let target = item.parent_uuid.and_then(|p| self.views.get(&p)).cloned();
        let shape = match (&target, item.kind) {
            (Some(t), BoardItemType::Edit) => t.item.kind,
            _ => item.kind,
        };
        if content.is_some_and(|c| {
            !c.fits(
                shape,
                limits::BOARDS_MAX_TITLE,
                limits::BOARDS_MAX_TEXT,
                limits::BOARDS_MAX_MEDIA,
            )
        }) {
            return;
        }
        let rule_target = target.as_ref().map(|t| board_rules::Target {
            author: t.item.author.clone(),
            kind: t.item.kind,
            deleted: t.deleted,
        });
        let media = content.map_or(0, |c| BoardContent::media(c).len());
        if board_rules::check_item(&state.at(item.time), item, rule_target.as_ref(), media)
            .is_some()
        {
            return;
        }
        let view = |item, content: Option<&BoardContent>, edit, depth, deleted| {
            BoardItemView {
                item,
                content: content.cloned(),
                edit,
                score: 0,
                upvotes: 0,
                downvotes: 0,
                comments: 0,
                depth,
                pinned: false,
                locked: false,
                removed: false,
                deleted,
                modseq,
                withheld: false,
                author: None,
            }
            .with_author(status)
        };
        match (item.kind, target) {
            (BoardItemType::Post, _) => self.put(
                item.item_uuid,
                view(item.clone(), content, None, 0, false),
                false,
            ),
            (BoardItemType::Comment, Some(t)) => self.put(
                item.item_uuid,
                view(item.clone(), content, None, t.depth + 1, false),
                false,
            ),
            (BoardItemType::Edit, Some(t)) => self.put(
                t.item.item_uuid,
                view(t.item.clone(), content, Some(item.clone()), t.depth, false)
                    .with_author(status.weaker(t.author.unwrap_or(status))),
                true,
            ),
            (BoardItemType::Delete, Some(t)) => self.put(
                t.item.item_uuid,
                BoardItemView {
                    author: t.author,
                    ..view(t.item.clone(), None, Some(item.clone()), t.depth, true)
                },
                true,
            ),
            _ => {}
        }
    }
}

impl ReplayKind for BoardReplay {
    type Record = BoardRecord;
    type State = BoardState;

    fn space(&self) -> &SpaceAddress {
        &self.board
    }
    fn head(state: &BoardState) -> Option<AccountLogHead> {
        state.head()
    }
    fn title(state: &BoardState) -> Option<&str> {
        state.settings.as_ref().and_then(|s| s.title())
    }
    fn empty(&self) -> BoardState {
        BoardState::empty(&self.board, BoardType::Private)
    }
    fn reset_log(&mut self) {}
    fn reset_fold(&mut self) {
        self.items.clear();
        self.views.clear();
        self.votes.clear();
    }
    fn acted_on(entry: &BoardEntry) -> Option<Uuid> {
        entry.item_uuid
    }
    fn written_uuid(&self, record: &BoardRecord) -> Option<Uuid> {
        record
            .item
            .as_ref()
            .filter(|i| {
                matches!(i.kind, BoardItemType::Post | BoardItemType::Comment)
                    && i.verify_signature()
            })
            .map(|i| i.item_uuid)
    }
    fn allows(&self, entry: &BoardEntry, target: Option<&BoardRecord>) -> bool {
        let rule_target = target
            .and_then(|t| t.item.as_ref())
            .map(|i| board_rules::Target {
                author: i.author.clone(),
                kind: i.kind,
                deleted: false,
            });
        board_rules::check_item_entry(entry, rule_target.as_ref()).is_none()
    }
    fn apply(state: &BoardState, entry: &BoardEntry) -> Option<BoardState> {
        state.apply(entry).ok()
    }
    fn applied(&mut self, _entry: &BoardEntry, _modseq: i64, _before: &BoardState) {}
    fn mark<'r>(&self, opened: &'r Opened<BoardRecord>) -> Option<Marking<'r>> {
        let record = &opened.record;
        let skew = limits::MAX_CLOCK_SKEW_MS;
        if record
            .item
            .as_ref()
            .is_some_and(|i| !opened.is_stored_after(i.time, skew))
            || record
                .vote
                .as_ref()
                .is_some_and(|v| !opened.is_stored_after(v.time, skew))
        {
            return None;
        }
        if let Some(item) = &record.item {
            return (item.board == self.board && item.verify_signature()).then(|| Marking {
                author: &item.author,
                signer: &item.signer,
                time: item.time,
                head: record.content.as_ref().map(|c| c.log_head.as_ref()),
            });
        }
        let vote = record.vote.as_ref()?;
        (vote.board == self.board && vote.verify_signature()).then_some(Marking {
            author: &vote.voter,
            signer: &vote.signer,
            time: vote.time,
            head: None,
        })
    }
    fn fold(
        &mut self,
        state: &BoardState,
        opened: &Opened<BoardRecord>,
        status: AuthorStatus,
        timely: bool,
    ) {
        let record = &opened.record;
        let added = record
            .item
            .as_ref()
            .is_some_and(|i| matches!(i.kind, BoardItemType::Post | BoardItemType::Comment));
        if !timely || (!status.is_proven() && !added) {
            return;
        }
        if record.item.is_some() {
            self.apply_item(state, record, opened.modseq, status);
        } else if let Some(vote) = &record.vote
            && board_rules::can_vote(&state.at(vote.time), &vote.voter)
        {
            let votes = self.votes.entry(vote.item_uuid).or_default();
            if votes.get(&vote.voter).is_none_or(|p| p.time < vote.time) {
                votes.insert(vote.voter.clone(), vote.clone());
            }
        }
    }
}
