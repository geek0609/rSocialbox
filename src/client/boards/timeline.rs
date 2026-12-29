//! Board subscriptions and the timeline across them.

use super::{Boards, FollowedBoard, TimelineItem, root_of};
use crate::client::spaces::{Following, SpaceMethods};
use crate::error::{Error, Result};
use crate::objects::{
    BoardChanges, BoardCursor, BoardItemType, BoardItemView, BoardSubscription, BoardType,
    SpaceAddress,
};
use crate::params;
use crate::protocol::{constant, method, now_ms};
use std::collections::{BTreeMap, HashSet};
use uuid::Uuid;

impl<'a> Boards<'a> {
    /// Follows a public board, pinning its log head.
    ///
    /// # Errors
    ///
    /// Fails when the board's state cannot be resolved, or as the sync store does.
    pub async fn subscribe(&self, board: &SpaceAddress) -> Result<BoardSubscription> {
        if board.is_private() {
            return Err(Error::invalid(
                "Private boards are followed by accepting an invitation",
            ));
        }
        let state = self.get_state(board).await?;
        let subscription = BoardSubscription {
            board: board.clone(),
            kind: state.kind,
            added: now_ms(),
            log_head: state.head(),
            nonce: None,
            secrets: vec![],
            owner_secret: None,
        };
        self.put_subscription(&subscription, false).await?;
        Ok(subscription)
    }

    /// Stops following a board.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written.
    pub async fn unsubscribe(&self, board: &SpaceAddress) -> Result<bool> {
        self.state()
            .timeline
            .lock()
            .await
            .remove(&board.to_string());
        self.forget(board).await
    }

    /// The newest posts of every followed board, newest first.
    ///
    /// # Errors
    ///
    /// Fails as the sync store does, or when a board's posts cannot be listed.
    pub async fn get_timeline(&self, limit: usize) -> Result<Vec<TimelineItem>> {
        let mut by_origin: BTreeMap<String, Vec<BoardSubscription>> = BTreeMap::new();
        let mut private = Vec::new();
        for s in self.list_subscriptions().await? {
            if s.kind == BoardType::Private {
                private.push(s);
            } else {
                by_origin
                    .entry(s.board.domain().to_owned())
                    .or_default()
                    .push(s);
            }
        }
        let followed = by_origin.values();
        for boards in followed.flat_map(|b| b.chunks(constant::BOARDS_MAX_CHANGES)) {
            self.refresh(boards).await?;
        }
        for s in private {
            // a board that cannot be read right now is not brought up to date
            if let Ok(view) = self.read_private(&s.board).await {
                let mut timeline = self.state().timeline.lock().await;
                timeline.entry(s.board.to_string()).or_default().views = view.items;
            }
        }
        let views: Vec<BoardItemView> = {
            let timeline = self.state().timeline.lock().await;
            let views = timeline.values().flat_map(|b| &b.views);
            views
                .filter(|v| v.item.kind == BoardItemType::Post && !v.deleted)
                .cloned()
                .collect()
        };
        let mut items = Vec::new();
        for view in views {
            // a private board's replay already said what is known of the author
            let status = if view.item.board.is_private() {
                view.author
            } else {
                self.status_of(&view).await?
            };
            if let Some(status) = status {
                items.push(TimelineItem {
                    board: view.item.board.clone(),
                    view: view.with_author(status),
                    verified: status.is_proven(),
                });
            }
        }
        items.sort_by_key(|i| std::cmp::Reverse(i.view.item.time));
        items.truncate(limit);
        Ok(items)
    }

    async fn refresh(&self, boards: &[BoardSubscription]) -> Result<()> {
        let Some(first) = boards.first() else {
            return Ok(());
        };
        let origin = self.origin(&first.board).await?;
        let mut cursors = {
            let known = self.state().timeline.lock().await;
            let cursor = |board: &SpaceAddress| BoardCursor {
                after: known.get(&board.to_string()).map_or(0, |b| b.cursor),
                board: board.clone(),
            };
            boards.iter().map(|s| cursor(&s.board)).collect::<Vec<_>>()
        };
        while !cursors.is_empty() {
            let changes: Vec<BoardChanges> = origin
                .call(method::BOARDS_LIST_CHANGES, params! {"cursors" => cursors})
                .await?;
            let asked = std::mem::take(&mut cursors);
            let mut timeline = self.state().timeline.lock().await;
            for change in changes {
                if !asked.iter().any(|c| c.board == change.board) {
                    continue;
                }
                let followed = timeline.entry(change.board.to_string()).or_default();
                let before = std::mem::replace(&mut followed.cursor, change.cursor);
                if change.more && change.cursor > before {
                    cursors.push(BoardCursor {
                        board: change.board.clone(),
                        after: change.cursor,
                    });
                }
                followed.apply(change, now_ms());
            }
        }
        Ok(())
    }
}

impl FollowedBoard {
    fn apply(&mut self, change: BoardChanges, now: i64) {
        for settings in change.entries.iter().filter_map(|e| e.settings.as_ref()) {
            self.cleanup = settings.cleanup;
        }
        let board = change.board;
        for view in change.items.into_iter().filter(|v| v.item.board == board) {
            self.changed.insert(root_of(&view), now);
            let id = view.item.item_uuid;
            match self.views.iter_mut().find(|v| v.item.item_uuid == id) {
                Some(held) => *held = view,
                None => self.views.push(view),
            }
        }
        self.drop_cleaned(now);
    }

    /// Drops the threads the origin has cleaned up by now, which it reports no change for.
    fn drop_cleaned(&mut self, now: i64) {
        if self.cleanup <= 0 {
            return;
        }
        let pinned: HashSet<Uuid> = self
            .views
            .iter()
            .filter(|v| v.pinned)
            .map(|v| v.item.item_uuid)
            .collect();
        let (changed, cleanup) = (&self.changed, self.cleanup);
        self.views.retain(|v| {
            let thread = root_of(v);
            let last = changed.get(&thread).copied().unwrap_or(now);
            pinned.contains(&thread) || now - last <= cleanup
        });
        let held: HashSet<Uuid> = self.views.iter().map(root_of).collect();
        self.changed.retain(|thread, _| held.contains(thread));
    }
}
