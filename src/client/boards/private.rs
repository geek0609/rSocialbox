//! Private boards: their end-to-end encrypted logs, posts and members.

use super::{BoardChange, Boards, MediaFile, PrivateBoardView, root_of};
use crate::client::spaces::{Following, PrivateSpaces, Space};
use crate::error::{Error, Result};
use crate::objects::{
    Alias, AuthorStatus, BoardContent, BoardEntry, BoardEntryType, BoardItem, BoardItemType,
    BoardItemView, BoardRecord, BoardSettings, BoardState, BoardSubscription, BoardType, BoardVote,
    Shareable, SpaceAddress, SpaceType,
};
use crate::verify::{SpaceRecord, board_rules, chat_rules};
use std::collections::HashMap;
use uuid::Uuid;

impl<'a> Boards<'a> {
    /// Creates a private board at a server and follows it.
    ///
    /// # Errors
    ///
    /// Fails when the server hosts no private spaces or refuses.
    pub async fn create_private(
        &self,
        domain: &str,
        settings: BoardSettings,
    ) -> Result<SpaceAddress> {
        let pictured = settings.picture.is_some();
        let new = self
            .create_space(SpaceType::Board, domain, settings.cleanup, pictured)
            .await?;
        let empty = BoardState::empty(&new.space, BoardType::Private);
        let create = BoardEntry::create_committed(
            &new.space,
            None,
            BoardEntryType::Create,
            &self.own_address()?,
            None,
            None,
            vec![],
            Some(settings),
            None,
            0,
            new.epoch_keys,
            self.session_key()?,
        );
        let head = empty.apply(&create)?.head();
        // followed first, so that the first entry finds the space's session; without that entry nothing pins the log
        let mut subscription =
            Self::joined_with(&new.space, &new.nonce.into(), None, vec![new.secrets])?;
        subscription.owner_secret = Some(new.owner_secret.into());
        self.put_subscription(&subscription, false).await?;
        if let Err(e) = self
            .put_entry(&new.space, &empty, BoardRecord::of(create), None)
            .await
        {
            self.forget(&new.space).await?;
            return Err(e);
        }
        subscription.log_head = head;
        self.put_subscription(&subscription, false).await?;
        Ok(new.space)
    }

    /// Reads a private board: its replayed state and items.
    ///
    /// # Errors
    ///
    /// Fails when the board is not followed, or its log differs from what this account saw before.
    pub async fn read_private(&self, board: &SpaceAddress) -> Result<PrivateBoardView> {
        let replayed = self.replay_private(board).await?;
        let items = replayed.replay.kind.views(&replayed.state);
        Ok(PrivateBoardView {
            state: replayed.state,
            items,
        })
    }

    /// Appends an entry to a private board's log.
    ///
    /// # Errors
    ///
    /// Fails when the board's rules refuse it.
    pub async fn append_private(
        &self,
        board: &SpaceAddress,
        change: BoardChange,
    ) -> Result<BoardState> {
        self.append_private_with(board, change, None).await
    }

    pub(super) async fn append_private_with(
        &self,
        board: &SpaceAddress,
        mut change: BoardChange,
        secret: Option<Vec<u8>>,
    ) -> Result<BoardState> {
        let PrivateBoardView { state, items } = self.read_private(board).await?;
        let found = |id: Uuid| items.iter().find(|v| v.item.item_uuid == id);
        if let (None, Some(id)) = (&change.target, change.item)
            && board_rules::acts_on_item(change.kind)
        {
            let author = found(id).map(|v| v.item.author.clone());
            change.target = Some(author.ok_or_else(|| Error::not_found("No such item"))?);
        }
        let settings = change.settings.clone();
        let entry = BoardEntry::create(
            board,
            Some(&state),
            change.kind,
            &self.own_address()?,
            change.target.as_ref(),
            change.role,
            change.permissions,
            change.settings,
            change.item,
            change.until,
            self.session_key()?,
        );
        let next = state.apply(&entry)?;
        let mut record = BoardRecord::of(entry);
        // a pin carries the pinned post, so members that joined later still see it
        if let Some(pinned) = change
            .item
            .filter(|_| change.kind == BoardEntryType::Pin)
            .and_then(found)
            .filter(|v| {
                v.edit.is_none()
                    && v.content.is_some()
                    && v.author.is_some_and(AuthorStatus::is_proven)
            })
        {
            record.item = Some(pinned.item.clone());
            record.content = pinned.content.clone();
        }
        self.put_entry(board, &state, record, secret).await?;
        if let (BoardEntryType::Settings, Some(s)) = (change.kind, &settings) {
            let session = self.private_session(board).await?;
            session
                .set_policy(s.cleanup, s.picture.as_ref(), None)
                .await?;
        }
        if let Some(current) = self.subscription(board).await? {
            let next = BoardSubscription {
                log_head: next.head(),
                ..current
            };
            self.put_subscription(&next, false).await?;
        }
        Ok(next)
    }

    /// Posts on a private board.
    ///
    /// # Errors
    ///
    /// Fails when this account holds no keys of the private board, the board's log does not replay, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the content is not
    /// valid.
    pub async fn post_private(
        &self,
        board: &SpaceAddress,
        title: &str,
        text: Option<&str>,
        media: Vec<MediaFile>,
    ) -> Result<BoardItem> {
        self.post_private_with(board, title, media, None, |_| text.map(str::to_owned))
            .await
    }

    /// Posts on a private board, with the text made once the files are uploaded (see `post_with`).
    ///
    /// # Errors
    ///
    /// Fails when this account holds no keys of the private board, the board's log does not replay, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when a file cannot be
    /// uploaded or the content is not valid.
    pub async fn post_private_with(
        &self,
        board: &SpaceAddress,
        title: &str,
        media: Vec<MediaFile>,
        alias: Option<Alias>,
        text: impl FnOnce(&[Shareable]) -> Option<String>,
    ) -> Result<BoardItem> {
        let session = self.private_session(board).await?;
        let items =
            Self::upload_media(&session.client().await?, board, media, Some(&session)).await?;
        let content = BoardContent {
            text: text(&items),
            items,
            alias,
            ..BoardContent::of(Some(title), None, vec![])
        };
        self.put_private_item(board, BoardItemType::Post, None, Some(content))
            .await
    }

    /// Comments on a private board.
    ///
    /// # Errors
    ///
    /// Fails when this account holds no keys of the private board, the board's log does not replay, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the content is not
    /// valid.
    pub async fn comment_private(
        &self,
        board: &SpaceAddress,
        parent: &BoardItemView,
        text: &str,
    ) -> Result<BoardItem> {
        self.comment_private_content(board, parent, BoardContent::of(None, Some(text), vec![]))
            .await
    }

    /// Comments on a private board with prepared content.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::comment_private`] does.
    pub async fn comment_private_content(
        &self,
        board: &SpaceAddress,
        parent: &BoardItemView,
        content: BoardContent,
    ) -> Result<BoardItem> {
        self.put_private_item(board, BoardItemType::Comment, Some(parent), Some(content))
            .await
    }

    /// Edits an own item on a private board.
    ///
    /// # Errors
    ///
    /// Fails when this account holds no keys of the private board, the board's log does not replay, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the content is not
    /// valid.
    pub async fn edit_private(
        &self,
        board: &SpaceAddress,
        target: &BoardItemView,
        content: BoardContent,
    ) -> Result<BoardItem> {
        self.put_private_item(board, BoardItemType::Edit, Some(target), Some(content))
            .await
    }

    /// Deletes an own item on a private board.
    ///
    /// # Errors
    ///
    /// Fails when this account holds no keys of the private board, the board's log does not replay, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn delete_private(
        &self,
        board: &SpaceAddress,
        target: &BoardItemView,
    ) -> Result<BoardItem> {
        self.put_private_item(board, BoardItemType::Delete, Some(target), None)
            .await
    }

    async fn put_private_item(
        &self,
        board: &SpaceAddress,
        kind: BoardItemType,
        parent: Option<&BoardItemView>,
        typed: Option<BoardContent>,
    ) -> Result<BoardItem> {
        let view = self.read_private(board).await?;
        let head = self.private_session(board).await?.log_head().await;
        let content = typed.map(|c| c.with_log_head(Some(head)));
        let item = BoardItem::create(
            board,
            kind,
            parent.map(|p| p.item.item_uuid),
            parent.map(root_of),
            &self.own_address()?,
            content.as_ref(),
            self.session_key()?,
        )?;
        let target = parent
            .and_then(|p| {
                let id = p.item.item_uuid;
                view.items.iter().find(|v| v.item.item_uuid == id)
            })
            .map(|t| board_rules::Target {
                author: t.item.author.clone(),
                kind: t.item.kind,
                deleted: t.deleted,
            });
        let media = content.as_ref().map_or(0, |c| c.media().len());
        let state = view.state.at(item.time);
        let mut refusal = board_rules::check_item(&state, &item, target.as_ref(), media);
        if refusal.is_none()
            && content.as_ref().is_some_and(|c| c.alias.is_some())
            && !Alias::may_use(&item.author)
        {
            refusal = Some(chat_rules::ALIAS_REFUSAL.to_owned());
        }
        if let Some(refusal) = refusal {
            return Err(Error::forbidden(refusal));
        }
        let record = BoardRecord {
            item: Some(item.clone()),
            content,
            ..Default::default()
        };
        self.put_content(board, record).await?;
        Ok(item)
    }

    /// This account's newest vote per item of a private board.
    ///
    /// # Errors
    ///
    /// Fails when this account holds no keys of the private board, the board's log does not replay, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn get_my_private_votes(&self, board: &SpaceAddress) -> Result<HashMap<Uuid, i32>> {
        let me = self.own_address()?;
        let mut latest: HashMap<Uuid, BoardVote> = HashMap::new();
        for opened in self.private_session(board).await?.sync().await? {
            if let Some(vote) = opened.record.vote.as_ref().filter(|v| v.voter == me)
                && latest
                    .get(&vote.item_uuid)
                    .is_none_or(|p| p.time < vote.time)
            {
                latest.insert(vote.item_uuid, vote.clone());
            }
        }
        Ok(latest.into_iter().map(|(k, v)| (k, v.value)).collect())
    }

    /// Votes on a private board.
    ///
    /// # Errors
    ///
    /// Fails when this account holds no keys of the private board, the board's log does not replay, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn vote_private(
        &self,
        board: &SpaceAddress,
        item_uuid: Uuid,
        value: i32,
    ) -> Result<()> {
        let me = self.own_address()?;
        if !board_rules::can_vote(&self.private_state(board).await?, &me) {
            return Err(Error::forbidden("Not allowed to vote on this board"));
        }
        let record = BoardRecord {
            vote: Some(BoardVote::create(
                board,
                item_uuid,
                &me,
                value,
                self.session_key()?,
            )),
            ..Default::default()
        };
        self.put_content(board, record).await
    }
}
