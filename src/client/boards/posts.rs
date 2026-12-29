//! Posting, commenting, editing and voting on public boards.

use super::invites::linked_board;
use super::{Boards, MediaFile, root_of};
use crate::client::notifications::{CommandHandler, Notifications};
use crate::client::spaces::{PublicLogs, Space};
use crate::encoding::Bytes;
use crate::error::Result;
use crate::objects::{
    Alias, BoardContent, BoardItem, BoardItemType, BoardItemView, BoardVote, PeerAddress,
    Shareable, SpaceAddress, SpaceLogHead, notification_command,
};
use crate::params;
use crate::protocol::method;
use std::sync::Arc;
use uuid::Uuid;

impl<'a> Boards<'a> {
    /// Registers the board invitation commands (join, decline) of host notifications.
    pub fn register_commands(&self, notifications: &Notifications<'_>) {
        let join: CommandHandler = {
            let client = self.client.clone();
            Arc::new(move |entry| {
                let client = client.clone();
                Box::pin(async move {
                    client
                        .boards()
                        .join(&linked_board(&entry)?)
                        .await
                        .map(|_| ())
                })
            })
        };
        let decline: CommandHandler = {
            let client = self.client.clone();
            Arc::new(move |entry| {
                let client = client.clone();
                Box::pin(async move {
                    client
                        .boards()
                        .decline(&linked_board(&entry)?)
                        .await
                        .map(|_| ())
                })
            })
        };
        notifications.register_command(notification_command::BOARD_JOIN, join);
        notifications.register_command(notification_command::BOARD_DECLINE, decline);
    }

    /// Posts.
    ///
    /// # Errors
    ///
    /// Fails when the content is not valid, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn post(
        &self,
        board: &SpaceAddress,
        title: &str,
        text: Option<&str>,
        media: Vec<MediaFile>,
    ) -> Result<BoardItemView> {
        self.post_with(board, title, media, None, |_| text.map(str::to_owned))
            .await
    }

    /// Posts, with the text made once the files are uploaded, so it can place them (`img`), and the identity of another
    /// network it speaks for, if any (bots only).
    ///
    /// # Errors
    ///
    /// Fails when a file cannot be uploaded, the content is not valid, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn post_with(
        &self,
        board: &SpaceAddress,
        title: &str,
        media: Vec<MediaFile>,
        alias: Option<Alias>,
        text: impl FnOnce(&[Shareable]) -> Option<String>,
    ) -> Result<BoardItemView> {
        let origin = self.origin(board).await?;
        let items = Self::upload_media(&origin, board, media, None).await?;
        let content = BoardContent {
            text: text(&items),
            items,
            alias,
            ..BoardContent::of(Some(title), None, vec![])
        };
        self.post_content(board, content).await
    }

    /// Posts prepared content.
    ///
    /// # Errors
    ///
    /// Fails when the content is not valid, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn post_content(
        &self,
        board: &SpaceAddress,
        content: BoardContent,
    ) -> Result<BoardItemView> {
        self.submit(board, BoardItemType::Post, None, Some(content))
            .await
    }

    /// Comments on a post or comment.
    ///
    /// # Errors
    ///
    /// Fails when the content is not valid, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn comment(
        &self,
        board: &SpaceAddress,
        parent: &BoardItemView,
        text: &str,
    ) -> Result<BoardItemView> {
        self.comment_content(board, parent, BoardContent::of(None, Some(text), vec![]))
            .await
    }

    /// Comments with prepared content.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::comment`] does.
    pub async fn comment_content(
        &self,
        board: &SpaceAddress,
        parent: &BoardItemView,
        content: BoardContent,
    ) -> Result<BoardItemView> {
        self.submit(board, BoardItemType::Comment, Some(parent), Some(content))
            .await
    }

    /// Edits an own item.
    ///
    /// # Errors
    ///
    /// Fails when the content is not valid, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn edit(
        &self,
        board: &SpaceAddress,
        target: &BoardItemView,
        content: BoardContent,
    ) -> Result<BoardItemView> {
        self.submit(board, BoardItemType::Edit, Some(target), Some(content))
            .await
    }

    /// Deletes an own item.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn delete_item(
        &self,
        board: &SpaceAddress,
        target: &BoardItemView,
    ) -> Result<BoardItemView> {
        self.submit(board, BoardItemType::Delete, Some(target), None)
            .await
    }

    /// Votes 1, -1 or 0 on an item.
    ///
    /// # Errors
    ///
    /// Fails when the vote is not 1, -1 or 0, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn vote(
        &self,
        board: &SpaceAddress,
        item_uuid: Uuid,
        value: i32,
    ) -> Result<BoardItemView> {
        let vote = BoardVote::create(
            board,
            item_uuid,
            &self.own_address()?,
            value,
            self.session_key()?,
        );
        self.origin(board)
            .await?
            .call(
                method::BOARDS_VOTE,
                params! {"board" => board, "vote" => vote},
            )
            .await
    }

    async fn submit(
        &self,
        board: &SpaceAddress,
        kind: BoardItemType,
        parent: Option<&BoardItemView>,
        content: Option<BoardContent>,
    ) -> Result<BoardItemView> {
        let head = self.public_head(board).await?;
        match self
            .send_item(board, kind, parent, content.clone(), head)
            .await
        {
            Err(e) => {
                let head = self.head_after(board, e).await?;
                self.send_item(board, kind, parent, content, head).await
            }
            sent => sent,
        }
    }

    async fn send_item(
        &self,
        board: &SpaceAddress,
        kind: BoardItemType,
        parent: Option<&BoardItemView>,
        content: Option<BoardContent>,
        head: SpaceLogHead,
    ) -> Result<BoardItemView> {
        let content = content.map(|c| c.with_log_head(Some(head)));
        let item = BoardItem::create(
            board,
            kind,
            parent.map(|p| p.item.item_uuid),
            parent.map(root_of),
            &self.own_address()?,
            content.as_ref(),
            self.session_key()?,
        )?;
        let encoded = content
            .as_ref()
            .map(|c| BoardContent::encode(Some(c)))
            .transpose()?
            .map(Bytes);
        self.origin(board)
            .await?
            .call(
                method::BOARDS_SEND,
                params! {"board" => board, "item" => item, "content" => encoded},
            )
            .await
    }

    fn thread(board: &SpaceAddress, post: &Uuid) -> Result<Uuid> {
        Notifications::thread_uuid(board.domain(), &format!("{board}#{post}"))
    }

    /// Turns notifications of a post's thread on or off.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written.
    pub async fn set_notifications(
        &self,
        board: &SpaceAddress,
        post_uuid: &Uuid,
        on: bool,
    ) -> Result<()> {
        let thread = Self::thread(board, post_uuid)?;
        self.client
            .notifications()
            .set_muted_with(board.domain(), &[thread], !on)
            .await?;
        self.client
            .inbox()
            .set_thread_muted(&thread, &PeerAddress::host(board.domain())?, !on)
            .await
    }

    /// Whether notifications of a post's thread are on.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn notifications_on(&self, board: &SpaceAddress, post_uuid: &Uuid) -> Result<bool> {
        let thread = Self::thread(board, post_uuid)?;
        let host = PeerAddress::host(board.domain())?;
        Ok(!self.client.inbox().is_thread_muted(&thread, &host).await?)
    }
}
