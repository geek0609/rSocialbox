//! Creating and running public boards: settings, roles, moderation and files.

use super::{BoardChange, Boards, Pictures};
use crate::client::spaces::{Following, PrivateSpaces, Space};
use crate::encoding::Bytes;
use crate::error::{Error, Result, StandardError};
use crate::objects::{
    BoardEntry, BoardEntryType, BoardInfo, BoardItemView, BoardSettings, BoardSubscription,
    FileEntry, FileReference, Page, PeerAddress, Picture, SpaceAddress, SpacePermission,
    SpacePropertyName, SpaceRole,
};
use crate::params;
use crate::protocol::{ServerProperty, method, now_ms};
use crate::verify::board_rules;
use uuid::Uuid;

impl<'a> Boards<'a> {
    /// Creates a board on this account's server.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn create(&self, name: &str, settings: BoardSettings) -> Result<BoardInfo> {
        self.create_at(&SpaceAddress::board(name, self.client.domain())?, settings)
            .await
    }

    /// Creates a public board at its address and follows it.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses the board.
    pub async fn create_at(
        &self,
        board: &SpaceAddress,
        settings: BoardSettings,
    ) -> Result<BoardInfo> {
        self.require_not_bot()?;
        let entry = BoardEntry::create(
            board,
            None,
            BoardEntryType::Create,
            &self.own_address()?,
            None,
            None,
            vec![],
            Some(settings),
            None,
            0,
            self.session_key()?,
        );
        let info = self
            .client
            .for_create(board.domain(), ServerProperty::BOARDS_REMOTE_CREATE)
            .await?
            .call(method::BOARDS_CREATE, params! {"entry" => entry})
            .await?;
        self.follow(info).await
    }

    async fn follow(&self, info: BoardInfo) -> Result<BoardInfo> {
        if self.subscription(&info.board).await?.is_none() {
            let subscription = BoardSubscription {
                board: info.board.clone(),
                kind: info.kind,
                added: now_ms(),
                log_head: info.log_head.clone(),
                nonce: None,
                secrets: vec![],
                owner_secret: None,
            };
            self.put_subscription(&subscription, false).await?;
        }
        Ok(info)
    }

    /// Appends an entry to a public board's log.
    ///
    /// # Errors
    ///
    /// Fails when the board's rules or its server refuse it.
    pub async fn append(&self, board: &SpaceAddress, change: BoardChange) -> Result<BoardInfo> {
        self.append_with(board, change, None).await
    }

    async fn append_with(
        &self,
        board: &SpaceAddress,
        change: BoardChange,
        picture: Option<Vec<u8>>,
    ) -> Result<BoardInfo> {
        let state = self.get_state(board).await?;
        let entry = BoardEntry::create(
            board,
            (state.seq >= 0).then_some(&state),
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
        self.origin(board)
            .await?
            .call(
                method::BOARDS_APPEND,
                params! {"board" => board, "entries" => [entry], "picture" => picture.map(Bytes)},
            )
            .await
    }

    /// Changes a public board's settings.
    ///
    /// # Errors
    ///
    /// Fails when the settings are not valid, or as [`Self::append`] does.
    pub async fn set_settings(
        &self,
        board: &SpaceAddress,
        settings: BoardSettings,
    ) -> Result<BoardInfo> {
        self.append(board, settings_change(settings)).await
    }

    /// Sets a property of a board, or removes it with no value or a blank one.
    ///
    /// # Errors
    ///
    /// Fails when the property is not valid, or as [`Self::append`] does.
    pub async fn set_property(
        &self,
        board: &SpaceAddress,
        name: SpacePropertyName,
        value: Option<&str>,
    ) -> Result<()> {
        let settings = self.settings_of(board).await?.with_property(name, value);
        self.apply_settings(board, settings).await
    }

    /// Sets a board's picture from any common image, prepared with [`Pictures::prepare`].
    ///
    /// # Errors
    ///
    /// Fails when the image cannot be read or prepared, the upload fails, or as [`Self::append`] does.
    pub async fn set_picture(&self, board: &SpaceAddress, image: &[u8]) -> Result<Picture> {
        if board.is_private() {
            let session = self.private_session(board).await?;
            let state = self.read_private(board).await?.state;
            let settings = state.settings.clone().ok_or_else(|| {
                Error::protocol(StandardError::NotFound, "The board does not exist yet")
            })?;
            let picture = session
                .put_picture(
                    &state,
                    &self.own_address()?,
                    settings.cleanup,
                    &Pictures::prepare(image)?,
                )
                .await?;
            self.apply_settings(board, settings.with_picture(Some(picture.clone())))
                .await?;
            return Ok(picture);
        }
        let image = Pictures::prepare(image)?;
        let picture = Picture::describe(&image, None);
        let settings = self
            .settings_of(board)
            .await?
            .with_picture(Some(picture.clone()));
        self.append_with(board, settings_change(settings), Some(image))
            .await?;
        Ok(picture)
    }

    /// Removes a board's picture.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::append`] does.
    pub async fn delete_picture(&self, board: &SpaceAddress) -> Result<()> {
        let settings = self.settings_of(board).await?;
        if settings.picture.is_some() {
            self.apply_settings(board, settings.with_picture(None))
                .await?;
        }
        Ok(())
    }

    async fn settings_of(&self, board: &SpaceAddress) -> Result<BoardSettings> {
        let state = if board.is_private() {
            self.read_private(board).await?.state
        } else {
            self.get_state(board).await?
        };
        state
            .settings
            .ok_or_else(|| Error::protocol(StandardError::NotFound, "The board does not exist yet"))
    }

    async fn apply_settings(&self, board: &SpaceAddress, settings: BoardSettings) -> Result<()> {
        if board.is_private() {
            self.append_private(board, settings_change(settings))
                .await?;
        } else {
            self.set_settings(board, settings).await?;
        }
        Ok(())
    }

    /// Invites an administrator.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::append`] does.
    pub async fn invite(
        &self,
        board: &SpaceAddress,
        account: &PeerAddress,
        permissions: Vec<SpacePermission>,
    ) -> Result<BoardInfo> {
        let change = BoardChange {
            role: Some(SpaceRole::Admin),
            permissions,
            ..BoardChange::of(BoardEntryType::Invite, Some(account))
        };
        self.append(board, change).await
    }

    /// Deletes a board.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn delete_board(&self, board: &SpaceAddress) -> Result<()> {
        let change = BoardChange::of(BoardEntryType::Delete, None);
        if board.is_private() {
            self.append_private(board, change).await?;
            self.private_session(board).await?.delete().await?;
        } else {
            self.append(board, change).await?;
        }
        Ok(())
    }

    /// Accepts an administrator invitation.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn join(&self, board: &SpaceAddress) -> Result<BoardInfo> {
        let info = self
            .append(board, BoardChange::of(BoardEntryType::Join, None))
            .await?;
        self.follow(info).await
    }

    /// Declines an invitation.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn decline(&self, board: &SpaceAddress) -> Result<BoardInfo> {
        self.append(board, BoardChange::of(BoardEntryType::Decline, None))
            .await
    }

    /// Moderates an item (remove, restore, pin, unpin, lock, unlock); the author is looked up when not given.
    ///
    /// # Errors
    ///
    /// Fails when the item cannot be found, or as [`Self::append`] does.
    pub async fn act(
        &self,
        board: &SpaceAddress,
        kind: BoardEntryType,
        account: Option<&PeerAddress>,
        item: Uuid,
    ) -> Result<BoardInfo> {
        let author = match account {
            Some(a) => Some(a.clone()),
            None if board_rules::acts_on_item(kind) => Some(
                self.get_items(board, &[item])
                    .await?
                    .into_iter()
                    .next()
                    .map(|v| v.item.author)
                    .ok_or_else(|| Error::protocol(StandardError::NotFound, "No such item"))?,
            ),
            None => None,
        };
        let change = BoardChange {
            item: Some(item),
            ..BoardChange::of(kind, author.as_ref())
        };
        self.append(board, change).await
    }

    /// A page of a board's library.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn list_files(&self, board: &SpaceAddress, page: i64) -> Result<Page<BoardItemView>> {
        let page = self
            .origin(board)
            .await?
            .call(
                method::BOARDS_LIST_FILES,
                params! {"board" => board, "page" => page},
            )
            .await?;
        self.genuine_page(board, page).await
    }

    /// Saves a board's file to this account's drive.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be fetched, or the drive entry cannot be written.
    pub async fn save_file(
        &self,
        board: &SpaceAddress,
        reference: &FileReference,
        folder_uuid: Option<Uuid>,
    ) -> Result<FileEntry> {
        if !board.is_private() {
            return self.client.files().save_copy(reference, folder_uuid).await;
        }
        let session = self.private_session(board).await?;
        let proof = session.container_proof(method::FILES_OPEN).await?;
        let data = session
            .client()
            .await?
            .files()
            .download_bytes_here(reference, Some(&proof))
            .await?;
        self.client
            .files()
            .upload_bytes(&data, &reference.name, &reference.content_type, folder_uuid)
            .await
    }
}

fn settings_change(settings: BoardSettings) -> BoardChange {
    BoardChange {
        settings: Some(settings),
        ..BoardChange::of(BoardEntryType::Settings, None)
    }
}
