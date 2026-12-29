//! The chat directory, member lists, pictures and files.

use super::Pictures;
use super::{ChatChange, Chats};
use crate::client::files::FileStream;
use crate::client::spaces::{PrivateSpaces, Space};
use crate::error::{Error, Result};
use crate::objects::{
    ChatInfo, ChatSettings, ChatState, FileEntry, FileReference, MediaType, Page, PeerAddress,
    Picture, SpaceAddress, SpacePropertyName,
};
use crate::params;
use crate::protocol::method;
use std::path::Path;
use uuid::Uuid;

impl<'a> Chats<'a> {
    /// A page of a server's listed chats.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn list_directory(
        &self,
        domain: &str,
        query: Option<&str>,
        page: i64,
    ) -> Result<Page<ChatInfo>> {
        self.client
            .for_domain(domain)
            .await?
            .call(
                method::CHATS_LIST_DIRECTORY,
                params! {"query" => query, "page" => page},
            )
            .await
    }

    /// A page of a chat's members.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn list_members(&self, chat: &SpaceAddress, page: i64) -> Result<Page<PeerAddress>> {
        self.origin(chat)
            .await?
            .call(
                method::CHATS_LIST_MEMBERS,
                params! {"chat" => chat, "page" => page},
            )
            .await
    }

    /// Uploads a file into a chat's container.
    ///
    /// # Errors
    ///
    /// Fails when the access proof cannot be made, or the upload fails.
    pub async fn upload_file(
        &self,
        chat: &SpaceAddress,
        data: &[u8],
        name: &str,
        content_type: &str,
    ) -> Result<FileReference> {
        self.upload_file_as(chat, data, name, content_type, None)
            .await
    }

    /// [`Self::upload_file`] for media of a kind, which picks its chunk size (a voice note's 256 KiB chunks play
    /// while they arrive).
    ///
    /// # Errors
    ///
    /// As [`Self::upload_file`].
    pub async fn upload_file_as(
        &self,
        chat: &SpaceAddress,
        data: &[u8],
        name: &str,
        content_type: &str,
        media: Option<MediaType>,
    ) -> Result<FileReference> {
        let container = chat.to_string();
        if chat.is_private() {
            let session = self.private_session(chat).await?;
            let proof = session.container_proof(method::FILES_CREATE).await?;
            return session
                .client()
                .await?
                .files()
                .upload_to_container_as(data, name, content_type, media, &container, Some(&proof))
                .await;
        }
        self.origin(chat)
            .await?
            .files()
            .upload_to_container_as(data, name, content_type, media, &container, None)
            .await
    }

    /// Uploads a file of any size from a path, as [`Self::upload_file_as`] does with bytes.
    ///
    /// # Errors
    ///
    /// Fails when the source cannot be read, or as [`Self::upload_file`] does.
    pub async fn upload_file_from(
        &self,
        chat: &SpaceAddress,
        source: &Path,
        name: &str,
        content_type: &str,
        media: Option<MediaType>,
    ) -> Result<FileReference> {
        let container = chat.to_string();
        let (origin, proof) = if chat.is_private() {
            let session = self.private_session(chat).await?;
            let proof = session.container_proof(method::FILES_CREATE).await?;
            (session.client().await?, Some(proof))
        } else {
            (self.origin(chat).await?, None)
        };
        let files = origin.files();
        files
            .upload_file_to_container(
                source,
                name,
                content_type,
                media,
                &container,
                proof.as_deref(),
            )
            .await
    }

    /// Sets a property of a chat, or removes it with no value or a blank one.
    ///
    /// # Errors
    ///
    /// Fails when the property is not valid, or as [`Self::append`] does.
    pub async fn set_property(
        &self,
        chat: &SpaceAddress,
        name: SpacePropertyName,
        value: Option<&str>,
    ) -> Result<ChatState> {
        let settings = self.settings_of(chat).await?.with_property(name, value);
        self.append(chat, ChatChange::settings(settings)).await
    }

    /// Sets a chat's picture from any common image, prepared with [`Pictures::prepare`].
    ///
    /// # Errors
    ///
    /// Fails when the image cannot be read or prepared, the upload fails, or as [`Self::append`] does.
    pub async fn set_picture(&self, chat: &SpaceAddress, image: &[u8]) -> Result<Picture> {
        let session = if chat.is_private() {
            Some(self.private_session(chat).await?)
        } else {
            None
        };
        let image = Pictures::prepare(image)?;
        let settings = self.settings_of(chat).await?;
        let picture = match &session {
            Some(s) => {
                s.put_picture(
                    &self.private_state(chat).await?,
                    &self.own_address()?,
                    settings.cleanup,
                    &image,
                )
                .await?
            }
            None => Picture::describe(&image, None),
        };
        let image = session.is_none().then_some(image);
        let change = ChatChange::settings(settings.with_picture(Some(picture.clone())));
        self.append_with(chat, change, image).await?;
        Ok(picture)
    }

    /// Removes a chat's picture.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::append`] does.
    pub async fn delete_picture(&self, chat: &SpaceAddress) -> Result<()> {
        let settings = self.settings_of(chat).await?;
        if settings.picture.is_some() {
            let change = ChatChange::settings(settings.with_picture(None));
            self.append(chat, change).await?;
        }
        Ok(())
    }

    async fn settings_of(&self, chat: &SpaceAddress) -> Result<ChatSettings> {
        let state = if chat.is_private() {
            self.private_state(chat).await?
        } else {
            self.get_state(chat).await?
        };
        state
            .settings
            .ok_or_else(|| Error::not_found("The chat does not exist yet"))
    }

    /// Uploads a file for a direct chat (into its container on this account's server).
    ///
    /// # Errors
    ///
    /// Fails when the upload fails.
    pub async fn upload_direct_file(
        &self,
        chat_uuid: &Uuid,
        data: &[u8],
        name: &str,
        content_type: &str,
    ) -> Result<FileReference> {
        self.upload_direct_file_as(chat_uuid, data, name, content_type, None)
            .await
    }

    /// [`Self::upload_direct_file`] for media of a kind.
    ///
    /// # Errors
    ///
    /// Fails when the upload fails.
    pub async fn upload_direct_file_as(
        &self,
        chat_uuid: &Uuid,
        data: &[u8],
        name: &str,
        content_type: &str,
        media: Option<MediaType>,
    ) -> Result<FileReference> {
        self.client
            .files()
            .upload_to_container_as(
                data,
                name,
                content_type,
                media,
                &chat_uuid.to_string(),
                None,
            )
            .await
    }

    /// Saves a chat's file to this account's drive (`chat` names the private chat it came from, if any).
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be fetched, or the drive entry cannot be written.
    pub async fn save_file(
        &self,
        chat: Option<&SpaceAddress>,
        reference: &FileReference,
        folder_uuid: Option<Uuid>,
    ) -> Result<FileEntry> {
        match chat.filter(|c| c.is_private()) {
            None => self.client.files().save_copy(reference, folder_uuid).await,
            Some(chat) => {
                let session = self.private_session(chat).await?;
                let prover = session.container_prover(method::FILES_OPEN);
                let origin = session.client().await?;
                self.client
                    .files()
                    .save_copy_from(Some((origin, prover)), reference, folder_uuid)
                    .await
            }
        }
    }

    /// Streams a chat's file: a reader that serves only verified bytes and seeks anywhere, for playing it while it
    /// arrives.
    ///
    /// # Errors
    ///
    /// Fails when the access proof cannot be made, or as [`Files::stream`](crate::client::Files::stream) does.
    pub async fn stream_file(
        &self,
        chat: Option<&SpaceAddress>,
        reference: &FileReference,
    ) -> Result<FileStream> {
        let Some(chat) = chat.filter(|c| c.is_private()) else {
            return self.client.files().stream(reference).await;
        };
        let session = self.private_session(chat).await?;
        let prover = session.container_prover(method::FILES_OPEN);
        session
            .client()
            .await?
            .files()
            .stream_here(reference, Some(prover))
            .await
    }

    /// Downloads a chat's file of any size to a path.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be fetched, opened or written to `target`.
    pub async fn download_file_to(
        &self,
        chat: Option<&SpaceAddress>,
        reference: &FileReference,
        target: &Path,
    ) -> Result<()> {
        let Some(chat) = chat.filter(|c| c.is_private()) else {
            return self.client.files().download(reference, target).await;
        };
        let session = self.private_session(chat).await?;
        let prover = session.container_prover(method::FILES_OPEN);
        session
            .client()
            .await?
            .files()
            .download_here(reference, target, Some(&prover))
            .await
    }

    /// Downloads a chat's file of at most 64 MiB into memory.
    ///
    /// # Errors
    ///
    /// Fails when the file is larger than 64 MiB, or cannot be fetched or opened.
    pub async fn download_file(
        &self,
        chat: Option<&SpaceAddress>,
        reference: &FileReference,
    ) -> Result<Vec<u8>> {
        match chat.filter(|c| c.is_private()) {
            None => self.client.files().download_bytes(reference).await,
            Some(chat) => {
                let session = self.private_session(chat).await?;
                let prover = session.container_prover(method::FILES_OPEN);
                session
                    .client()
                    .await?
                    .files()
                    .download_bytes_here(reference, Some(&prover))
                    .await
            }
        }
    }
}
