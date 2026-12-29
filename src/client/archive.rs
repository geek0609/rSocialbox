//! Saving mail, posts and chat messages as portable files that any client checks without a server.

use crate::client::SocialboxClient;
use crate::client::inbox::MailboxEntry;
use crate::encoding::{Bytes, Encoding, encode_typed};
use crate::error::{Error, Result, StandardError};
use crate::files::portable::{
    ChatFile, EmbeddedFile, MailFile, PortableFile, PostFile, SignedBoardItem, SignedChatMessage,
};
use crate::objects::{
    AuthorStatus, BoardContent, BoardItemView, ChatContent, ChatMessageView, ChatType,
    DIRECT_PREFIX, FileReference, Fork, PeerAddress, SpaceAddress,
};
use crate::protocol::now_ms;
use uuid::Uuid;

/// What a check of a saved file against its authors' servers found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortableStatus {
    /// The authors' servers confirm it.
    Confirmed,
    /// It holds by the proofs it carries; an author's server did not answer or does not know the account any more.
    Offline,
    /// A session that signed was revoked before it did.
    Revoked,
    /// An author's log is not the one the file carries: one of them is forged.
    Forked,
}

/// The archive methods of a client.
#[derive(Debug, Clone, Copy)]
pub struct Archive<'a> {
    pub(crate) client: &'a SocialboxClient,
}

impl Archive<'_> {
    /// A message as a mail file.
    ///
    /// # Errors
    ///
    /// Fails as [`Inbox::to_mail_file`](crate::client::Inbox::to_mail_file) does.
    pub async fn mail(&self, entry: &MailboxEntry, attachments: bool) -> Result<MailFile> {
        self.client.inbox().to_mail_file(entry, attachments).await
    }

    /// A post with its chosen comments (all when `None`) as a post file.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when an author's
    /// log cannot be resolved.
    pub async fn post(
        &self,
        board: &SpaceAddress,
        post_uuid: &Uuid,
        comment_uuids: Option<&[Uuid]>,
        attachments: bool,
    ) -> Result<PostFile> {
        let boards = self.client.boards();
        let thread: Vec<BoardItemView> = if board.is_private() {
            boards
                .read_private(board)
                .await?
                .items
                .into_iter()
                .filter(|v| v.item.item_uuid == *post_uuid || v.item.root_uuid == Some(*post_uuid))
                .collect()
        } else {
            let mut thread = boards.get_items(board, &[*post_uuid]).await?;
            thread.extend(boards.list_comments(board, post_uuid).await?);
            thread
        };
        require_answered(thread.iter().map(|v| v.author))?;
        let chosen = |v: &&BoardItemView| {
            !v.deleted
                && !v.removed
                && v.author.is_some_and(AuthorStatus::is_proven)
                && (v.item.item_uuid == *post_uuid
                    || comment_uuids.is_none_or(|c| c.contains(&v.item.item_uuid)))
        };
        let (mut ordered, comments): (Vec<&BoardItemView>, Vec<&BoardItemView>) = thread
            .iter()
            .filter(chosen)
            .partition(|v| v.item.item_uuid == *post_uuid);
        if ordered.is_empty() {
            return Err(Error::protocol(StandardError::NotFound, "No such post"));
        }
        ordered.extend(comments);
        let (mut items, mut authors, mut media) = (
            Vec::new(),
            Vec::<PeerAddress>::new(),
            Vec::<FileReference>::new(),
        );
        for view in ordered {
            let content = Bytes(BoardContent::encode(view.content.as_ref())?);
            let item = Bytes(encode_typed(Encoding::Msgpack, &view.item)?);
            items.push(match &view.edit {
                None => SignedBoardItem {
                    item,
                    content: Some(content),
                    edit: None,
                    edit_content: None,
                },
                Some(edit) => SignedBoardItem {
                    item,
                    content: None,
                    edit: Some(Bytes(encode_typed(Encoding::Msgpack, edit)?)),
                    edit_content: Some(content),
                },
            });
            add(&mut authors, view.item.author.clone());
            for file in view.content.iter().flat_map(|c| c.media()) {
                if !media.iter().any(|m| m.file_uuid == file.file_uuid) {
                    media.push(file.clone());
                }
            }
        }
        let mut files = Vec::new();
        if attachments {
            for reference in media {
                let data = if board.is_private() {
                    self.private_board_file(board, &reference).await
                } else {
                    self.client.files().download_bytes(&reference).await
                };
                // files that no longer download are left out
                if let Ok(data) = data {
                    files.push(EmbeddedFile {
                        reference,
                        data: Some(Bytes(data)),
                    });
                }
            }
        }
        Ok(PostFile {
            board: board.clone(),
            secret: board.is_private(),
            items,
            authors: self.client.author_proofs(&authors).await?,
            files,
            exported: now_ms(),
        })
    }

    /// Group chat messages (the newest 500 of a public chat when `None`) as a chat file.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when an author's
    /// log cannot be resolved.
    pub async fn chat(
        &self,
        chat: &SpaceAddress,
        message_uuids: Option<&[Uuid]>,
        attachments: bool,
    ) -> Result<ChatFile> {
        let chats = self.client.chats();
        let views = if chat.is_private() {
            chats.read_private(chat).await?.messages
        } else {
            match message_uuids {
                None => chats
                    .list_history(chat, None, 500)
                    .await?
                    .into_iter()
                    .rev()
                    .collect(),
                Some(uuids) => chats.get_messages(chat, uuids).await?,
            }
        };
        let kind = if chat.is_private() {
            ChatType::Private
        } else {
            ChatType::Public
        };
        let mut file = self
            .chat_file(&chat.to_string(), kind, &views, message_uuids)
            .await?;
        if attachments {
            for reference in media_of(&views, message_uuids) {
                if let Ok(data) = chats.download_file(Some(chat), &reference).await {
                    file.files.push(EmbeddedFile {
                        reference,
                        data: Some(Bytes(data)),
                    });
                }
            }
        }
        Ok(file)
    }

    /// Direct chat messages (all held when `None`) as a chat file.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read. Resolving an author's log fails as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn direct(
        &self,
        chat_uuid: &Uuid,
        message_uuids: Option<&[Uuid]>,
        attachments: bool,
    ) -> Result<ChatFile> {
        let view = self
            .client
            .chats()
            .direct(chat_uuid)
            .await?
            .ok_or_else(|| Error::protocol(StandardError::NotFound, "No such direct chat"))?;
        let mut file = self
            .chat_file(
                &format!("{DIRECT_PREFIX}{chat_uuid}"),
                ChatType::Direct,
                &view.messages,
                message_uuids,
            )
            .await?;
        if attachments {
            for reference in media_of(&view.messages, message_uuids) {
                if let Ok(data) = self.client.files().download_bytes(&reference).await {
                    file.files.push(EmbeddedFile {
                        reference,
                        data: Some(Bytes(data)),
                    });
                }
            }
        }
        Ok(file)
    }

    /// Reads and checks a portable file.
    ///
    /// # Errors
    ///
    /// Fails when the bytes are not a portable file, do not open with the passphrase, or do not verify.
    pub fn read(bytes: &[u8], passphrase: Option<&str>) -> Result<PortableFile> {
        PortableFile::read(bytes, passphrase)
    }

    /// Checks a saved file against the logs its authors' servers show now, which a session revoked since cannot hide
    /// from.
    pub async fn check(&self, file: &PortableFile) -> PortableStatus {
        let mut offline = false;
        let mut proofs = Vec::new();
        for carried in file.authors() {
            let Some(held) = carried.state() else {
                offline = true;
                proofs.push(carried.clone());
                continue;
            };
            let current = match self.client.current_proof(&held, &carried.address).await {
                Ok(proof) => Some(proof),
                Err(Error::Verification { .. }) => return PortableStatus::Forked,
                Err(_) => {
                    offline = true;
                    self.client
                        .history()
                        .and_then(|h| h.author(&carried.address))
                        .filter(|kept| kept.entries.len() >= carried.entries.len())
                }
            };
            match current.and_then(|proof| proof.state().map(|now| (proof, now))) {
                Some((proof, now)) if now.account_id() == held.account_id() => {
                    if now.resolve_against(&held) == Fork::Equivocation {
                        return PortableStatus::Forked;
                    }
                    proofs.push(proof);
                }
                _ => {
                    offline = true;
                    proofs.push(carried.clone());
                }
            }
        }
        if !file.clone().with_authors(proofs).check() {
            PortableStatus::Revoked
        } else if offline {
            PortableStatus::Offline
        } else {
            PortableStatus::Confirmed
        }
    }

    async fn chat_file(
        &self,
        chat: &str,
        kind: ChatType,
        views: &[ChatMessageView],
        message_uuids: Option<&[Uuid]>,
    ) -> Result<ChatFile> {
        require_answered(views.iter().map(|v| v.author))?;
        let (mut messages, mut authors) = (Vec::new(), Vec::<PeerAddress>::new());
        for view in views.iter().filter(|v| wanted(v, message_uuids)) {
            let Some(signed) = &view.message else {
                continue;
            };
            let content = Bytes(ChatContent::encode(view.content.as_ref())?);
            let message = Bytes(encode_typed(Encoding::Msgpack, signed)?);
            messages.push(match &view.edit {
                None => SignedChatMessage {
                    message,
                    content: Some(content),
                    edit: None,
                    edit_content: None,
                },
                Some(edit) => SignedChatMessage {
                    message,
                    content: None,
                    edit: Some(Bytes(encode_typed(Encoding::Msgpack, edit)?)),
                    edit_content: Some(content),
                },
            });
            add(&mut authors, signed.author.clone());
        }
        if messages.is_empty() {
            return Err(Error::protocol(
                StandardError::NotFound,
                "No messages to save",
            ));
        }
        Ok(ChatFile {
            chat: chat.into(),
            kind,
            messages,
            authors: self.client.author_proofs(&authors).await?,
            files: vec![],
            exported: now_ms(),
        })
    }

    async fn private_board_file(
        &self,
        board: &SpaceAddress,
        reference: &FileReference,
    ) -> Result<Vec<u8>> {
        let temporary = std::env::temp_dir().join(format!(
            "socialbox-{}.part",
            hex::encode(crate::crypto::random_bytes(8))
        ));
        let result = async {
            self.client
                .boards()
                .download_private_media(board, reference, &temporary)
                .await?;
            Ok(std::fs::read(&temporary)?)
        }
        .await;
        let _ = std::fs::remove_file(&temporary);
        result
    }
}

/// Fails while an author's server does not answer: leaving out what it wrote would save a file with silent gaps.
fn require_answered(mut authors: impl Iterator<Item = Option<AuthorStatus>>) -> Result<()> {
    if authors.any(|a| a == Some(AuthorStatus::Unavailable)) {
        return Err(Error::protocol(
            StandardError::ServerUnavailable,
            "the server of an author does not answer, so not everything can be saved now",
        ));
    }
    Ok(())
}

fn add(authors: &mut Vec<PeerAddress>, author: PeerAddress) {
    if !authors.contains(&author) {
        authors.push(author);
    }
}

fn wanted(view: &ChatMessageView, message_uuids: Option<&[Uuid]>) -> bool {
    let Some(message) = &view.message else {
        return false;
    };
    !view.deleted
        && !view.removed
        && view.content.is_some()
        && view.author.is_some_and(AuthorStatus::is_proven)
        && message_uuids.is_none_or(|u| u.contains(&message.message_uuid))
}

fn media_of(views: &[ChatMessageView], message_uuids: Option<&[Uuid]>) -> Vec<FileReference> {
    let mut media: Vec<FileReference> = Vec::new();
    for file in views
        .iter()
        .filter(|v| wanted(v, message_uuids))
        .flat_map(|v| v.content.iter().flat_map(|c| c.files()))
    {
        if !media.iter().any(|m| m.file_uuid == file.file_uuid) {
            media.push(file.clone());
        }
    }
    media
}
