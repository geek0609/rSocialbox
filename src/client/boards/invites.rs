//! Invitations to private boards, their acceptance, rekeys and join requests.

use super::{Boards, InvitationStatus};
use crate::client::files::FileStream;
use crate::client::inbox::{MailDraft, OpenedMessage};
use crate::client::notifications::NotificationEntry;
use crate::client::spaces::{Members, PrivateInvite, PrivateSpaces};
use crate::error::{Error, Result};
use crate::objects::{
    BoardInvite, FileReference, InboxMessageType, PeerAddress, SpaceAddress, SpaceRole, SpaceType,
};
use crate::protocol::method;
use std::collections::BTreeMap;
use std::path::Path;

impl<'a> Boards<'a> {
    /// Declines a private board invitation.
    ///
    /// # Errors
    ///
    /// Fails when the message is not a valid invitation, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn decline_invite(&self, message: &OpenedMessage) -> Result<()> {
        let invite = self.open_invite(message)?;
        self.invitation_status(message).await?.require_open()?;
        self.client
            .inbox()
            .answer_once(&message.entry, "decline", self.decline_private(&invite))
            .await
    }

    /// The board a private board invitation (or new keys) names, without answering it.
    #[must_use]
    pub fn read_invite(&self, message: &OpenedMessage) -> Option<BoardInvite> {
        Self::invite_of(message).ok()
    }

    /// Where a private board invitation stands.
    ///
    /// # Errors
    ///
    /// Fails when the message is not a valid invitation, or the sync store cannot be read.
    pub async fn invitation_status(&self, message: &OpenedMessage) -> Result<InvitationStatus> {
        let Ok(invite) = self.open_invite(message) else {
            return Ok(InvitationStatus::Withdrawn);
        };
        let answer = self.client.inbox().get_answer(&message.entry).await?;
        if answer.as_deref() == Some("decline") {
            return Ok(InvitationStatus::Declined);
        }
        self.private_invitation_status(&invite, answer.as_deref())
            .await
    }

    /// Accepts a private board invitation: follows the board and joins it. Only keys the board's log commits to are
    /// kept, from someone who may invite.
    ///
    /// # Errors
    ///
    /// Fails when the message is not a valid invitation, the board's log does not commit to the keys it carries, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn accept_invite(&self, message: &OpenedMessage) -> Result<SpaceAddress> {
        let invite = self.open_invite(message)?;
        self.invitation_status(message).await?.require_open()?;
        self.client
            .inbox()
            .answer_once(
                &message.entry,
                "accept",
                self.join_private(message, &invite),
            )
            .await?;
        Ok(invite.space)
    }

    /// Downloads a private board's file.
    ///
    /// # Errors
    ///
    /// Fails when this account holds no keys of the private board, the board's log does not replay, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the file does not
    /// download or open.
    pub async fn download_private_media(
        &self,
        board: &SpaceAddress,
        reference: &FileReference,
        target: &Path,
    ) -> Result<()> {
        let session = self.private_session(board).await?;
        let proof = session.container_proof(method::FILES_OPEN).await?;
        session
            .client()
            .await?
            .files()
            .download_here(reference, target, Some(&proof))
            .await
    }

    /// Streams a board's file: a reader that serves only verified bytes and seeks anywhere, for playing it while it
    /// arrives.
    ///
    /// # Errors
    ///
    /// Fails when this account holds no keys of a private board, or as
    /// [`Files::stream`](crate::client::Files::stream) does.
    pub async fn stream_file(
        &self,
        board: &SpaceAddress,
        reference: &FileReference,
    ) -> Result<FileStream> {
        if !board.is_private() {
            return self.client.files().stream(reference).await;
        }
        let session = self.private_session(board).await?;
        let proof = session.container_proof(method::FILES_OPEN).await?;
        session
            .client()
            .await?
            .files()
            .stream_here(reference, Some(&proof))
            .await
    }

    /// Asks a member of a private board to invite this account.
    ///
    /// # Errors
    ///
    /// Fails when the request cannot be sent, as [`Inbox::send`](crate::client::Inbox::send) does.
    pub async fn request_join(
        &self,
        board: &SpaceAddress,
        note: Option<&str>,
        member: &PeerAddress,
    ) -> Result<()> {
        if !board.is_private() {
            return Err(Error::invalid(
                "Only a private board is asked to join, of one of its members",
            ));
        }
        let mut content = BTreeMap::new();
        content.insert("board".to_owned(), board.to_string().into());
        if let Some(n) = note {
            content.insert("note".to_owned(), n.into());
        }
        let mut draft = MailDraft::of(
            InboxMessageType::BoardRequest,
            vec![member.clone()],
            content,
        );
        draft.text = note.map(str::to_owned);
        self.client.inbox().send(&draft).await.map(|_| ())
    }

    fn invite_of(message: &OpenedMessage) -> Result<BoardInvite> {
        let kind = InboxMessageType::BoardInvite;
        if message.message.kind != kind || !message.entry.verification.is_verified() {
            return Err(Error::forbidden(format!("Not a genuine {kind:?} message")));
        }
        message
            .message
            .content_as()
            .map_err(|_| Error::forbidden("The message carries no board"))
    }

    pub(super) fn open_invite(&self, message: &OpenedMessage) -> Result<PrivateInvite> {
        let invite = Self::invite_of(message)?;
        match invite.nonce {
            Some(nonce) if invite.board.is_private() && !invite.secrets.is_empty() => {
                Ok(PrivateInvite {
                    space: invite.board,
                    nonce,
                    secrets: invite.secrets,
                    host_keys: invite.host_keys,
                    log_head: invite.log_head,
                    role: invite.role.unwrap_or(SpaceRole::Member),
                    permissions: invite.permissions,
                })
            }
            _ => Err(Error::forbidden("The message carries no board")),
        }
    }
}

pub(super) fn linked_board(entry: &NotificationEntry) -> Result<SpaceAddress> {
    let link = entry.content.as_ref().and_then(|c| c.link.as_ref());
    let board = link
        .and_then(|l| l.space().cloned())
        .filter(|b| b.kind() == SpaceType::Board);
    match board {
        Some(b)
            if !b.is_private()
                && entry.sender().is_host()
                && b.domain() == entry.sender().domain() =>
        {
            Ok(b)
        }
        _ => Err(Error::invalid(
            "The notification names no board of its sender",
        )),
    }
}
