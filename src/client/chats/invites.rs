//! Invitations to chats, their answers, and requests to join.

use super::{ChatChange, Chats, private_invite};
use crate::client::inbox::{MailDraft, OpenedMessage};
use crate::client::notifications::{CommandHandler, NotificationEntry, Notifications};
use crate::client::spaces::{InvitationStatus, Members, PublicLogs, Space};
use crate::encoding::{Bytes, from_value};
use crate::error::{Error, Result, StandardError};
use crate::objects::{
    ChatContent, ChatEntryType, ChatInvite, ChatMessage, ChatMessageType, ChatMessageView,
    ChatType, DirectChat, GrantStatus, InboxMessageType, JoinRequest, Page, PeerAddress,
    SpaceAddress, SpaceLogHead, SpaceType, TrustGrant, TrustScope, notification_command,
};
use crate::params;
use crate::protocol::{constant, method, now_ms};
use crate::verify::chat_mentions;
use std::collections::BTreeMap;
use std::sync::Arc;
use uuid::Uuid;

impl<'a> Chats<'a> {
    /// Accepts a chat invitation (direct, private or public); returns the chat's name.
    ///
    /// # Errors
    ///
    /// Fails when the message is not a valid invitation, the chat's log does not commit to the keys it carries, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn accept_invite(&self, message: &OpenedMessage) -> Result<String> {
        let invite = self.open_invite(message, InboxMessageType::ChatInvite)?;
        self.invitation_status(message).await?.require_open()?;
        self.client
            .inbox()
            .answer_once(&message.entry, "accept", self.join_invite(message, &invite))
            .await
    }

    async fn join_invite(&self, message: &OpenedMessage, invite: &ChatInvite) -> Result<String> {
        let from = &message.message.from;
        if invite.kind != ChatType::Public {
            self.client.contacts().remember(from).await?;
        }
        match invite.kind {
            ChatType::Direct => self.join_direct(from, invite).await,
            ChatType::Private => {
                let invite = private_invite(invite.clone())?;
                self.join_private(message, &invite).await?;
                Ok(invite.space.to_string())
            }
            ChatType::Public => {
                let chat = invite
                    .chat
                    .as_ref()
                    .ok_or_else(|| Error::forbidden("The invitation carries no chat"))?;
                self.join(chat).await?;
                Ok(chat.to_string())
            }
            _ => Err(Error::forbidden("Unknown type of chat")),
        }
    }

    /// Declines a chat invitation.
    ///
    /// # Errors
    ///
    /// Fails when the message is not a valid invitation, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn decline_invite(&self, message: &OpenedMessage) -> Result<()> {
        let invite = self.open_invite(message, InboxMessageType::ChatInvite)?;
        self.invitation_status(message).await?.require_open()?;
        self.client
            .inbox()
            .answer_once(&message.entry, "decline", self.decline(message, &invite))
            .await
    }

    async fn decline(&self, message: &OpenedMessage, invite: &ChatInvite) -> Result<()> {
        match invite.kind {
            ChatType::Direct => {
                let mut content = BTreeMap::new();
                if let Some(id) = invite.chat_uuid {
                    content.insert("chat_uuid".to_owned(), id.to_string().into());
                }
                self.client
                    .inbox()
                    .send(&MailDraft::of(
                        InboxMessageType::ChatDecline,
                        vec![message.message.from.clone()],
                        content,
                    ))
                    .await?;
            }
            ChatType::Private => {
                self.decline_private(&private_invite(invite.clone())?)
                    .await?;
            }
            ChatType::Public => {
                let chat = invite
                    .chat
                    .as_ref()
                    .ok_or_else(|| Error::forbidden("The invitation carries no chat"))?;
                self.append(chat, ChatChange::of(ChatEntryType::Decline, None))
                    .await?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Where a chat invitation stands.
    ///
    /// # Errors
    ///
    /// Fails when the message is not a valid invitation, or the sync store cannot be read.
    pub async fn invitation_status(&self, message: &OpenedMessage) -> Result<InvitationStatus> {
        let Some(invite) = self
            .read_invite(message)
            .filter(|_| message.message.kind == InboxMessageType::ChatInvite)
        else {
            return Ok(InvitationStatus::Withdrawn);
        };
        let answer = self.client.inbox().get_answer(&message.entry).await?;
        if answer.as_deref() == Some("decline") {
            return Ok(InvitationStatus::Declined);
        }
        Ok(match (invite.kind, &invite.chat) {
            (ChatType::Direct, _) => {
                let known = match invite.chat_uuid {
                    Some(id) => self.get_direct(&id).await?.is_some(),
                    None => false,
                };
                let inviter = &message.message.from;
                if known || answer.is_some() {
                    InvitationStatus::Accepted
                } else if inviter.is_bot() && self.grant_to(inviter).await?.is_none() {
                    // a bot invites only those who handed it a grant, whatever its own server lets it do
                    InvitationStatus::Withdrawn
                } else {
                    InvitationStatus::Pending
                }
            }
            (ChatType::Public, Some(chat)) => {
                let state = self.get_state(chat).await?;
                InvitationStatus::of(&state, &self.own_address()?, answer.as_deref())
            }
            (ChatType::Private, Some(_)) => match private_invite(invite) {
                Ok(invite) => {
                    self.private_invitation_status(&invite, answer.as_deref())
                        .await?
                }
                Err(_) => InvitationStatus::Withdrawn,
            },
            _ => InvitationStatus::Withdrawn,
        })
    }

    /// Applies a peer's decline of a direct chat this account started.
    ///
    /// # Errors
    ///
    /// Fails when the message is not a decline of a chat this account started, or as the sync store does.
    pub async fn apply_decline(&self, message: &OpenedMessage) -> Result<()> {
        if message.message.kind != InboxMessageType::ChatDecline
            || !message.entry.verification.is_verified()
        {
            return Err(Error::forbidden("Not a genuine chats.decline message"));
        }
        let chat_uuid = message
            .message
            .content
            .get("chat_uuid")
            .and_then(|v| from_value::<Uuid>(v.clone()).ok());
        let Some(chat_uuid) = chat_uuid else {
            return Ok(());
        };
        let Some(chat) = self.get_direct(&chat_uuid).await? else {
            return Ok(());
        };
        if chat.peer != message.message.from || !chat.initiator || chat.state != DirectChat::PENDING
        {
            return Ok(());
        }
        self.client
            .call::<bool>(
                method::CHATS_CLOSE_DIRECT,
                params! {"chat_uuid" => chat_uuid},
            )
            .await?;
        self.put_direct(&DirectChat {
            state: DirectChat::DECLINED.into(),
            ..chat
        })
        .await
    }

    /// The invitation (or new keys) a chat message carries, if genuine.
    #[must_use]
    pub fn read_invite(&self, message: &OpenedMessage) -> Option<ChatInvite> {
        self.open_invite(message, InboxMessageType::ChatInvite).ok()
    }

    /// Whether a chat invitation was answered.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn is_answered(&self, message: &OpenedMessage) -> Result<bool> {
        Ok(message.message.kind == InboxMessageType::ChatInvite
            && !self.invitation_status(message).await?.is_open())
    }

    /// Whether a chat message is answered by the client itself (new keys, declines, direct invitations of known or trusted peers).
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn answers_itself(&self, message: &OpenedMessage) -> Result<bool> {
        if !message.entry.verification.is_verified() {
            return Ok(false);
        }
        match message.message.kind {
            InboxMessageType::ChatDecline => Ok(true),
            InboxMessageType::ChatInvite => {
                let Some(invite) = self
                    .read_invite(message)
                    .filter(|i| i.kind == ChatType::Direct)
                else {
                    return Ok(false);
                };
                if !self.invitation_status(message).await?.is_open() {
                    return Ok(false);
                }
                let known = invite.alias.is_none()
                    && self
                        .list_direct_chats_with(&message.message.from)
                        .await?
                        .iter()
                        .any(|c| c.alias.is_none() && c.state == DirectChat::ACTIVE);
                Ok(known || self.is_trusted_invite(message).await?)
            }
            _ => Ok(false),
        }
    }

    /// Whether a direct invitation comes from a bot this account granted chats.
    ///
    /// # Errors
    ///
    /// Fails when the sender's grants cannot be read.
    pub async fn is_trusted_invite(&self, message: &OpenedMessage) -> Result<bool> {
        let inviter = &message.message.from;
        if message.message.kind != InboxMessageType::ChatInvite
            || !message.entry.verification.is_verified()
            || !inviter.is_bot()
        {
            return Ok(false);
        }
        let Some(invite) = self.read_invite(message) else {
            return Ok(false);
        };
        if invite.kind != ChatType::Direct
            || invite.alias.as_ref().is_some_and(|a| !a.is_well_formed())
        {
            return Ok(false);
        }
        let grant = self.grant_to(inviter).await?;
        Ok(grant.is_some_and(|g| g.has(TrustScope::Chats)))
    }

    /// The grant this account handed a bot, by its own records and checked against its own log; `None` when the bot holds
    /// none that is valid.
    async fn grant_to(&self, bot: &PeerAddress) -> Result<Option<TrustGrant>> {
        let me = self.own_address()?;
        let issued = self.client.contacts().issued(bot).await?;
        let Some(issued) = issued.filter(|g| g.grantee == *bot && g.grantor == me) else {
            return Ok(None);
        };
        match self.client.contacts().resolve(&me).await {
            Ok(state) => {
                let status = issued.check(&state, now_ms(), constant::MAX_CLOCK_SKEW_MS);
                Ok((status == GrantStatus::Valid).then_some(issued))
            }
            Err(e) if e.is_transport_failure() => Err(e),
            Err(_) => Ok(None),
        }
    }

    /// Answers a chat message: accepts or declines an invitation, takes new keys or applies a decline.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::accept_invite`], [`Self::decline_invite`] or the step the message calls for does.
    pub async fn answer(&self, message: &OpenedMessage, accept: bool) -> Result<Option<String>> {
        match message.message.kind {
            InboxMessageType::ChatInvite if accept => self.accept_invite(message).await.map(Some),
            InboxMessageType::ChatInvite => self.decline_invite(message).await.map(|_| None),
            InboxMessageType::ChatDecline => self.apply_decline(message).await.map(|_| None),
            _ => Err(Error::protocol(
                StandardError::BadRequest,
                "Not a chat message",
            )),
        }
    }

    pub(super) fn open_invite(
        &self,
        message: &OpenedMessage,
        kind: InboxMessageType,
    ) -> Result<ChatInvite> {
        if message.message.kind != kind || !message.entry.verification.is_verified() {
            return Err(Error::forbidden(format!("Not a genuine {kind:?} message")));
        }
        let invite: ChatInvite = message
            .message
            .content_as()
            .map_err(|_| Error::forbidden("The message carries no chat"))?;
        if invite
            .inviter
            .as_ref()
            .is_some_and(|i| *i != message.message.from)
        {
            return Err(Error::forbidden("The message carries no chat"));
        }
        Ok(invite)
    }

    /// Registers the chat invitation commands (join, decline) of host notifications.
    pub fn register_commands(&self, notifications: &Notifications<'_>) {
        let join: CommandHandler = {
            let client = self.client.clone();
            Arc::new(move |entry| {
                let client = client.clone();
                Box::pin(
                    async move { client.chats().join(&linked_chat(&entry)?).await.map(|_| ()) },
                )
            })
        };
        let decline: CommandHandler = {
            let client = self.client.clone();
            Arc::new(move |entry| {
                let client = client.clone();
                Box::pin(async move {
                    client
                        .chats()
                        .append(
                            &linked_chat(&entry)?,
                            ChatChange::of(ChatEntryType::Decline, None),
                        )
                        .await
                        .map(|_| ())
                })
            })
        };
        notifications.register_command(notification_command::CHAT_JOIN, join);
        notifications.register_command(notification_command::CHAT_DECLINE, decline);
    }

    pub(super) async fn write(
        &self,
        chat: &SpaceAddress,
        kind: ChatMessageType,
        target: Option<Uuid>,
        reply_to: Option<Uuid>,
        typed: Option<ChatContent>,
    ) -> Result<ChatMessage> {
        let content = match kind {
            ChatMessageType::Message | ChatMessageType::Edit => {
                typed.map(chat_mentions::with_mentions)
            }
            _ => typed,
        };
        let message = if chat.is_private() {
            self.write_private(chat, kind, target, reply_to, content)
                .await?
        } else {
            let head = self.public_head(chat).await?;
            let sent = self
                .send_public(chat, kind, target, reply_to, content.clone(), head)
                .await;
            match sent {
                Err(e) => {
                    let head = self.head_after(chat, e).await?;
                    self.send_public(chat, kind, target, reply_to, content, head)
                        .await?
                }
                Ok(message) => message,
            }
        };
        self.drop_sent_draft(&message).await;
        Ok(message)
    }

    async fn send_public(
        &self,
        chat: &SpaceAddress,
        kind: ChatMessageType,
        target: Option<Uuid>,
        reply_to: Option<Uuid>,
        content: Option<ChatContent>,
        head: SpaceLogHead,
    ) -> Result<ChatMessage> {
        let content = content.map(|c| c.with_log_head(Some(head)));
        let message = ChatMessage::create(
            &chat.to_string(),
            &self.own_address()?,
            kind,
            target,
            reply_to,
            content.as_ref(),
            self.session_key()?,
        )?;
        let encoded = content
            .as_ref()
            .map(|c| ChatContent::encode(Some(c)))
            .transpose()?
            .map(Bytes);
        let origin = self.origin(chat).await?;
        let params = params! {"chat" => chat, "message" => &message, "content" => encoded};
        self.client
            .call_kept::<ChatMessageView>(&origin, method::CHATS_SEND, params)
            .await?;
        Ok(message)
    }

    /// Asks to join a chat: a public chat's administrators, or a member of a private chat.
    ///
    /// # Errors
    ///
    /// Fails as [`Inbox::send`](crate::client::Inbox::send) does.
    pub async fn request_join(
        &self,
        chat: &SpaceAddress,
        note: Option<&str>,
        member: Option<&PeerAddress>,
    ) -> Result<()> {
        if !chat.is_private() {
            return self
                .origin(chat)
                .await?
                .call::<bool>(
                    method::CHATS_REQUEST_JOIN,
                    params! {"chat" => chat, "note" => note},
                )
                .await
                .map(|_| ());
        }
        let member = member
            .ok_or_else(|| Error::invalid("A private chat is asked of one of its members"))?;
        let mut content = BTreeMap::new();
        content.insert("chat".to_owned(), chat.to_string().into());
        if let Some(n) = note {
            content.insert("note".to_owned(), n.into());
        }
        let mut draft = MailDraft::of(InboxMessageType::ChatRequest, vec![member.clone()], content);
        draft.text = note.map(str::to_owned);
        self.client.inbox().send(&draft).await.map(|_| ())
    }

    /// A page of requests to join a public chat.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn list_requests(&self, chat: &SpaceAddress, page: i64) -> Result<Page<JoinRequest>> {
        self.origin(chat)
            .await?
            .call(
                method::CHATS_LIST_REQUESTS,
                params! {"chat" => chat, "page" => page},
            )
            .await
    }

    /// Deletes a request to join.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn delete_request(&self, chat: &SpaceAddress, account: &PeerAddress) -> Result<bool> {
        self.origin(chat)
            .await?
            .call(
                method::CHATS_DELETE_REQUEST,
                params! {"chat" => chat, "address" => account},
            )
            .await
    }
}

pub(super) fn linked_chat(entry: &NotificationEntry) -> Result<SpaceAddress> {
    let link = entry.content.as_ref().and_then(|c| c.link.as_ref());
    let chat = link
        .and_then(|l| l.space().cloned())
        .filter(|c| c.kind() == SpaceType::Chat);
    match chat {
        Some(c)
            if !c.is_private()
                && entry.sender().is_host()
                && c.domain() == entry.sender().domain() =>
        {
            Ok(c)
        }
        _ => Err(Error::invalid(
            "The notification names no chat of its sender",
        )),
    }
}
