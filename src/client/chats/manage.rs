//! Joining, leaving and running public chats: their log, invitations, moderation and roles.

use super::{ChatChange, Chats};
use crate::client::spaces::{Following, PrivateSpaces, Space, SpaceMethods};
use crate::encoding::Bytes;
use crate::error::{Error, Result};
use crate::objects::{
    ChatEntry, ChatEntryType, ChatInfo, ChatRosterChange, ChatRosterEventType, ChatState,
    ChatSubscription, PeerAddress, SpaceAddress, SpacePermission, SpaceRole,
};
use crate::params;
use crate::protocol::method;
use crate::verify::{SpaceState, chat_rules, space_roles};

impl<'a> Chats<'a> {
    /// Joins a public chat (or accepts an administrator invitation to it).
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn join(&self, chat: &SpaceAddress) -> Result<ChatInfo> {
        let state = self.get_state(chat).await?;
        let me = self.own_address()?;
        let origin = self.origin(chat).await?;
        let invited_admin = state.invitation(&me).is_some_and(|i| i.is_admin());
        let info: ChatInfo = if invited_admin
            && state.role_of(Some(&me)) == SpaceRole::Visitor
            && space_roles::check_acceptance(&state, &me).is_none()
        {
            let entry = ChatEntry::create(
                chat,
                Some(&state),
                ChatEntryType::Join,
                &me,
                None,
                None,
                vec![],
                None,
                None,
                0,
                self.session_key()?,
            );
            origin
                .call(
                    method::CHATS_APPEND,
                    params! {"chat" => chat, "entries" => [entry]},
                )
                .await?
        } else {
            let change =
                ChatRosterChange::create(chat, ChatRosterEventType::Join, &me, self.session_key()?);
            origin
                .call(method::CHATS_JOIN, params! {"change" => change})
                .await?
        };
        if self.subscription(chat).await?.is_none() {
            let followed = ChatSubscription::followed(chat, info.log_head.clone());
            self.put_subscription(&followed, false).await?;
        }
        Ok(info)
    }

    /// Leaves a chat and stops following it.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or as the sync store
    /// does.
    pub async fn leave(&self, chat: &SpaceAddress) -> Result<()> {
        if chat.is_private() {
            let change = ChatChange::of(ChatEntryType::Leave, None);
            self.append_private(chat, change, None).await?;
        } else {
            let change = ChatRosterChange::create(
                chat,
                ChatRosterEventType::Leave,
                &self.own_address()?,
                self.session_key()?,
            );
            self.origin(chat)
                .await?
                .call::<ChatInfo>(method::CHATS_LEAVE, params! {"change" => change})
                .await?;
        }
        self.forget(chat).await.map(drop)
    }

    /// Appends an entry to a chat's log; returns the state after it.
    ///
    /// # Errors
    ///
    /// Fails when the chat's rules or its server refuse it.
    pub async fn append(&self, chat: &SpaceAddress, change: ChatChange) -> Result<ChatState> {
        self.append_with(chat, change, None).await
    }

    pub(super) async fn append_with(
        &self,
        chat: &SpaceAddress,
        mut change: ChatChange,
        picture: Option<Vec<u8>>,
    ) -> Result<ChatState> {
        if chat.is_private() {
            return self.append_private(chat, change, None).await;
        }
        if let (None, Some(id)) = (&change.target, change.message)
            && chat_rules::acts_on_message(change.kind)
        {
            let found = self.get_messages(chat, &[id]).await?.into_iter().next();
            let author = found.and_then(|v| v.message).map(|m| m.author);
            change.target = Some(author.ok_or_else(|| Error::not_found("No such message"))?);
        }
        let state = self.get_state(chat).await?;
        let entry = ChatEntry::create(
            chat,
            (state.seq >= 0).then_some(&state),
            change.kind,
            &self.own_address()?,
            change.target.as_ref(),
            change.role,
            change.permissions,
            change.settings,
            change.message,
            change.until,
            self.session_key()?,
        );
        self.origin(chat)
            .await?
            .call::<ChatInfo>(
                method::CHATS_APPEND,
                params! {"chat" => chat, "entries" => [&entry], "picture" => picture.map(Bytes)},
            )
            .await?;
        state.apply(&entry)
    }

    /// Invites an account as a member, or as an administrator with permissions.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::append`] does, or when a private chat's invitation cannot be mailed.
    pub async fn invite(
        &self,
        chat: &SpaceAddress,
        account: &PeerAddress,
        role: Option<SpaceRole>,
        permissions: Vec<SpacePermission>,
    ) -> Result<()> {
        let offered = (role == Some(SpaceRole::Admin)).then_some(SpaceRole::Admin);
        let granted = if offered.is_some() {
            permissions
        } else {
            vec![]
        };
        if chat.is_private() {
            return self.invite_private(chat, account, offered, granted).await;
        }
        let change = ChatChange {
            role: offered,
            permissions: granted,
            ..ChatChange::of(ChatEntryType::Invite, Some(account))
        };
        self.append(chat, change).await.map(drop)
    }

    /// Deletes a chat.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn delete_chat(&self, chat: &SpaceAddress) -> Result<()> {
        self.append(chat, ChatChange::of(ChatEntryType::Delete, None))
            .await?;
        if chat.is_private() {
            self.private_session(chat).await?.delete().await?;
        }
        Ok(())
    }
}
