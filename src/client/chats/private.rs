//! Private group chats: records members seal, store at the chat's server and replay themselves.

use super::{ChatChange, Chats};
use crate::client::spaces::{Following, PrivateSpaces, Replayed, Space};
use crate::error::{Error, Result};
use crate::objects::{
    AuthorStatus, ChatContent, ChatEntry, ChatEntryType, ChatMessage, ChatMessageType,
    ChatMessageView, ChatRecord, ChatServiceMessage, ChatSettings, ChatState, ChatSubscription,
    Hotlink, NotificationAction, NotificationContent, PeerAddress, SpaceAddress, SpaceRole,
    SpaceType, notification_category,
};
use crate::verify::{SpaceRecord, SpaceState, chat_rules};
use std::collections::{BTreeMap, HashMap};
use uuid::Uuid;

const MAX_PRIVATE_NOTIFIED: usize = 50;

/// A private chat's replayed state, messages and service lines.
#[derive(Debug, Clone)]
pub struct PrivateChatView {
    /// The replayed state of the chat.
    pub state: ChatState,
    /// Messages with the service messages among them, oldest first.
    pub messages: Vec<ChatMessageView>,
    /// What the service messages say, by their view's `seq`.
    pub services: BTreeMap<i64, Vec<ChatServiceMessage>>,
}

impl Chats<'_> {
    /// Creates a private group at a server and follows it.
    ///
    /// # Errors
    ///
    /// Fails when the server hosts no private spaces or refuses.
    pub async fn create_private(
        &self,
        domain: &str,
        settings: ChatSettings,
    ) -> Result<SpaceAddress> {
        let pictured = settings.picture.is_some();
        let new = self
            .create_space(SpaceType::Chat, domain, settings.cleanup, pictured)
            .await?;
        let empty = ChatState::empty(&new.space);
        let create = ChatEntry::create_committed(
            &new.space,
            None,
            ChatEntryType::Create,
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
            .put_entry(&new.space, &empty, ChatRecord::of(create), None)
            .await
        {
            self.forget(&new.space).await?;
            return Err(e);
        }
        subscription.log_head = head;
        self.put_subscription(&subscription, false).await?;
        Ok(new.space)
    }

    /// Reads a private chat: its replayed state and messages.
    ///
    /// # Errors
    ///
    /// Fails when the chat is not followed, or its log differs from what this account saw before.
    pub async fn read_private(&self, chat: &SpaceAddress) -> Result<PrivateChatView> {
        let replayed = self.replay_private(chat).await?;
        Ok(PrivateChatView {
            messages: replayed.replay.kind.views(&replayed.state),
            services: replayed.replay.kind.services().clone(),
            state: replayed.state,
        })
    }

    pub(super) async fn append_private(
        &self,
        chat: &SpaceAddress,
        mut change: ChatChange,
        secret: Option<Vec<u8>>,
    ) -> Result<ChatState> {
        let view = self.read_private(chat).await?;
        let state = view.state;
        let found = |id: Uuid| view.messages.iter().find(|v| v.message_uuid() == Some(id));
        if let (None, Some(id)) = (&change.target, change.message)
            && chat_rules::acts_on_message(change.kind)
        {
            let message = found(id).and_then(|v| v.message.as_ref());
            let author = message.map(|m| m.author.clone());
            change.target = Some(author.ok_or_else(|| Error::not_found("No such message"))?);
        }
        let entry = ChatEntry::create(
            chat,
            Some(&state),
            change.kind,
            &self.own_address()?,
            change.target.as_ref(),
            change.role,
            change.permissions,
            change.settings.clone(),
            change.message,
            change.until,
            self.session_key()?,
        );
        let next = state.apply(&entry)?;
        let mut record = ChatRecord::of(entry);
        // a pin carries the pinned message, so members that joined later still see it
        if let Some(pinned) = change
            .message
            .filter(|_| change.kind == ChatEntryType::Pin)
            .and_then(found)
            .filter(|v| {
                v.edit.is_none()
                    && v.content.is_some()
                    && v.author.is_some_and(AuthorStatus::is_proven)
            })
        {
            record.message = pinned.message.clone();
            record.content = pinned.content.clone();
        }
        self.put_entry(chat, &state, record, secret).await?;
        if let (ChatEntryType::Settings, Some(s)) = (change.kind, &change.settings) {
            let session = self.private_session(chat).await?;
            session
                .set_policy(s.cleanup, s.picture.as_ref(), None)
                .await?;
        }
        if let Some(current) = self.subscription(chat).await? {
            let next = ChatSubscription {
                log_head: next.head(),
                ..current
            };
            self.put_subscription(&next, false).await?;
        }
        Ok(next)
    }

    pub(super) async fn write_private(
        &self,
        chat: &SpaceAddress,
        kind: ChatMessageType,
        target: Option<Uuid>,
        reply_to: Option<Uuid>,
        typed: Option<ChatContent>,
    ) -> Result<ChatMessage> {
        let Replayed { replay, state } = self.replay_private(chat).await?;
        let head = self.private_session(chat).await?.log_head().await;
        let content = typed.map(|c| c.with_log_head(Some(head)));
        let message = ChatMessage::create(
            &chat.to_string(),
            &self.own_address()?,
            kind,
            target,
            reply_to,
            content.as_ref(),
            self.session_key()?,
        )?;
        let cache = &replay.kind.cache;
        let refusal = chat_rules::check_message(
            &state.at(message.time),
            &message,
            content.as_ref(),
            cache.target(target).as_ref(),
            true,
        );
        let answered = reply_to.and_then(|id| cache.target(Some(id)));
        drop(replay);
        if let Some(refusal) = refusal {
            return Err(Error::forbidden(refusal));
        }
        let record = ChatRecord {
            message: Some(message.clone()),
            content: content.clone(),
            ..Default::default()
        };
        self.put_content(chat, record).await?;
        if message.kind == ChatMessageType::Message {
            let answered = answered.map(|t| t.author);
            self.notify_private(chat, &state, &message, content.as_ref(), answered)?;
        }
        Ok(message)
    }

    /// Mails replied-to and mentioned members a notification (in the background; failures are dropped).
    fn notify_private(
        &self,
        chat: &SpaceAddress,
        state: &ChatState,
        message: &ChatMessage,
        content: Option<&ChatContent>,
        answered: Option<PeerAddress>,
    ) -> Result<()> {
        let me = self.own_address()?;
        let mut notified: Vec<(PeerAddress, &str)> = Vec::new();
        if let Some(a) = answered {
            notified.push((a, notification_category::CHAT_REPLY));
        }
        for mentioned in content.map(|c| c.mentions.as_slice()).unwrap_or_default() {
            if !notified.iter().any(|(p, _)| p == mentioned) {
                notified.push((mentioned.clone(), notification_category::CHAT_MENTION));
            }
        }
        notified.retain(|(p, _)| {
            *p != me
                && !p.is_host()
                && !p.is_bot()
                && matches!(
                    state.role_of(Some(p)),
                    SpaceRole::Owner | SpaceRole::Admin | SpaceRole::Member
                )
        });
        if notified.is_empty() {
            return Ok(());
        }
        notified.truncate(MAX_PRIVATE_NOTIFIED);
        let title = state
            .settings
            .as_ref()
            .and_then(|s| s.title().map(str::to_owned));
        let text = content
            .and_then(|c| c.text.as_deref())
            .map(|t| crate::objects::markup::escape(&NotificationContent::excerpt(t)));
        let link = Hotlink::item(chat.clone(), message.message_uuid);
        let alerts: BTreeMap<PeerAddress, NotificationContent> = notified
            .into_iter()
            .map(|(target, category)| {
                let alert = NotificationContent {
                    title: title.clone(),
                    category: category.to_owned(),
                    text: text.clone(),
                    count: 1,
                    link: Some(link.clone()),
                    unsubscribable: false,
                    actions: vec![NotificationAction::open()],
                    details: None,
                    participants: vec![],
                };
                (target, alert)
            })
            .collect();
        let (client, chat) = (self.client.clone(), chat.clone());
        tokio::spawn(async move {
            let mut passes = HashMap::new();
            for target in alerts.keys() {
                if let Some(pass) = client.chats().pass_to(&chat, target).await {
                    passes.insert(target.clone(), pass);
                }
            }
            // an alert that does not arrive loses nothing: the message is in the chat
            let _ = client
                .inbox()
                .send_alerts(alerts, chat.alert_thread(), &passes)
                .await;
        });
        Ok(())
    }
}
