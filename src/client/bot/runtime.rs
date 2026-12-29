//! The task that keeps a bot connected and hands it what arrives.

use super::handler::{
    BotCommandCall, BotHandler, BotMail, BotMessage, BotPress, BotResponse, Replier, part_in,
};
use super::updates::BotUpdate;
use super::updates::BotUpdates;
use super::{Connection, allowed, invited_space, is_read_by, was_sent_to};
use crate::client::history::LocalHistory;
use crate::client::inbox::{MailboxEntry, OpenedMessage, VerificationStatus};
use crate::client::spaces::SpaceMethods;
use crate::client::{ChatLiveEvent, SocialboxClient, StreamUpdate, UpdateStream};
use crate::error::{Result, StandardError};
use crate::locks::Lock;
use crate::objects::{
    AuthorStatus, BotKey, ButtonPress, ChatChanges, ChatLive, Event, EventType, InboxCategory,
    InboxMessageType, NotificationContent, NotificationResponse, SpaceAddress, SpaceType,
    UpdatePage, parse_direct_chat, stream,
};
use crate::resolver::ServerResolver;
use futures_util::future::select_all;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use uuid::Uuid;

const MAX_MAIL_ATTEMPTS: u32 = 3;

/// How many mail syncs a message waits for a sender whose server does not answer, at least ten minutes.
const MAX_MAIL_CHECKS: u32 = 40;
const MAX_SEEN: usize = 10_000;

/// The archive of the history that keeps the mail handed to an update handler, by message id.
pub const RECEIVED: &str = "bot-mail";

/// The sync collection of the mail and notifications a bot sent, by message id, holding the recipients one per line.
/// Only they answer a notification, once, or press the buttons of mail.
pub const SENT: &str = "bots.sent";

const MAINTAIN_INTERVAL: Duration = Duration::from_secs(15);

/// The newest values by key.
pub(super) struct Recent<V> {
    pub(super) values: HashMap<String, V>,
    order: VecDeque<String>,
}

impl<V> Default for Recent<V> {
    fn default() -> Self {
        Self {
            values: HashMap::new(),
            order: VecDeque::new(),
        }
    }
}

impl<V> Recent<V> {
    /// Keeps a value; false when it replaced one.
    pub(super) fn insert(&mut self, key: String, value: V) -> bool {
        if self.values.insert(key.clone(), value).is_some() {
            return false;
        }
        self.order.push_back(key);
        if self.order.len() > MAX_SEEN
            && let Some(old) = self.order.pop_front()
        {
            self.values.remove(&old);
        }
        true
    }

    pub(super) fn contains(&self, key: &str) -> bool {
        self.values.contains_key(key)
    }

    pub(super) fn get(&self, key: &str) -> Option<&V> {
        self.values.get(key)
    }

    pub(super) fn remove(&mut self, key: &str) {
        self.values.remove(key);
        self.order.retain(|k| k != key);
    }
}

/// Mail that waits to be handled again.
#[derive(Default)]
pub(super) struct MailQueue {
    retries: Vec<MailboxEntry>,
    failures: HashMap<String, u32>,
    checks: HashMap<String, u32>,
}

pub(super) struct Runtime {
    pub(super) key: BotKey,
    pub(super) resolver: Option<Arc<ServerResolver>>,
    pub(super) handler: Arc<dyn BotHandler>,
    pub(super) updates: Option<Arc<BotUpdates>>,
    pub(super) mail: Mutex<MailQueue>,
    pub(super) seen: std::sync::Mutex<Recent<()>>,
    pub(super) client: std::sync::Mutex<Option<SocialboxClient>>,
    pub(super) history_directory: Option<std::path::PathBuf>,
    pub(super) history: std::sync::Mutex<Option<LocalHistory>>,
    /// Told when the bot joined a space, which is then followed at once.
    pub(super) joined: tokio::sync::Notify,
}

impl Runtime {
    pub(super) async fn close_history(&self) {
        let history = self.history.locked().take();
        if let Some(h) = history
            && let Err(e) = h.close().await
        {
            tracing::warn!("The bot's history could not be closed: {e}");
        }
    }
}

impl Runtime {
    pub(super) async fn connect(self: &Arc<Self>) -> Result<Connection> {
        let mut builder = SocialboxClient::builder().bot(self.key.clone())?;
        if let Some(r) = &self.resolver {
            builder = builder.resolver(r.clone());
        }
        let client = builder.connect().await?;
        *self.client.locked() = Some(client.clone());
        self.close_history().await;
        if let Some(updates) = &self.updates {
            updates.disconnect();
        }
        let stream = match &self.history_directory {
            Some(directory) => {
                // cursors survive restarts, so a bot that was offline catches up on what it missed
                let history = client.open_history(directory).await?;
                *self.history.locked() = Some(history.clone());
                if let Some(updates) = &self.updates {
                    updates.restore(&client, &history).await?;
                }
                history.follow().await
            }
            None => UpdateStream::start(
                &client,
                UpdateStream::own_streams(&client)
                    .into_iter()
                    .map(|s| (s, None))
                    .collect(),
            )
            .into(),
        };
        let mut connection = Connection {
            client,
            stream,
            live: vec![],
            groups: vec![],
        };
        // a bot only uses the features its owner enabled
        allowed(self.follow_groups(&mut connection).await)?;
        allowed(Box::pin(self.handle_mail(&connection.client)).await)?;
        allowed(self.handle_direct(&connection.client).await)?;
        Ok(connection)
    }

    pub(super) async fn run(self: Arc<Self>, mut connection: Connection) {
        let mut maintain = tokio::time::interval(MAINTAIN_INTERVAL);
        maintain.tick().await;
        loop {
            let live = async {
                let next = connection.live.iter_mut().map(|live| {
                    Box::pin(async {
                        match live.next().await {
                            Some(event) => event,
                            None => std::future::pending().await,
                        }
                    })
                });
                if next.len() == 0 {
                    std::future::pending().await
                } else {
                    select_all(next).await.0
                }
            };
            let handled = tokio::select! {
                update = connection.stream.next() => match update {
                    Some(StreamUpdate::Page(page)) => Box::pin(self.on_page(&connection.client, page)).await,
                    Some(StreamUpdate::Event(event)) => Box::pin(self.on_event(&connection.client, event)).await,
                    _ => Ok(()),
                },
                event = live => match event {
                    // a group left since stays in its stream
                    ChatLiveEvent::Live(l) if connection.groups.iter().any(|g| g.to_string() == l.chat) => {
                        Box::pin(self.on_live(&connection.client, l)).await
                    }
                    _ => Ok(()),
                },
                () = self.joined.notified() => Box::pin(self.maintain(&mut connection)).await,
                _ = maintain.tick() => {
                    if connection.client.is_connected() {
                        Box::pin(self.maintain(&mut connection)).await
                    } else {
                        connection.client.close();
                        match Box::pin(self.connect()).await {
                            Ok(next) => {
                                connection = next;
                                Ok(())
                            }
                            Err(e) => Err(e),
                        }
                    }
                }
            };
            if let Err(e) = handled {
                tracing::warn!("the bot could not handle an update: {e}");
            }
        }
    }

    async fn maintain(&self, connection: &mut Connection) -> Result<()> {
        allowed(self.follow_groups(connection).await)?;
        if !self.mail.lock().await.retries.is_empty() {
            self.handle_mail(&connection.client).await?;
        }
        Ok(())
    }

    async fn follow_groups(&self, connection: &mut Connection) -> Result<()> {
        if let Some(updates) = &self.updates {
            updates.follow(&connection.client).await?;
            if let Some(history) = &*self.history.locked() {
                updates.save(history);
            }
            return Ok(());
        }
        let groups: Vec<SpaceAddress> = connection
            .client
            .chats()
            .list_subscriptions()
            .await?
            .into_iter()
            .map(|s| s.chat)
            .filter(|c| !c.is_private())
            .collect();
        // the streams of the other groups go on, so nothing in them is missed
        let followed = &connection.groups;
        let joined: Vec<SpaceAddress> = groups
            .iter()
            .filter(|g| !followed.contains(g))
            .cloned()
            .collect();
        let left: Vec<&SpaceAddress> = followed.iter().filter(|g| !groups.contains(g)).collect();
        if connection.client.transport_type().is_streaming() {
            if !joined.is_empty() {
                let chats = connection.client.chats();
                connection
                    .live
                    .push(chats.subscribe_live(&joined, false).await?);
            }
        } else {
            for chat in &joined {
                connection.stream.stream().follow(&chat.to_string(), None);
            }
            for chat in left {
                connection.stream.stream().unfollow(&chat.to_string());
            }
        }
        connection.groups = groups;
        Ok(())
    }

    async fn on_event(&self, client: &SocialboxClient, event: Event) -> Result<()> {
        if event.kind != EventType::BotsPress
            || !self.seen.locked().insert(format!("press:{}", event.id), ())
        {
            return Ok(());
        }
        let Some(press) = event
            .data
            .and_then(|d| crate::encoding::from_value::<ButtonPress>(d).ok())
            .filter(|p| p.is_well_formed())
        else {
            return Ok(());
        };
        let Some(presser) = press
            .presser
            .clone()
            .filter(|p| Some(p) != client.address())
        else {
            return Ok(());
        };
        if !is_read_by(client, &press, &presser).await {
            return Ok(());
        }
        if let Some(updates) = &self.updates {
            let key = format!("press:{}", event.id);
            return updates
                .deliver(BotUpdate::press(key, event.created, press))
                .await;
        }
        let press = BotPress {
            client: client.clone(),
            presser,
            press,
            time: event.created,
        };
        self.handler.on_press(press).await
    }

    async fn on_page(&self, client: &SocialboxClient, page: UpdatePage) -> Result<()> {
        if page.stream == stream::INBOX {
            self.handle_mail(client).await
        } else if page.stream == stream::DIRECT {
            self.handle_direct(client).await
        } else if page.stream.starts_with('#') {
            for item in page.items {
                if let Ok(changes) = crate::encoding::from_value::<ChatChanges>(item) {
                    let live = ChatLive {
                        chat: page.stream.clone(),
                        cursor: page.cursor,
                        messages: changes.messages,
                        records: vec![],
                        envelopes: vec![],
                    };
                    self.on_live(client, live).await?;
                }
            }
            Ok(())
        } else {
            Ok(())
        }
    }

    async fn handle_mail(&self, client: &SocialboxClient) -> Result<()> {
        let me = client.require_address()?.clone();
        let mut mail = self.mail.lock().await;
        let mut arrived = std::mem::take(&mut mail.retries);
        match client.inbox().sync().await {
            Ok(new) => arrived.extend(new),
            Err(e) => {
                mail.retries = arrived;
                return Err(e);
            }
        }
        let mut hold = i64::MAX;
        for mut entry in arrived {
            let key = format!("mail:{}", entry.item.delivery_uuid);
            let before = entry.item.modseq - 1;
            if self
                .updates
                .as_ref()
                .is_some_and(|u| before < u.mail_position())
            {
                continue;
            }
            if mail.checks.contains_key(&key) {
                entry = client.inbox().recheck(&entry).await?;
            }
            if entry.verification.status == VerificationStatus::Unavailable {
                let checks = mail.checks.entry(key.clone()).or_default();
                *checks += 1;
                if *checks < MAX_MAIL_CHECKS {
                    mail.retries.push(entry);
                    hold = hold.min(before);
                    continue;
                }
            }
            mail.checks.remove(&key);
            if !entry.verification.is_verified()
                || entry.summary.as_ref().is_none_or(|s| s.from == me)
                || !self.seen.locked().insert(key.clone(), ())
            {
                continue;
            }
            let handled = match client.inbox().open(&entry).await {
                Ok(message) => Box::pin(self.dispatch_mail(client, message)).await,
                Err(e) => Err(e),
            };
            let Err(e) = handled else {
                mail.failures.remove(&key);
                continue;
            };
            tracing::warn!("the bot could not handle a message: {e}");
            let failures = mail.failures.entry(key.clone()).or_default();
            *failures += 1;
            if *failures < MAX_MAIL_ATTEMPTS {
                self.seen.locked().remove(&key);
                mail.retries.push(entry);
                hold = hold.min(before);
            } else {
                mail.failures.remove(&key);
            }
        }
        let position = client.inbox().cursor().await.min(hold);
        if let Some(updates) = &self.updates {
            updates.set_mail(position);
        }
        client.inbox().ack(position).await
    }

    /// Accepts an invitation to administer a public chat or board that its host notified the bot of, if the handler takes
    /// it. The space's signed log says whether the invitation stands, so an old notification joins nothing.
    async fn answer_space(&self, client: &SocialboxClient, message: &OpenedMessage) -> Result<()> {
        let Ok(content) = message.message.content_as::<NotificationContent>() else {
            return Ok(());
        };
        let Some(space) = invited_space(&content, &message.message.from) else {
            return Ok(());
        };
        let part = match part_in(client, space).await {
            // withdrawn since, or a kind of space the bot has no feature for
            Err(e)
                if e.is(StandardError::Forbidden)
                    || e.is(StandardError::NotFound)
                    || e.is(StandardError::BotRefused) =>
            {
                return Ok(());
            }
            part => part?,
        };
        if !part.invited || !self.handler.accept_space(space) {
            return Ok(());
        }
        match space.kind() {
            SpaceType::Chat => client.chats().join(space).await.map(|_| ())?,
            SpaceType::Board => client.boards().join(space).await.map(|_| ())?,
        }
        self.joined.notify_one();
        Ok(())
    }

    async fn dispatch_mail(&self, client: &SocialboxClient, message: OpenedMessage) -> Result<()> {
        if message.message.kind == InboxMessageType::Notification {
            self.answer_space(client, &message).await?;
        }
        match message.message.kind {
            InboxMessageType::ChatInvite => {
                if client.chats().invitation_status(&message).await?.is_open()
                    && self.handler.accept_invitation(&message)
                {
                    Box::pin(client.chats().answer(&message, true)).await?;
                }
                Ok(())
            }
            InboxMessageType::Response => {
                let response: Option<NotificationResponse> = message.message.content_as().ok();
                let Some(name) = response.as_ref().map(|r| r.message_uuid.to_string()) else {
                    return Ok(());
                };
                if !was_sent_to(client, &name, &message.message.from).await? {
                    return Ok(());
                }
                if let Some(updates) = &self.updates {
                    let key = format!("response:{name}:{}", message.message.from);
                    return updates
                        .deliver(BotUpdate::mail(key, message.message, response))
                        .await;
                }
                if !client.sync().delete(SENT, &name).await? {
                    return Ok(());
                }
                self.handler
                    .on_response(BotResponse {
                        client: client.clone(),
                        message,
                        response,
                    })
                    .await
            }
            kind if self.updates.is_some() => {
                let Some(updates) = &self.updates else {
                    return Ok(());
                };
                if !matches!(
                    kind.category(),
                    InboxCategory::Message
                        | InboxCategory::Share
                        | InboxCategory::Notification
                        | InboxCategory::Invitation
                ) {
                    return Ok(());
                }
                let received = &message.message;
                if let Some(history) = &*self.history.locked() {
                    let name = received.message_uuid.to_string();
                    history.keep(RECEIVED, &name, received.time, received)?;
                }
                let text = message.mail.as_ref().and_then(|m| m.text.as_deref());
                let command = super::updates::command_of(client.require_address()?, text);
                let key = format!("mail:{}", message.entry.item.delivery_uuid);
                let update = BotUpdate::mail(key, message.message, None);
                updates.deliver(BotUpdate { command, ..update }).await
            }
            InboxMessageType::Mail if message.mail.is_some() => {
                let mail = BotMail {
                    client: client.clone(),
                    message,
                };
                let me = client.require_address()?;
                if let Some((name, arguments)) = BotCommandCall::parse(me, mail.text()) {
                    let sender = mail.sender().clone();
                    let call = BotCommandCall {
                        client: client.clone(),
                        name,
                        arguments,
                        sender,
                        replier: Replier::Mail(Box::new(mail.message)),
                    };
                    return self.handler.on_command(call).await;
                }
                if BotCommandCall::is_for_another_bot(me, mail.text()) {
                    return Ok(());
                }
                self.handler.on_mail(mail).await
            }
            _ => Ok(()),
        }
    }

    async fn handle_direct(&self, client: &SocialboxClient) -> Result<()> {
        let me = client.require_address()?.clone();
        let mut by_chat: Vec<(Uuid, HashSet<Uuid>)> = Vec::new();
        let applied = client.chats().sync_direct().await?;
        if let Some(updates) = &self.updates {
            return updates.direct(client, &applied).await;
        }
        for message in applied {
            let Some(chat_uuid) = parse_direct_chat(&message.chat).filter(|_| message.author != me)
            else {
                continue;
            };
            match by_chat.iter_mut().find(|(c, _)| *c == chat_uuid) {
                Some((_, fresh)) => {
                    fresh.insert(message.message_uuid);
                }
                None => by_chat.push((chat_uuid, [message.message_uuid].into())),
            }
        }
        for (chat_uuid, fresh) in by_chat {
            let Some(view) = client.chats().direct(&chat_uuid).await? else {
                continue;
            };
            for shown in view.messages {
                let Some(message) = shown.message.clone() else {
                    continue;
                };
                let id = message.message_uuid;
                if fresh.contains(&id)
                    && !shown.deleted
                    && shown.content.is_some()
                    && shown.author == Some(AuthorStatus::Verified)
                    && self.seen.locked().insert(format!("direct:{id}"), ())
                {
                    let message = BotMessage {
                        client: client.clone(),
                        direct: Some(view.chat.clone()),
                        group: None,
                        message,
                        view: shown,
                    };
                    self.dispatch_message(client, message).await?;
                }
            }
        }
        Ok(())
    }

    async fn on_live(&self, client: &SocialboxClient, live: ChatLive) -> Result<()> {
        if !live.chat.starts_with('#') {
            return self.handle_direct(client).await;
        }
        let chat = SpaceAddress::parse(&live.chat)?;
        let me = client.require_address()?.clone();
        for view in live.messages {
            let Some(message) = view
                .message
                .clone()
                .filter(|m| m.author != me && view.content.is_some() && !view.deleted)
                .filter(|_| view.author == Some(AuthorStatus::Verified))
            else {
                continue;
            };
            if !self
                .seen
                .locked()
                .insert(format!("chat:{}", message.message_uuid), ())
            {
                continue;
            }
            self.dispatch_message(
                client,
                BotMessage {
                    client: client.clone(),
                    direct: None,
                    group: Some(chat.clone()),
                    message,
                    view,
                },
            )
            .await?;
        }
        Ok(())
    }

    async fn dispatch_message(&self, client: &SocialboxClient, message: BotMessage) -> Result<()> {
        let me = client.require_address()?;
        if let Some((name, arguments)) = BotCommandCall::parse(me, message.text()) {
            let sender = message.sender().clone();
            let call = BotCommandCall {
                client: client.clone(),
                name,
                arguments,
                sender,
                replier: Replier::Chat(Box::new(message)),
            };
            return self.handler.on_command(call).await;
        }
        if BotCommandCall::is_for_another_bot(me, message.text()) {
            return Ok(());
        }
        if message.direct.is_some() {
            self.handler.on_direct_message(message).await
        } else {
            self.handler.on_chat_message(message).await
        }
    }
}
