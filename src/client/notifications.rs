//! Notifications: verified notification mail, stacked by sender and thread, with actions.

use super::inbox::{MailDraft, MailboxEntry, MailboxState, mail_folder, to_map};
use crate::client::inbox::VerificationStatus;
use crate::encoding::from_value;
use crate::error::{Error, Result, StandardError};
use crate::locks::Lock;
use crate::objects::{
    Address, InboxCategory, InboxItem, InboxMessageType, NotificationAction,
    NotificationActionType, NotificationContent, NotificationResponse, PeerAddress, SpaceAddress,
    SpaceType, UpdateCursor, UpdatePage, notification_category, stream,
};
use crate::protocol::{constant, method, now_ms};
use crate::{BoxFuture, SocialboxClient, params};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

const MAX_ALERTED: usize = 1_000;
const DISMISS_BATCH: usize = 256;

fn is_current(entry: &MailboxEntry) -> bool {
    let age = now_ms().saturating_sub(entry.stamp.as_ref().map_or(0, |s| s.time));
    let skew = constant::MAX_CLOCK_SKEW_MS;
    (-skew..=constant::ALERTS_LIFETIME_MS + skew).contains(&age)
}

/// A notification in the mailbox.
#[derive(Debug, Clone)]
pub struct NotificationEntry {
    /// The mailbox entry the notification came in.
    pub entry: MailboxEntry,
    /// Its content (none if it did not open or verify).
    pub content: Option<NotificationContent>,
    /// Whether it was read.
    pub read: bool,
}

impl NotificationEntry {
    /// The accounts the notification is about, newest first, as the sender gave them.
    #[must_use]
    pub fn participants(&self) -> &[PeerAddress] {
        self.content.as_ref().map_or(&[], |c| &c.participants)
    }

    /// The message's id.
    #[must_use]
    pub fn id(&self) -> String {
        self.entry
            .summary
            .as_ref()
            .and_then(|s| s.message_uuid)
            .map(|u| u.to_string())
            .unwrap_or_default()
    }

    /// The thread it belongs to.
    #[must_use]
    pub fn thread_uuid(&self) -> Option<Uuid> {
        self.entry.summary.as_ref().and_then(|s| s.thread_uuid)
    }

    /// Its sender.
    ///
    /// # Panics
    ///
    /// Panics when the entry carries no stamp; [`Notifications`] lists only stamped entries.
    #[must_use]
    pub fn sender(&self) -> &PeerAddress {
        &self
            .entry
            .stamp
            .as_ref()
            .expect("notification entries carry a stamp")
            .sender
    }

    /// When it was sent, in milliseconds since the Unix epoch.
    #[must_use]
    pub fn time(&self) -> i64 {
        self.entry.summary.as_ref().map_or(0, |s| s.time)
    }

    /// Whether its content opened and its sender verified.
    #[must_use]
    pub fn is_verified(&self) -> bool {
        self.content.is_some() && self.entry.verification.is_verified()
    }

    /// Whether a device alerted this one, rather than a server or bot sending a notification.
    #[must_use]
    pub fn is_alert(&self) -> bool {
        let summary = self.entry.summary.as_ref();
        summary.is_some_and(|s| s.kind == InboxMessageType::Alert)
    }

    /// The message an alert is about.
    fn alerted(&self) -> Option<(&SpaceAddress, Uuid)> {
        let link = self.content.as_ref()?.link.as_ref()?;
        match link.target() {
            Address::Space(chat) if chat.kind() == SpaceType::Chat => {
                Some((chat, link.item_uuid()?))
            }
            _ => None,
        }
    }
}

/// Notifications of one sender's thread, newest first.
#[derive(Debug, Clone)]
pub struct NotificationStack {
    /// The thread the stack belongs to.
    pub thread_uuid: Option<Uuid>,
    /// The account that sent the stack.
    pub sender: PeerAddress,
    /// The stack's notifications, newest first.
    pub entries: Vec<NotificationEntry>,
    /// Whether the thread is muted.
    pub muted: bool,
}

impl NotificationStack {
    /// The newest entry.
    #[must_use]
    pub fn latest(&self) -> &NotificationEntry {
        &self.entries[0]
    }

    /// How many entries are unread.
    #[must_use]
    pub fn unread(&self) -> usize {
        self.entries.iter().filter(|e| !e.read).count()
    }

    /// The stack's key: `sender/thread`.
    #[must_use]
    pub fn key(&self) -> String {
        format!(
            "{}/{}",
            self.sender,
            self.thread_uuid
                .map(|u| u.to_string())
                .unwrap_or_else(|| "null".into())
        )
    }
}

/// Runs a client command of a notification action.
pub type CommandHandler =
    Arc<dyn Fn(NotificationEntry) -> BoxFuture<'static, Result<()>> + Send + Sync>;

/// State of the notifications methods.
#[derive(Default)]
pub(crate) struct NotificationsState {
    contents: Mutex<HashMap<Uuid, NotificationContent>>,
    commands: Mutex<HashMap<String, CommandHandler>>,
    alerts: Mutex<Alerts>,
}

#[derive(Default)]
struct Alerts {
    held: HashMap<Uuid, NotificationEntry>,
    /// The deliveries and messages alerted about, newest last, so none is shown twice.
    seen: VecDeque<Uuid>,
    cursor: i64,
}

impl Alerts {
    /// Notes an id; `false` when it was noted before.
    fn note(&mut self, id: Uuid) -> bool {
        if self.seen.contains(&id) {
            return false;
        }
        if self.seen.len() >= MAX_ALERTED {
            self.seen.pop_front();
        }
        self.seen.push_back(id);
        true
    }
}

impl std::fmt::Debug for NotificationsState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NotificationsState").finish_non_exhaustive()
    }
}

/// The notifications methods of a client.
#[derive(Debug, Clone, Copy)]
pub struct Notifications<'a> {
    pub(crate) client: &'a SocialboxClient,
}

impl Notifications<'_> {
    fn state(&self) -> &NotificationsState {
        &self.client.inner.notifications
    }

    /// Syncs the mailbox and returns the stacks.
    ///
    /// # Errors
    ///
    /// Fails as [`Inbox::sync`](crate::client::Inbox::sync) does.
    pub async fn sync(&self) -> Result<Vec<NotificationStack>> {
        self.client.inbox().sync().await?;
        self.list_stacks().await
    }

    /// Notifications outside the trash, newest first.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn list_entries(&self) -> Result<Vec<NotificationEntry>> {
        let states = self.client.inbox().get_states().await?;
        let mut entries = vec![];
        for entry in self.client.inbox().list_entries().await {
            let is_notification = entry
                .summary
                .as_ref()
                .is_some_and(|s| s.kind == InboxMessageType::Notification);
            if !is_notification
                || entry.stamp.is_none()
                || entry.category() != InboxCategory::Notification
                || entry.verification.status == VerificationStatus::Invalid
            {
                continue;
            }
            let state = states
                .get(&entry.state_name())
                .cloned()
                .unwrap_or_else(MailboxState::default);
            if state.folder_uuid == Some(mail_folder::trash()) {
                continue;
            }
            let content = self.content(&entry).await;
            entries.push(NotificationEntry {
                entry,
                content,
                read: state.has_flag(mail_folder::FLAG_SEEN),
            });
        }
        entries.sort_by_key(|e| std::cmp::Reverse(e.time()));
        Ok(entries)
    }

    /// Notifications stacked by sender and thread.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn list_stacks(&self) -> Result<Vec<NotificationStack>> {
        let mut stacks: Vec<NotificationStack> = vec![];
        for entry in self.list_entries().await? {
            match stacks
                .iter_mut()
                .find(|s| &s.sender == entry.sender() && s.thread_uuid == entry.thread_uuid())
            {
                Some(stack) => stack.entries.push(entry),
                None => stacks.push(NotificationStack {
                    thread_uuid: entry.thread_uuid(),
                    sender: entry.sender().clone(),
                    entries: vec![entry],
                    muted: false,
                }),
            }
        }
        for stack in &mut stacks {
            if let Some(thread) = stack.thread_uuid {
                stack.muted = self
                    .client
                    .inbox()
                    .is_thread_muted(&thread, &stack.sender)
                    .await?;
            }
        }
        Ok(stacks)
    }

    /// Unread notifications.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn unread(&self) -> Result<usize> {
        Ok(self
            .list_entries()
            .await?
            .iter()
            .filter(|e| !e.read)
            .count())
    }

    /// Marks notifications read or unread.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written.
    pub async fn set_read(&self, entries: &[NotificationEntry], read: bool) -> Result<()> {
        if read {
            self.dismiss_alerts(entries).await?;
        }
        for entry in entries.iter().filter(|e| !e.is_alert() && e.read != read) {
            self.client
                .inbox()
                .set_flag(&entry.entry, mail_folder::FLAG_SEEN, read)
                .await?;
        }
        Ok(())
    }

    /// Deletes notifications.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or as the sync store
    /// does.
    pub async fn delete(&self, entries: &[NotificationEntry]) -> Result<()> {
        self.dismiss_alerts(entries).await?;
        let kept: Vec<MailboxEntry> = entries
            .iter()
            .filter(|e| !e.is_alert())
            .map(|e| e.entry.clone())
            .collect();
        self.client.inbox().delete_for_good(&kept).await?;
        let mut contents = self.state().contents.locked();
        for entry in entries {
            contents.remove(&entry.entry.item.item_uuid);
        }
        Ok(())
    }

    /// Mutes a notification's thread here, and with its sender when it allows unsubscribing.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written. Telling the sender fails as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn set_muted(&self, entry: &NotificationEntry, muted: bool) -> Result<()> {
        if entry.is_alert() {
            let Some((chat, _)) = entry.alerted() else {
                return Err(Error::invalid("the alert names no chat"));
            };
            return self.set_alerts_muted(chat, muted).await;
        }
        let Some(thread) = entry.thread_uuid() else {
            return Err(Error::invalid("the notification has no thread"));
        };
        self.client
            .inbox()
            .set_thread_muted(&thread, entry.sender(), muted)
            .await?;
        if !entry.content.as_ref().is_some_and(|c| c.unsubscribable) {
            return Ok(());
        }
        if entry.sender().is_host() {
            self.set_muted_with(entry.sender().domain(), &[thread], muted)
                .await?;
        } else if muted {
            self.respond_to_bot(entry, NotificationResponse::UNSUBSCRIBE)
                .await?;
        }
        Ok(())
    }

    /// `notificationsMute` on a host.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn set_muted_with(
        &self,
        domain: &str,
        thread_uuids: &[Uuid],
        muted: bool,
    ) -> Result<bool> {
        self.client
            .for_domain(domain)
            .await?
            .call_bool(
                method::NOTIFICATIONS_MUTE,
                params! {"thread_uuids" => thread_uuids, "muted" => muted},
            )
            .await
    }

    /// `notificationsListMuted` on a host.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn list_muted(&self, domain: &str, thread_uuids: &[Uuid]) -> Result<Vec<Uuid>> {
        self.client
            .for_domain(domain)
            .await?
            .call(
                method::NOTIFICATIONS_LIST_MUTED,
                params! {"thread_uuids" => thread_uuids},
            )
            .await
    }

    /// Fetches the alerts that arrived since the last call and returns the new ones.
    ///
    /// # Errors
    ///
    /// Fails when the server cannot be reached.
    pub async fn sync_alerts(&self) -> Result<Vec<NotificationEntry>> {
        let mut opened = Vec::new();
        loop {
            let after = self.state().alerts.locked().cursor;
            let from = [UpdateCursor::of(stream::ALERTS, Some(after))];
            let batch = self.client.updates().poll(&from, None, None).await?;
            let Some(page) = batch.streams.into_iter().next() else {
                break;
            };
            opened.extend(self.open_alerts(&page).await?);
            self.state().alerts.locked().cursor = page.cursor;
            if !page.more && !(page.reset && after != 0) {
                break;
            }
        }
        let alerts = self.state().alerts.locked();
        opened.retain(|a| alerts.held.contains_key(&a.entry.item.item_uuid));
        Ok(opened)
    }

    /// Opens the alerts of a page of the `alerts` stream, and returns the ones to show.
    ///
    /// # Errors
    ///
    /// Fails when the page is malformed.
    pub async fn open_alerts(&self, page: &UpdatePage) -> Result<Vec<NotificationEntry>> {
        let mut opened: Vec<NotificationEntry> = Vec::new();
        if page.stream != stream::ALERTS {
            return Ok(opened);
        }
        for value in &page.items {
            let item: InboxItem = from_value(value.clone())?;
            let (item_uuid, delivery_uuid) = (item.item_uuid, item.delivery_uuid);
            if item.deleted {
                self.state().alerts.locked().held.remove(&item_uuid);
                opened.retain(|a| a.entry.item.item_uuid != item_uuid);
                continue;
            }
            // an alert that does not check out is not shown
            let Ok(Some(alert)) = self.open_alert(item).await else {
                continue;
            };
            let Some((_, message_uuid)) = alert.alerted() else {
                continue;
            };
            let mut alerts = self.state().alerts.locked();
            let new_delivery = alerts.note(delivery_uuid);
            if alerts.note(message_uuid) && new_delivery {
                alerts.held.insert(item_uuid, alert.clone());
                opened.push(alert);
            }
        }
        Ok(opened)
    }

    async fn open_alert(&self, item: InboxItem) -> Result<Option<NotificationEntry>> {
        let Some(entry) = self.client.inbox().open_alert(item).await? else {
            return Ok(None);
        };
        let kind = entry.summary.as_ref().map(|s| s.kind);
        let verified = entry.verification.is_verified() && kind == Some(InboxMessageType::Alert);
        if !verified || !is_current(&entry) {
            return Ok(None);
        }
        let opened = self.content(&entry).await;
        self.state().contents.locked().remove(&entry.item.item_uuid);
        let Some(content) = opened else {
            return Ok(None);
        };
        let alert = NotificationEntry {
            content: Some(content),
            entry,
            read: false,
        };
        let is_alert = |c: &NotificationContent| notification_category::is_alert(&c.category);
        let Some((chat, message_uuid)) = alert
            .alerted()
            .filter(|_| alert.content.as_ref().is_some_and(is_alert))
        else {
            return Ok(None);
        };
        if alert.thread_uuid() != Some(chat.alert_thread()) {
            return Ok(None);
        }
        let mut blocked = !alert.participants().is_empty();
        for person in alert.participants() {
            blocked = blocked && self.client.contacts().is_blocked(person).await?;
        }
        let shown = !blocked
            && self.client.chats().may_alert(chat, alert.sender()).await?
            && !self.is_alerts_muted(chat).await?
            && !self.is_read(chat, &message_uuid, None).await;
        Ok(shown.then_some(alert))
    }

    async fn is_read(&self, chat: &SpaceAddress, message_uuid: &Uuid, read: Option<i64>) -> bool {
        let chats = self.client.chats();
        let position = chats.position_of(chat, message_uuid).await;
        let read = match read {
            Some(read) => Ok(read),
            None => chats.get_read(&chat.to_string()).await,
        };
        matches!((position, read), (Ok(position), Ok(read)) if position <= read)
    }

    /// The held alerts, newest first.
    #[must_use]
    pub fn list_alerts(&self) -> Vec<NotificationEntry> {
        let mut alerts = self.state().alerts.locked();
        alerts.held.retain(|_, a| is_current(&a.entry));
        let mut held: Vec<NotificationEntry> = alerts.held.values().cloned().collect();
        held.sort_by_key(|a| std::cmp::Reverse(a.time()));
        held
    }

    /// Dismisses alerts on every device of the account; other entries are passed over.
    ///
    /// # Errors
    ///
    /// Fails when the server cannot be reached.
    pub async fn dismiss_alerts(&self, entries: &[NotificationEntry]) -> Result<()> {
        let ids: Vec<Uuid> = entries
            .iter()
            .filter(|e| e.is_alert())
            .map(|e| e.entry.item.item_uuid)
            .collect();
        for batch in ids.chunks(DISMISS_BATCH) {
            self.client
                .call_bool(
                    method::INBOX_DISMISS_ALERTS,
                    params! {"item_uuids" => batch},
                )
                .await?;
            let mut alerts = self.state().alerts.locked();
            alerts.held.retain(|id, _| !batch.contains(id));
        }
        Ok(())
    }

    /// Dismisses, in the background, the alerts about a chat's messages up to a position.
    pub(crate) fn dismiss_read(&self, chat: &str, position: i64) {
        let mut held = self.list_alerts();
        held.retain(|a| a.alerted().is_some_and(|(c, _)| c.to_string() == chat));
        if held.is_empty() {
            return;
        }
        let client = self.client.clone();
        let dismissing: BoxFuture<'static, ()> = Box::pin(async move {
            let notifications = client.notifications();
            let mut read = Vec::new();
            for alert in held {
                if let Some((chat, id)) = alert.alerted()
                    && notifications.is_read(chat, &id, Some(position)).await
                {
                    read.push(alert);
                }
            }
            // they expire within a day anyway
            let _ = notifications.dismiss_alerts(&read).await;
        });
        tokio::spawn(dismissing);
    }

    /// Mutes the alerts of a group chat, or lets them through again.
    ///
    /// # Errors
    ///
    /// Fails when the sync store or the chat's server cannot be reached.
    pub async fn set_alerts_muted(&self, chat: &SpaceAddress, muted: bool) -> Result<()> {
        let thread = chat.alert_thread();
        self.client
            .inbox()
            .set_thread_muted(&thread, &PeerAddress::host(chat.domain())?, muted)
            .await?;
        if !chat.is_private() {
            self.set_muted_with(chat.domain(), &[thread], muted).await?;
        }
        Ok(())
    }

    /// Whether the alerts of a group chat are muted.
    ///
    /// # Errors
    ///
    /// Fails when the sync store cannot be read.
    pub async fn is_alerts_muted(&self, chat: &SpaceAddress) -> Result<bool> {
        self.client
            .inbox()
            .is_thread_muted(&chat.alert_thread(), &PeerAddress::host(chat.domain())?)
            .await
    }

    /// Mutes a direct conversation, or lets it through again.
    ///
    /// # Errors
    ///
    /// Fails when the sync store cannot be read or written.
    pub async fn set_direct_muted(&self, chat_uuid: &Uuid, muted: bool) -> Result<()> {
        for chat in self.client.chats().list_conversation(chat_uuid).await? {
            self.client
                .inbox()
                .set_thread_muted(&chat.chat_uuid, &chat.peer, muted)
                .await?;
        }
        Ok(())
    }

    /// Whether a direct conversation is muted.
    ///
    /// # Errors
    ///
    /// Fails when the sync store cannot be read.
    pub async fn is_direct_muted(&self, chat_uuid: &Uuid) -> Result<bool> {
        let inbox = self.client.inbox();
        for chat in self.client.chats().list_conversation(chat_uuid).await? {
            if inbox.is_thread_muted(&chat.chat_uuid, &chat.peer).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// A host's thread of a topic.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub fn thread_uuid(domain: &str, topic: &str) -> Result<Uuid> {
        Ok(NotificationContent::thread_uuid(
            &PeerAddress::host(domain)?,
            topic,
        ))
    }

    /// Registers what a client command does.
    pub fn register_command(&self, command: &str, handler: CommandHandler) {
        self.state()
            .commands
            .locked()
            .insert(command.into(), handler);
    }

    /// Takes an action of a verified notification.
    ///
    /// # Errors
    ///
    /// Fails when the notification does not verify or has no such action, or with the action's own error.
    pub async fn act(&self, entry: &NotificationEntry, action: &NotificationAction) -> Result<()> {
        if !entry.is_verified()
            || entry
                .content
                .as_ref()
                .and_then(|c| c.action(&action.id))
                .is_none()
        {
            return Err(Error::invalid("not an action of this notification"));
        }
        let answers = matches!(
            action.kind,
            NotificationActionType::Client | NotificationActionType::Respond
        );
        if answers && let Some(answered) = self.answer_of(entry).await? {
            return Err(Error::protocol(
                StandardError::Conflict,
                format!("this notification was already answered ({answered})"),
            ));
        }
        match action.kind {
            NotificationActionType::Client => {
                let command = action.command.clone().unwrap_or_default();
                let handler = self.state().commands.locked().get(&command).cloned();
                let handler =
                    handler.ok_or_else(|| Error::invalid(format!("unknown command: {command}")))?;
                handler(entry.clone()).await?;
            }
            NotificationActionType::Respond => {
                // responses are mail to the bot that asked; hosts take none
                if entry.sender().is_host() {
                    return Err(Error::invalid("hosts take no responses"));
                }
                self.respond_to_bot(entry, &action.id).await?;
            }
            _ => {}
        }
        if answers {
            self.client
                .inbox()
                .set_answer(&entry.entry, &format!("action:{}", action.id))
                .await
        } else {
            self.set_read(std::slice::from_ref(entry), true).await
        }
    }

    /// The action a notification was answered with.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn answer_of(&self, entry: &NotificationEntry) -> Result<Option<String>> {
        Ok(self
            .client
            .inbox()
            .get_answer(&entry.entry)
            .await?
            .map(|a| a.strip_prefix("action:").map_or(a.clone(), str::to_owned)))
    }

    async fn content(&self, entry: &MailboxEntry) -> Option<NotificationContent> {
        if let Some(cached) = self.state().contents.locked().get(&entry.item.item_uuid) {
            return Some(cached.clone());
        }
        if !entry.verification.is_verified() {
            return None;
        }
        let opened = self.client.inbox().open(entry).await.ok()?;
        let content: NotificationContent = opened.message.content_as().ok()?;
        let me = self.client.address()?;
        let notification = entry.category() == InboxCategory::Notification;
        if !content.is_well_formed()
            || (notification && !content.may_come_from(&entry.stamp.as_ref()?.sender, me))
            || opened.message.thread_uuid != entry.summary.as_ref()?.thread_uuid
        {
            return None;
        }
        self.state()
            .contents
            .locked()
            .insert(entry.item.item_uuid, content.clone());
        Some(content)
    }

    async fn respond_to_bot(&self, entry: &NotificationEntry, action: &str) -> Result<()> {
        let message_uuid = entry
            .entry
            .summary
            .as_ref()
            .and_then(|s| s.message_uuid)
            .ok_or_else(|| Error::invalid("the notification has no id"))?;
        let thread_uuid = entry
            .thread_uuid()
            .ok_or_else(|| Error::invalid("the notification has no thread"))?;
        let response = NotificationResponse {
            message_uuid,
            thread_uuid,
            action: action.into(),
        };
        let draft = MailDraft {
            in_reply_to: Some(message_uuid),
            thread_uuid: Some(thread_uuid),
            ..MailDraft::of(
                InboxMessageType::Response,
                vec![entry.sender().clone()],
                to_map(&response)?,
            )
        };
        self.client.inbox().send(&draft).await.map(|_| ())
    }
}
