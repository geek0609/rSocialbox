//! Everything that happens to a bot, handed to one handler in place of a [`BotHandler`](super::BotHandler)'s methods.

use super::{BotCommandCall, Recent};
use crate::BoxFuture;
use crate::client::history::LocalHistory;
use crate::client::spaces::SpaceMethods;
use crate::client::{SocialboxClient, StreamUpdate, UpdateStream};
use crate::error::{Error, Result};
use crate::locks::Lock;
use crate::objects::{
    AuthorStatus, BoardItemView, ButtonPress, ChatMessage, ChatMessageType, ChatMessageView,
    ChatServiceMessage, Message, NotificationResponse, PeerAddress, SpaceAddress, UpdateCursor,
    parse_direct_chat,
};
use crate::protocol::{constant, now_ms};
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, mpsc};
use uuid::Uuid;

const STATE: &str = "bot-updates";
/// Local clocks and signed times differ a little, so what was handled last is looked at again this far back.
const OVERLAP_MS: i64 = 5 * 60_000;
/// How long a page waits for an author whose server does not answer.
const MAX_HOLD_MS: i64 = 10 * 60_000;
const MAX_RESTORED: usize = 10_000;
const MAX_RETRY_DELAY: Duration = Duration::from_secs(30);

/// One thing that happened to a bot. It comes at least once, always under the same `key`.
#[skip_serializing_none]
#[derive(Debug, Clone, Default, Serialize)]
pub struct BotUpdate {
    /// What happened: the type of the message for mail, otherwise one of the constants.
    #[serde(rename = "type")]
    pub kind: String,
    /// Names the update, to tell a repeated one.
    pub key: String,
    /// When it happened, in milliseconds since the Unix epoch.
    pub time: i64,
    /// Who did it, `None` when nobody can tell.
    pub from: Option<PeerAddress>,
    /// The group.
    pub chat: Option<SpaceAddress>,
    /// The direct chat.
    pub chat_uuid: Option<Uuid>,
    /// The board.
    pub board: Option<SpaceAddress>,
    /// The mail, or the notification or share.
    pub mail: Option<Message>,
    /// The answer to a notification of the bot.
    pub response: Option<NotificationResponse>,
    /// The chat message as it is now.
    pub message: Option<ChatMessageView>,
    /// The change of a group.
    pub service: Option<ChatServiceMessage>,
    /// The board item as it is now.
    pub item: Option<BoardItemView>,
    /// The pressed button.
    pub press: Option<ButtonPress>,
    /// The command the text is.
    pub command: Option<BotUpdateCommand>,
}

/// A command for the bot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BotUpdateCommand {
    /// Name, lower-cased, without the slash.
    pub name: String,
    /// What follows the name.
    pub arguments: String,
}

impl BotUpdate {
    /// A message in a group.
    pub const CHAT_MESSAGE: &'static str = "chats.message";
    /// An edited group message.
    pub const CHAT_EDITED: &'static str = "chats.edited";
    /// A deleted or removed group message.
    pub const CHAT_DELETED: &'static str = "chats.deleted";
    /// Changed reactions of a group message.
    pub const CHAT_REACTION: &'static str = "chats.reaction";
    /// A change of a group, such as someone joining.
    pub const CHAT_SERVICE: &'static str = "chats.service";
    /// A direct message.
    pub const DIRECT_MESSAGE: &'static str = "chats.direct_message";
    /// An edited direct message.
    pub const DIRECT_EDITED: &'static str = "chats.direct_edited";
    /// A deleted direct message.
    pub const DIRECT_DELETED: &'static str = "chats.direct_deleted";
    /// A reaction to a direct message.
    pub const DIRECT_REACTION: &'static str = "chats.direct_reaction";
    /// The peer read a direct chat.
    pub const DIRECT_READ: &'static str = "chats.direct_read";
    /// A post or comment on a board.
    pub const BOARD_ITEM: &'static str = "boards.item";
    /// An edited post or comment.
    pub const BOARD_EDITED: &'static str = "boards.edited";
    /// A deleted or removed post or comment.
    pub const BOARD_DELETED: &'static str = "boards.deleted";
    /// A pressed button.
    pub const PRESS: &'static str = "bots.press";

    fn new(kind: &str, key: String, time: i64, from: Option<PeerAddress>) -> Self {
        Self {
            kind: kind.into(),
            key,
            time,
            from,
            ..Self::default()
        }
    }

    pub(super) fn mail(key: String, mail: Message, response: Option<NotificationResponse>) -> Self {
        Self {
            response,
            ..Self::new(mail.kind.name(), key, mail.time, Some(mail.from.clone()))
        }
        .with_mail(mail)
    }

    fn with_mail(mut self, mail: Message) -> Self {
        self.mail = Some(mail);
        self
    }

    pub(super) fn press(key: String, time: i64, press: ButtonPress) -> Self {
        let mut update = Self::new(Self::PRESS, key, time, press.presser.clone());
        update.press = Some(press);
        update
    }
}

pub(super) fn command_of(bot: &PeerAddress, text: Option<&str>) -> Option<BotUpdateCommand> {
    let (name, arguments) = BotCommandCall::parse(bot, text?)?;
    Some(BotUpdateCommand { name, arguments })
}

fn text_of(view: &ChatMessageView) -> Option<&str> {
    view.content.as_ref()?.text.as_deref()
}

/// Takes every update; a failed one is handed over again.
pub type BotUpdateHandler = Arc<dyn Fn(BotUpdate) -> BoxFuture<'static, Result<()>> + Send + Sync>;

/// Where a bot stopped, kept with its history.
#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    handled: i64,
    mail: i64,
    spaces: BTreeMap<String, Position>,
}

/// How far a group or board was read: its stream's cursor, its newest message (a board's by time) and when it was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Position {
    cursor: i64,
    newest: i64,
    time: i64,
}

/// What an update already told of a message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Known {
    edit: Option<Uuid>,
    gone: bool,
    reactions: BTreeMap<String, i64>,
}

struct Follower {
    client: SocialboxClient,
    /// The groups and boards to follow; the follower stops when this is dropped.
    names: mpsc::UnboundedSender<BTreeSet<String>>,
}

pub(super) struct BotUpdates {
    bot: PeerAddress,
    handler: BotUpdateHandler,
    seen: Mutex<Recent<()>>,
    known: Mutex<Recent<Known>>,
    spaces: Mutex<BTreeMap<String, Position>>,
    held: Mutex<HashMap<String, i64>>,
    reading: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    followers: Mutex<HashMap<String, Follower>>,
    /// Updates not handed over yet. One that never is keeps counting, so its time is never saved as handled.
    delivering: AtomicUsize,
    handled: Mutex<i64>,
    mail: Mutex<i64>,
    closed: AtomicBool,
    closing: Notify,
    loaded: AtomicBool,
}

impl BotUpdates {
    pub(super) fn new(bot: PeerAddress, handler: BotUpdateHandler) -> Self {
        Self {
            bot,
            handler,
            seen: Mutex::default(),
            known: Mutex::default(),
            spaces: Mutex::default(),
            held: Mutex::default(),
            reading: Mutex::default(),
            followers: Mutex::default(),
            delivering: AtomicUsize::new(0),
            handled: Mutex::new(now_ms()),
            mail: Mutex::default(),
            closed: AtomicBool::new(false),
            closing: Notify::new(),
            loaded: AtomicBool::new(false),
        }
    }

    /// Hands an update over, again until the handler takes it.
    pub(super) async fn deliver(&self, update: BotUpdate) -> Result<()> {
        if self.seen.locked().contains(&update.key) {
            return Ok(());
        }
        self.delivering.fetch_add(1, Ordering::SeqCst);
        let mut delay = Duration::from_millis(500);
        while !self.closed.load(Ordering::SeqCst) {
            match (self.handler)(update.clone()).await {
                Ok(()) => {
                    self.seen.locked().insert(update.key, ());
                    self.delivering.fetch_sub(1, Ordering::SeqCst);
                    return Ok(());
                }
                Err(e) => tracing::warn!(
                    "the bot could not hand over an update, which is tried again: {e}"
                ),
            }
            let _ = tokio::time::timeout(delay, self.closing.notified()).await;
            delay = (delay * 2).min(MAX_RETRY_DELAY);
        }
        Err(Error::Closed)
    }

    /// Goes on where the bot stopped.
    pub(super) async fn restore(
        &self,
        client: &SocialboxClient,
        history: &LocalHistory,
    ) -> Result<()> {
        if !self.loaded.swap(true, Ordering::SeqCst)
            && let Some(state) = history.load_state::<State>(STATE)?
        {
            *self.handled.locked() = state.handled;
            *self.mail.locked() = state.mail;
            *self.spaces.locked() = state.spaces;
        }
        let since = *self.handled.locked() - OVERLAP_MS;
        let received = client.chats().restore_kept(MAX_RESTORED, since).await?;
        self.direct(client, &received).await
    }

    pub(super) fn save(&self, history: &LocalHistory) {
        if self.delivering.load(Ordering::SeqCst) == 0 {
            *self.handled.locked() = now_ms();
        }
        let state = State {
            handled: *self.handled.locked(),
            mail: self.mail_position(),
            spaces: self.spaces.locked().clone(),
        };
        if let Err(e) = history.save_state(STATE, &state) {
            tracing::warn!("the bot's positions could not be saved: {e}");
        }
    }

    pub(super) fn mail_position(&self) -> i64 {
        *self.mail.locked()
    }

    pub(super) fn set_mail(&self, position: i64) {
        let mut mail = self.mail.locked();
        *mail = (*mail).max(position);
    }

    pub(super) async fn direct(
        &self,
        client: &SocialboxClient,
        applied: &[ChatMessage],
    ) -> Result<()> {
        for event in applied {
            let kind = match event.kind {
                ChatMessageType::Message => BotUpdate::DIRECT_MESSAGE,
                ChatMessageType::Edit => BotUpdate::DIRECT_EDITED,
                ChatMessageType::Delete => BotUpdate::DIRECT_DELETED,
                ChatMessageType::Reaction => BotUpdate::DIRECT_REACTION,
                ChatMessageType::Read => BotUpdate::DIRECT_READ,
                _ => continue,
            };
            let Some(chat) = parse_direct_chat(&event.chat).filter(|_| event.author != self.bot)
            else {
                continue;
            };
            let subject = event.target_uuid.unwrap_or(event.message_uuid);
            let shown = client.chats().direct(&chat).await?;
            let Some(view) = shown
                .into_iter()
                .flat_map(|d| d.messages)
                .find(|m| m.message_uuid() == Some(subject))
            else {
                continue;
            };
            let message = kind == BotUpdate::DIRECT_MESSAGE;
            if message && view.deleted {
                continue;
            }
            let key = format!("direct:{chat}:{}", event.message_uuid);
            self.deliver(BotUpdate {
                chat_uuid: Some(chat),
                command: message
                    .then(|| command_of(&self.bot, text_of(&view)))
                    .flatten(),
                message: Some(view),
                ..BotUpdate::new(kind, key, event.time, Some(event.author.clone()))
            })
            .await?;
        }
        Ok(())
    }

    /// Follows the public groups and boards the bot subscribed to, each at its own server.
    pub(super) async fn follow(self: &Arc<Self>, client: &SocialboxClient) -> Result<()> {
        let chats = client.chats().list_subscriptions().await?;
        let boards = client.boards().list_subscriptions().await?;
        let mut by_domain: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for space in chats
            .into_iter()
            .map(|s| s.chat)
            .chain(boards.into_iter().map(|s| s.board))
            .filter(|s| !s.is_private())
        {
            by_domain
                .entry(space.domain().to_owned())
                .or_default()
                .insert(space.to_string());
        }
        self.spaces
            .locked()
            .retain(|name, _| by_domain.values().any(|names| names.contains(name)));
        self.followers
            .locked()
            .retain(|domain, _| by_domain.contains_key(domain));
        for (domain, names) in by_domain {
            let origin = match client.for_domain(&domain).await {
                Ok(origin) => origin,
                Err(e) => {
                    tracing::warn!(
                        "the bot could not follow its chats and boards on {domain}, which is tried again: {e}"
                    );
                    continue;
                }
            };
            let mut followers = self.followers.locked();
            let same = followers
                .get(&domain)
                .is_some_and(|f| Arc::ptr_eq(&f.client.inner, &origin.inner));
            if !same {
                let (sender, receiver) = mpsc::unbounded_channel();
                tokio::spawn(self.clone().run(client.clone(), origin.clone(), receiver));
                followers.insert(
                    domain.clone(),
                    Follower {
                        client: origin,
                        names: sender,
                    },
                );
            }
            let _ = followers[&domain].names.send(names);
        }
        Ok(())
    }

    async fn run(
        self: Arc<Self>,
        client: SocialboxClient,
        origin: SocialboxClient,
        mut names: mpsc::UnboundedReceiver<BTreeSet<String>>,
    ) {
        let mut stream = UpdateStream::start(&origin, vec![]);
        let mut followed = BTreeSet::new();
        loop {
            tokio::select! {
                next = names.recv() => {
                    let Some(next) = next else { return };
                    followed.difference(&next).for_each(|gone: &String| stream.unfollow(gone));
                    for name in &next {
                        stream.follow(name, None);
                        self.read(&client, name).await;
                    }
                    followed = next;
                }
                update = stream.next() => match update {
                    Some(StreamUpdate::Page(page)) => self.read(&client, &page.stream).await,
                    Some(StreamUpdate::Reset(name)) => self.read(&client, &name).await,
                    Some(StreamUpdate::Event(_)) => {}
                    None => return,
                },
            }
        }
    }

    async fn read(&self, client: &SocialboxClient, name: &str) {
        let lock = self
            .reading
            .locked()
            .entry(name.to_owned())
            .or_default()
            .clone();
        let _reading = lock.lock().await;
        let read = match SpaceAddress::parse(name) {
            Ok(chat) if name.starts_with('#') => self.read_chat(client, &chat).await,
            Ok(board) => self.read_board(client, &board).await,
            Err(e) => Err(e),
        };
        if let Err(e) = read
            && !self.closed.load(Ordering::SeqCst)
        {
            tracing::warn!("the bot could not read {name}, which is tried again: {e}");
        }
    }

    fn position(&self, space: &SpaceAddress) -> Option<Position> {
        self.spaces.locked().get(&space.to_string()).copied()
    }

    fn set_position(&self, space: &SpaceAddress, position: Position) {
        self.spaces.locked().insert(space.to_string(), position);
    }

    async fn read_chat(&self, client: &SocialboxClient, chat: &SpaceAddress) -> Result<()> {
        let Some(mut position) = self.position(chat) else {
            // a group is followed from now on, not from its start
            let cursor = current(client, chat).await?;
            let last = client.chats().list_history(chat, None, 1).await?;
            let newest = last.iter().map(|v| v.seq).max().unwrap_or(0);
            self.set_position(
                chat,
                Position {
                    cursor,
                    newest,
                    time: now_ms(),
                },
            );
            return Ok(());
        };
        loop {
            let now = now_ms();
            let changes = client
                .chats()
                .list_changes(chat, position.cursor, constant::MAX_PAGE)
                .await?;
            let mut newest = position.newest;
            for view in &changes.messages {
                newest = newest.max(view.seq);
                self.chat_change(client, chat, view, position).await?;
            }
            let unavailable = changes
                .messages
                .iter()
                .any(|v| v.author == Some(AuthorStatus::Unavailable));
            if self.is_held(chat, unavailable, now) {
                return Ok(());
            }
            let more = changes.more && changes.cursor > position.cursor;
            position = Position {
                cursor: position.cursor.max(changes.cursor),
                newest,
                time: now,
            };
            self.set_position(chat, position);
            if !more {
                return Ok(());
            }
        }
    }

    /// Whether a page is read again later, because an author's server does not answer.
    fn is_held(&self, space: &SpaceAddress, unavailable: bool, now: i64) -> bool {
        let mut held = self.held.locked();
        if unavailable && now - *held.entry(space.to_string()).or_insert(now) < MAX_HOLD_MS {
            return true;
        }
        held.remove(&space.to_string());
        false
    }

    async fn chat_change(
        &self,
        client: &SocialboxClient,
        chat: &SpaceAddress,
        view: &ChatMessageView,
        position: Position,
    ) -> Result<()> {
        if !view.author.is_some_and(AuthorStatus::is_proven) {
            return Ok(());
        }
        let fresh = view.seq > position.newest;
        if view.is_service() {
            if !fresh {
                return Ok(());
            }
            let says = client
                .chats()
                .read_service_messages(chat, std::slice::from_ref(view))
                .await?
                .remove(&view.seq)
                .unwrap_or_default();
            for (i, service) in says.into_iter().enumerate() {
                let key = format!("service:{chat}:{}:{i}", view.seq);
                let from = service.actor.clone();
                self.deliver(BotUpdate {
                    chat: Some(chat.clone()),
                    service: Some(service.clone()),
                    ..BotUpdate::new(BotUpdate::CHAT_SERVICE, key, service.time, from)
                })
                .await?;
            }
            return Ok(());
        }
        let Some(message) = &view.message else {
            return Ok(());
        };
        let key = format!("chat:{}", message.message_uuid);
        let now = Known {
            edit: view.edit.as_ref().map(|e| e.message_uuid),
            gone: view.deleted || view.removed,
            reactions: view.reactions.clone(),
        };
        let before = self.known.locked().get(&key).cloned();
        let shown = Shown {
            own: message.author == self.bot,
            fresh: fresh && view.content.is_some(),
            edited: view.edit.as_ref().map(|e| e.time),
            since: position.time,
        };
        let changes = if fresh && before.is_none() {
            // the group's own new message is told as it is, whatever happened to it already
            shown.arrived(&now).into_iter().collect()
        } else {
            shown.changes(before.as_ref(), &now)
        };
        for change in changes {
            let author = Some(message.author.clone());
            let update = match change {
                Change::Arrived => BotUpdate {
                    command: command_of(&self.bot, text_of(view)),
                    ..BotUpdate::new(BotUpdate::CHAT_MESSAGE, key.clone(), message.time, author)
                },
                Change::Gone => BotUpdate::new(
                    BotUpdate::CHAT_DELETED,
                    format!("{key}:deleted"),
                    now_ms(),
                    None,
                ),
                Change::Edited(edit, time) => BotUpdate::new(
                    BotUpdate::CHAT_EDITED,
                    format!("{key}:{edit}"),
                    time,
                    author,
                ),
                Change::Reactions => {
                    let key = format!("{key}:reactions:{}", view.modseq);
                    BotUpdate::new(BotUpdate::CHAT_REACTION, key, now_ms(), None)
                }
            };
            self.deliver(BotUpdate {
                chat: Some(chat.clone()),
                message: Some(view.clone()),
                ..update
            })
            .await?;
        }
        self.known.locked().insert(key, now);
        Ok(())
    }

    async fn read_board(&self, client: &SocialboxClient, board: &SpaceAddress) -> Result<()> {
        let Some(mut position) = self.position(board) else {
            let cursor = current(client, board).await?;
            let now = now_ms();
            self.set_position(
                board,
                Position {
                    cursor,
                    newest: now,
                    time: now,
                },
            );
            return Ok(());
        };
        loop {
            let now = now_ms();
            let changes = client.boards().list_changes(board, position.cursor).await?;
            let mut newest = position.newest;
            for view in &changes.items {
                newest = newest.max(view.item.time.min(now));
                self.board_change(board, view, position).await?;
            }
            let unavailable = changes
                .items
                .iter()
                .any(|v| v.author == Some(AuthorStatus::Unavailable));
            if self.is_held(board, unavailable, now) {
                return Ok(());
            }
            let more = changes.more && changes.cursor > position.cursor;
            position = Position {
                cursor: position.cursor.max(changes.cursor),
                newest,
                time: now,
            };
            self.set_position(board, position);
            if !more {
                return Ok(());
            }
        }
    }

    async fn board_change(
        &self,
        board: &SpaceAddress,
        view: &BoardItemView,
        position: Position,
    ) -> Result<()> {
        if !view.author.is_some_and(AuthorStatus::is_proven) {
            return Ok(());
        }
        let key = format!("board:{}", view.item.item_uuid);
        let now = Known {
            edit: view.edit.as_ref().map(|e| e.item_uuid),
            gone: view.deleted || view.removed,
            reactions: BTreeMap::new(),
        };
        let before = self.known.locked().get(&key).cloned();
        let shown = Shown {
            own: view.item.author == self.bot,
            fresh: view.item.time > position.newest - OVERLAP_MS && view.content.is_some(),
            edited: view.edit.as_ref().map(|e| e.time),
            since: position.time,
        };
        // items carry no position, so an old one that nothing is known of counts as changed
        let arrived = before.is_none().then(|| shown.arrived(&now)).flatten();
        let change = arrived.or_else(|| shown.changes(before.as_ref(), &now).into_iter().next());
        if let Some(change) = change {
            let author = Some(view.item.author.clone());
            let update = match change {
                Change::Edited(edit, time) => BotUpdate::new(
                    BotUpdate::BOARD_EDITED,
                    format!("{key}:{edit}"),
                    time,
                    author,
                ),
                Change::Gone => BotUpdate::new(
                    BotUpdate::BOARD_DELETED,
                    format!("{key}:deleted"),
                    now_ms(),
                    None,
                ),
                Change::Arrived | Change::Reactions => {
                    BotUpdate::new(BotUpdate::BOARD_ITEM, key.clone(), view.item.time, author)
                }
            };
            self.deliver(BotUpdate {
                board: Some(board.clone()),
                item: Some(view.clone()),
                ..update
            })
            .await?;
        }
        self.known.locked().insert(key, now);
        Ok(())
    }

    /// Stops following; an update being handed over is still finished.
    pub(super) fn disconnect(&self) {
        self.followers.locked().clear();
    }

    /// Stops for good.
    pub(super) fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.closing.notify_waiters();
        self.disconnect();
    }
}

/// Where a space's stream stands now.
async fn current(client: &SocialboxClient, space: &SpaceAddress) -> Result<i64> {
    let origin = client.for_domain(space.domain()).await?;
    let cursor = UpdateCursor::of(&space.to_string(), None);
    let batch = origin.updates().poll(&[cursor], None, None).await?;
    batch
        .streams
        .first()
        .map(|page| page.cursor)
        .ok_or_else(|| Error::encoding("the server named no position"))
}

#[derive(Debug, PartialEq, Eq)]
enum Change {
    Arrived,
    Gone,
    Edited(Uuid, i64),
    Reactions,
}

/// What decides which updates a message or item makes.
struct Shown {
    own: bool,
    /// It is new and has content.
    fresh: bool,
    /// When its newest edit was signed.
    edited: Option<i64>,
    /// When the space was read last.
    since: i64,
}

impl Shown {
    fn arrived(&self, now: &Known) -> Option<Change> {
        (!self.own && self.fresh && !now.gone).then_some(Change::Arrived)
    }

    /// What changed about something that is not new; the bot's own content tells only its reactions.
    fn changes(&self, before: Option<&Known>, now: &Known) -> Vec<Change> {
        if now.gone {
            let told = before.is_some_and(|b| b.gone);
            return if self.own || told {
                vec![]
            } else {
                vec![Change::Gone]
            };
        }
        let mut changes = vec![];
        if let (false, Some(edit), Some(time)) = (self.own, now.edit, self.edited)
            && before.map_or(time > self.since - OVERLAP_MS, |b| b.edit != Some(edit))
        {
            changes.push(Change::Edited(edit, time));
        }
        if before.map_or(!now.reactions.is_empty(), |b| b.reactions != now.reactions) {
            changes.push(Change::Reactions);
        }
        changes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn updates(handler: BotUpdateHandler) -> BotUpdates {
        BotUpdates::new(PeerAddress::parse("newsbot@coffee.com").unwrap(), handler)
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_update_is_handed_over_again_and_a_handled_one_never() {
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = calls.clone();
        let updates = updates(Arc::new(move |_| {
            let call = counted.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move { if call < 2 { Err(Error::Closed) } else { Ok(()) } })
        }));
        let update = BotUpdate::new(BotUpdate::CHAT_MESSAGE, "chat:1".into(), 1, None);
        updates.deliver(update.clone()).await.unwrap();
        updates.deliver(update).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(updates.delivering.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn an_update_cut_off_by_closing_is_never_counted_as_handled() {
        let updates = updates(Arc::new(|_| Box::pin(async { Err(Error::Closed) })));
        let update = BotUpdate::new(BotUpdate::CHAT_MESSAGE, "chat:1".into(), 1, None);
        let (delivered, ()) = tokio::join!(updates.deliver(update), async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            updates.close();
        });
        assert!(delivered.is_err());
        assert_eq!(updates.delivering.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn changes_are_told_once() {
        let edit = Uuid::from_u128(7);
        let shown = |own| Shown {
            own,
            fresh: true,
            edited: Some(10),
            since: 10,
        };
        let plain = Known::default();
        let edited = Known {
            edit: Some(edit),
            ..Known::default()
        };
        let gone = Known {
            gone: true,
            ..Known::default()
        };
        let liked = Known {
            reactions: [("👍".to_owned(), 1)].into(),
            ..Known::default()
        };
        assert_eq!(shown(false).arrived(&plain), Some(Change::Arrived));
        assert_eq!(shown(true).arrived(&plain), None);
        assert_eq!(shown(false).arrived(&gone), None);
        assert_eq!(
            shown(false).changes(Some(&plain), &edited),
            [Change::Edited(edit, 10)]
        );
        assert_eq!(shown(false).changes(Some(&edited), &edited), []);
        assert_eq!(shown(false).changes(Some(&plain), &gone), [Change::Gone]);
        assert_eq!(shown(false).changes(Some(&gone), &gone), []);
        assert_eq!(shown(true).changes(Some(&plain), &gone), []);
        assert_eq!(
            shown(true).changes(Some(&plain), &liked),
            [Change::Reactions]
        );
        let old = Shown {
            since: 11 + OVERLAP_MS,
            ..shown(false)
        };
        assert_eq!(
            old.changes(None, &edited),
            [],
            "edited long before the bot looked"
        );
    }
}
