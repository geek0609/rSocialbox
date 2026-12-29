//! A bot runtime: signs in with a bot key, follows mail, direct chats and joined groups, parses `/commands` and hands
//! everything to a [`BotHandler`]; reconnects on its own.

mod handler;
mod runtime;
mod updates;

pub use handler::{
    BotCommandCall, BotHandler, BotMail, BotMessage, BotPress, BotResponse, PeerAccess, SpaceAccess,
};
pub use runtime::{RECEIVED, SENT};
pub use updates::{BotUpdate, BotUpdateCommand, BotUpdateHandler};

use crate::BoxFuture;
use crate::client::history::HistoryStream;
use crate::client::inbox::MailDraft;
use crate::client::{ChatLiveStream, SocialboxClient};
use crate::error::{Error, Result, StandardError};
use crate::locks::Lock;
use crate::objects::{
    Alias, BoardContent, BoardItemView, BotKey, BotRequirements, ButtonPress, ChatContent,
    ChatMessage, DirectChat, GrantStatus, NotificationContent, PeerAddress, SpaceAddress,
    SpaceRole, TrustScope, notification_category,
};
use crate::resolver::ServerResolver;
use handler::part_in;
use runtime::{Recent, Runtime};
use std::collections::BTreeSet;
use std::sync::Arc;
use tokio::sync::Mutex;
use updates::BotUpdates;
use uuid::Uuid;

/// Builds a [`SocialboxBot`].
pub struct BotBuilder {
    key: BotKey,
    resolver: Option<Arc<ServerResolver>>,
    handler: Arc<dyn BotHandler>,
    history_directory: Option<std::path::PathBuf>,
    updates: Option<BotUpdateHandler>,
}

impl std::fmt::Debug for BotBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BotBuilder")
            .field("address", &self.key.address)
            .finish_non_exhaustive()
    }
}

impl BotBuilder {
    /// Keeps a local history in a directory, so a bot that was offline catches up on what it missed after a restart.
    pub fn history(mut self, directory: impl Into<std::path::PathBuf>) -> Self {
        self.history_directory = Some(directory.into());
        self
    }

    /// Resolves servers with this resolver.
    pub fn resolver(mut self, resolver: Arc<ServerResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    /// Hands everything that happens to one handler instead: mail, chats, boards and presses, each at least once and
    /// again until the handler takes it. With a [history](Self::history) this goes on after a restart where it stopped.
    /// Of the bot's [`BotHandler`] only [`accept_invitation`](BotHandler::accept_invitation) and
    /// [`accept_space`](BotHandler::accept_space) are still asked.
    pub fn on_update(
        mut self,
        handler: impl Fn(BotUpdate) -> BoxFuture<'static, Result<()>> + Send + Sync + 'static,
    ) -> Self {
        self.updates = Some(Arc::new(handler));
        self
    }

    /// Connects and starts handling.
    ///
    /// # Errors
    ///
    /// Fails when the bot cannot connect or sign in.
    pub async fn start(self) -> Result<SocialboxBot> {
        let runtime = Arc::new(Runtime {
            updates: self
                .updates
                .map(|handler| Arc::new(BotUpdates::new(self.key.address.clone(), handler))),
            mail: Mutex::default(),
            key: self.key,
            resolver: self.resolver,
            handler: self.handler,
            seen: std::sync::Mutex::default(),
            client: std::sync::Mutex::new(None),
            history_directory: self.history_directory,
            history: std::sync::Mutex::new(None),
            joined: tokio::sync::Notify::new(),
        });
        let connection = runtime.connect().await?;
        let task = tokio::spawn(runtime.clone().run(connection));
        Ok(SocialboxBot { task, runtime })
    }
}

struct Connection {
    client: SocialboxClient,
    stream: HistoryStream,
    /// One for the groups followed at the start and one for those joined on each later round.
    live: Vec<ChatLiveStream>,
    groups: Vec<SpaceAddress>,
}

/// The public space a notification of its host invites the bot to.
fn invited_space<'a>(
    content: &'a NotificationContent,
    sender: &PeerAddress,
) -> Option<&'a SpaceAddress> {
    let invites = [
        notification_category::CHAT_INVITED,
        notification_category::BOARD_INVITED,
    ];
    let space = content.link.as_ref()?.space()?;
    (invites.contains(&content.category.as_str())
        && !space.is_private()
        && sender.is_host()
        && sender.domain() == space.domain())
    .then_some(space)
}

fn allowed(result: Result<()>) -> Result<()> {
    match result {
        Err(e) if e.is(StandardError::BotRefused) => Ok(()),
        other => other,
    }
}

/// Whether the bot sent `account` the mail or notification `name`.
async fn was_sent_to(client: &SocialboxClient, name: &str, account: &PeerAddress) -> Result<bool> {
    let recipients = client.sync().get(SENT, name).await?.unwrap_or_default();
    let account = account.to_string();
    Ok(recipients
        .split(|b| *b == b'\n')
        .any(|r| r == account.as_bytes()))
}

/// Whether the presser could read the button as it is now: a guessed message or a button edited away does nothing.
async fn is_read_by(client: &SocialboxClient, press: &ButtonPress, presser: &PeerAddress) -> bool {
    let check = async {
        let (id, me) = (press.message_uuid, client.require_address()?);
        let shown = match (&press.chat_uuid, &press.space) {
            (None, None) => return was_sent_to(client, &id.to_string(), presser).await,
            (None, Some(space)) if space.starts_with('!') => {
                let board = SpaceAddress::parse(space)?;
                let items = client.boards().get_items(&board, &[id]).await?;
                items.into_iter().next().map(|view| {
                    let newest = view.edit.unwrap_or_else(|| view.item.clone());
                    (view.item.author, newest.content_sha256)
                })
            }
            (chat, space) => {
                let views = match (chat, space) {
                    (Some(chat), _) => client
                        .chats()
                        .direct(chat)
                        .await?
                        .map_or(vec![], |d| d.messages),
                    (None, space) => {
                        let chat = SpaceAddress::parse(space.as_deref().unwrap_or_default())?;
                        client.chats().get_messages(&chat, &[id]).await?
                    }
                };
                views
                    .into_iter()
                    .find(|v| v.message_uuid() == Some(id))
                    .and_then(|view| {
                        let message = view.message?;
                        let newest = view.edit.unwrap_or_else(|| message.clone());
                        Some((message.author, newest.content_sha256))
                    })
            }
        };
        Ok::<_, Error>(shown.is_some_and(|(author, hash)| {
            &author == me && press.content_sha256.as_ref() == Some(&hash)
        }))
    };
    check.await.unwrap_or(false)
}

/// A running bot.
pub struct SocialboxBot {
    task: tokio::task::JoinHandle<()>,
    runtime: Arc<Runtime>,
}

impl std::fmt::Debug for SocialboxBot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SocialboxBot")
            .field("address", &self.runtime.key.address)
            .finish_non_exhaustive()
    }
}

impl SocialboxBot {
    /// A bot signed in with `key`, handled by `handler`.
    pub fn builder(key: BotKey, handler: impl BotHandler) -> BotBuilder {
        BotBuilder {
            key,
            resolver: None,
            handler: Arc::new(handler),
            history_directory: None,
            updates: None,
        }
    }

    /// The bot's current connection.
    ///
    /// # Panics
    ///
    /// Panics when the bot was not started.
    #[must_use]
    pub fn client(&self) -> SocialboxClient {
        self.runtime
            .client
            .locked()
            .clone()
            .expect("a started bot is connected")
    }

    /// The bot's address.
    #[must_use]
    pub fn address(&self) -> &PeerAddress {
        &self.runtime.key.address
    }

    /// Sends a notification.
    ///
    /// # Errors
    ///
    /// Fails as [`Inbox::send`](crate::client::Inbox::send) does.
    pub async fn notify(
        &self,
        to: &PeerAddress,
        content: &NotificationContent,
        thread_uuid: Option<Uuid>,
    ) -> Result<()> {
        let draft = MailDraft::notification(vec![to.clone()], content, thread_uuid)?;
        self.send(&draft).await.map(|_| ())
    }

    /// Whether a peer trusts this bot, by a grant with the `contact` scope.
    ///
    /// # Errors
    ///
    /// Fails as [`Contacts::check`](crate::client::Contacts::check) does.
    pub async fn is_trusted_by(&self, peer: &PeerAddress) -> Result<bool> {
        self.client().contacts().is_trusted_by(peer).await
    }

    /// Whether a peer granted this bot to open chats with it.
    ///
    /// # Errors
    ///
    /// Fails when the peer's grant cannot be read or checked.
    pub async fn may_open_chats(&self, peer: &PeerAddress) -> Result<bool> {
        let client = self.client();
        client.contacts().may_act_on(peer, TrustScope::Chats).await
    }

    async fn requirements(&self) -> Result<BotRequirements> {
        let bot = self.client().get_self().await?.bot;
        Ok(bot.map(|b| b.requirements).unwrap_or_default())
    }

    /// What a user lets the bot do now, and what the bot asks for that the user has not given, so the bot can say what it
    /// needs. A bot the user blocked cannot tell.
    ///
    /// # Errors
    ///
    /// Fails as [`Contacts::check`](crate::client::Contacts::check) does, or when the bot's profile cannot be read.
    pub async fn access_to_peer(&self, peer: &PeerAddress) -> Result<PeerAccess> {
        let client = self.client();
        let grant = client.contacts().held(peer).await?;
        let status = client.contacts().check(peer).await?.map(|c| c.status);
        let expires = grant.as_ref().map_or(0, |g| g.expires);
        let scopes = grant
            .filter(|_| status == Some(GrantStatus::Valid))
            .map(|g| g.scopes)
            .unwrap_or_default();
        let mut missing = self.requirements().await?.scopes;
        missing.retain(|s| !scopes.contains(s));
        Ok(PeerAccess {
            status,
            scopes,
            expires,
            missing,
        })
    }

    /// The bot's part in a public chat or board now, and which permissions it asks for were not given. The role is a
    /// visitor's where the bot is neither an administrator nor invited as one.
    ///
    /// # Errors
    ///
    /// Fails when the space's log cannot be read or does not verify, or when the bot's profile cannot be read.
    pub async fn access_to_space(&self, space: &SpaceAddress) -> Result<SpaceAccess> {
        let (role, permissions) = match part_in(&self.client(), space).await {
            Err(e) if e.is(StandardError::Forbidden) => (SpaceRole::Visitor, BTreeSet::new()),
            part => part.map(|p| (p.role, p.permissions))?,
        };
        let mut missing = self.requirements().await?.permissions;
        missing.retain(|p| !permissions.contains(p));
        Ok(SpaceAccess {
            role,
            permissions,
            missing,
        })
    }

    /// Opens a direct chat speaking for an alias.
    ///
    /// # Errors
    ///
    /// Fails as [`Chats::start_direct`](crate::client::Chats::start_direct) does.
    pub async fn open_alias_chat(&self, peer: &PeerAddress, alias: Alias) -> Result<DirectChat> {
        self.client().chats().start_direct(peer, Some(alias)).await
    }

    /// Sends a direct message as an alias.
    ///
    /// # Errors
    ///
    /// Fails as [`Chats::send_direct`](crate::client::Chats::send_direct) does.
    pub async fn send_direct_as(
        &self,
        chat_uuid: &Uuid,
        alias: Alias,
        text: &str,
    ) -> Result<ChatMessage> {
        self.client()
            .chats()
            .send_direct(
                chat_uuid,
                ChatContent::text(text).with_alias(Some(alias)),
                None,
            )
            .await
    }

    /// Sends a group message as an alias.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn send_as(
        &self,
        chat: &SpaceAddress,
        alias: Alias,
        text: &str,
    ) -> Result<ChatMessage> {
        self.client()
            .chats()
            .send(chat, ChatContent::text(text).with_alias(Some(alias)), None)
            .await
    }

    /// Posts on a board as an alias.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn post_as(
        &self,
        board: &SpaceAddress,
        alias: Alias,
        title: &str,
        text: Option<&str>,
    ) -> Result<BoardItemView> {
        self.client()
            .boards()
            .post_content(
                board,
                BoardContent::of(Some(title), text, vec![]).with_alias(Some(alias)),
            )
            .await
    }

    /// Follows group chats and boards the bot just joined, rather than on the next round. What happens in them is handed
    /// over from here on.
    pub fn refresh(&self) {
        self.runtime.joined.notify_one();
    }

    /// Stops the bot and closes its connection.
    pub async fn close(&self) {
        self.task.abort();
        if let Some(updates) = &self.runtime.updates {
            updates.close();
            if let Some(history) = &*self.runtime.history.locked() {
                updates.save(history);
            }
        }
        self.runtime.close_history().await;
        self.client().close();
    }
}

impl Drop for SocialboxBot {
    fn drop(&mut self) {
        self.task.abort();
        if let Some(updates) = &self.runtime.updates {
            updates.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_spaces_host_invites_to_it() {
        let content = |category: &str, link: &str| NotificationContent {
            category: category.into(),
            title: None,
            text: None,
            count: 1,
            link: Some(crate::objects::Hotlink::parse(link).unwrap()),
            unsubscribable: false,
            actions: vec![],
            details: None,
            participants: vec![],
        };
        let invites = |category, link, sender| {
            let sender = PeerAddress::parse(sender).unwrap();
            invited_space(&content(category, link), &sender).is_some()
        };
        let (chat, board) = ("#lounge@coffee.com", "!tech@coffee.com");
        assert!(invites("chats.invited", chat, "host@coffee.com"));
        assert!(invites("boards.invited", board, "host@coffee.com"));
        assert!(!invites("chats.invited", chat, "host@teapot.com"));
        assert!(!invites("chats.invited", chat, "mallory@coffee.com"));
        assert!(!invites("chats.role", chat, "host@coffee.com"));
        assert!(!invites(
            "chats.invited",
            "alice@coffee.com",
            "host@coffee.com"
        ));
    }

    #[test]
    fn commands() {
        let bot = PeerAddress::parse("helper@coffee.com").unwrap();
        assert_eq!(
            BotCommandCall::parse(&bot, " /Help  me now "),
            Some(("help".into(), "me now".into()))
        );
        assert_eq!(
            BotCommandCall::parse(&bot, "/help:helper@coffee.com"),
            Some(("help".into(), String::new()))
        );
        assert_eq!(
            BotCommandCall::parse(&bot, "/help:other@coffee.com x"),
            None
        );
        assert!(BotCommandCall::is_for_another_bot(
            &bot,
            "/help:other@coffee.com x"
        ));
        assert!(!BotCommandCall::is_for_another_bot(&bot, "/help x"));
        let bot = PeerAddress::parse("helpbot@coffee.com").unwrap();
        for written in [
            "<command>/help</command> me &amp; you",
            "<b>/help</b> me &amp; you",
            "<b>/help:helpbot@coffee.com me &amp; you</b>",
        ] {
            assert_eq!(
                BotCommandCall::parse(&bot, written),
                Some(("help".into(), "me &amp; you".into())),
                "{written}"
            );
        }
        assert!(BotCommandCall::is_for_another_bot(
            &bot,
            "<b>/help:otherbot@coffee.com</b> x"
        ));
        assert_eq!(BotCommandCall::parse(&bot, "<b>see</b> /help"), None);
        assert_eq!(BotCommandCall::parse(&bot, "/"), None);
        assert_eq!(BotCommandCall::parse(&bot, "hello"), None);
    }
}
