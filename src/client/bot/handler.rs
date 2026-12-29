//! What a bot's program implements, and what it is handed: mail, messages, commands, answers and presses.

use super::SocialboxBot;
use super::runtime::SENT;
use crate::BoxFuture;
use crate::client::SocialboxClient;
use crate::client::inbox::{MailDraft, OpenedMessage, SendResult};
use crate::error::{Error, Result, StandardError};
use crate::objects::{
    BoardContent, BoardItemView, ButtonPress, ChatContent, ChatMessage, ChatMessageView,
    DirectChat, GrantStatus, NotificationResponse, PeerAddress, SpaceAddress, SpacePermission,
    SpaceRole, SpaceType, TextFormat, markup,
};
use crate::verify::space_roles::SpaceState;
use std::borrow::Cow;
use std::collections::BTreeSet;
use uuid::Uuid;

/// What a bot does with what arrives. Every method has a default that ignores it.
pub trait BotHandler: Send + Sync + 'static {
    /// Mail that is not a command.
    fn on_mail(&self, _mail: BotMail) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }

    /// A direct message that is not a command.
    fn on_direct_message(&self, _message: BotMessage) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }

    /// A group message that is not a command.
    fn on_chat_message(&self, _message: BotMessage) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }

    /// A `/command` (or `/command:bot@domain`) sent to this bot, by mail or chat.
    fn on_command(&self, _command: BotCommandCall) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }

    /// Someone answered a notification's action.
    fn on_response(&self, _response: BotResponse) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }

    /// Someone who could read it pressed one of the bot's buttons.
    fn on_press(&self, _press: BotPress) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }

    /// Whether to accept a chat invitation (default: all).
    fn accept_invitation(&self, _message: &OpenedMessage) -> bool {
        true
    }

    /// Whether to join a public chat or board the bot is invited to administer (default: all).
    fn accept_space(&self, _space: &SpaceAddress) -> bool {
        true
    }
}

/// What a user lets a bot do, by the trust grant the user handed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAccess {
    /// Whether the grant holds, `None` if the bot has none.
    pub status: Option<GrantStatus>,
    /// The scopes of a grant that holds, empty otherwise.
    pub scopes: Vec<String>,
    /// When the grant lapses, in milliseconds since the Unix epoch; 0 for never and without a grant.
    pub expires: i64,
    /// The scopes the bot asks for that the user has not given.
    pub missing: Vec<String>,
}

/// What a public chat or board lets a bot do, by the space's signed log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceAccess {
    /// The bot's role, administrator where it takes part.
    pub role: SpaceRole,
    /// The permissions it was given.
    pub permissions: BTreeSet<SpacePermission>,
    /// The permissions the bot asks for that it was not given.
    pub missing: Vec<SpacePermission>,
}

/// A bot's part in a public space, replayed from its log.
pub(super) struct Part {
    pub(super) role: SpaceRole,
    pub(super) permissions: BTreeSet<SpacePermission>,
    pub(super) invited: bool,
}

pub(super) async fn part_in(client: &SocialboxClient, space: &SpaceAddress) -> Result<Part> {
    let me = client.require_address()?;
    let read = |state: &dyn SpaceState| Part {
        role: state.role_of(Some(me)),
        permissions: state.admin_permissions(me),
        invited: state.invitation_of(me).is_some(),
    };
    Ok(match space.kind() {
        SpaceType::Chat => read(&client.chats().get_state(space).await?),
        SpaceType::Board => read(&client.boards().get_state(space).await?),
    })
}

/// Mail to the bot.
#[derive(Debug, Clone)]
pub struct BotMail {
    pub(super) client: SocialboxClient,
    /// The opened mail.
    pub message: OpenedMessage,
}

impl BotMail {
    /// Who sent the mail.
    #[must_use]
    pub fn sender(&self) -> &PeerAddress {
        &self.message.message.from
    }

    /// Subject (empty when none).
    #[must_use]
    pub fn subject(&self) -> &str {
        self.message.message.subject.as_deref().unwrap_or("")
    }

    /// Text (empty when none).
    #[must_use]
    pub fn text(&self) -> &str {
        self.message
            .mail
            .as_ref()
            .and_then(|m| m.text.as_deref())
            .unwrap_or("")
    }

    /// Replies by mail.
    ///
    /// # Errors
    ///
    /// Fails as [`Inbox::send`](crate::client::Inbox::send) does.
    pub async fn reply(&self, text: &str) -> Result<()> {
        reply_mail(&self.client, &self.message, text).await
    }
}

/// Sends mail or a notification, and keeps who it went to.
pub(super) async fn send(client: &SocialboxClient, draft: &MailDraft) -> Result<SendResult> {
    let sent = client.inbox().send(draft).await?;
    let recipients: Vec<String> = [&draft.to, &draft.cc, &draft.bcc]
        .into_iter()
        .flatten()
        .map(PeerAddress::to_string)
        .collect();
    let recipients = recipients.join("\n").into_bytes();
    client
        .sync()
        .put(SENT, &sent.message_uuid.to_string(), recipients)
        .await?;
    Ok(sent)
}

async fn reply_mail(client: &SocialboxClient, message: &OpenedMessage, text: &str) -> Result<()> {
    let draft = MailDraft::reply_to(
        &message.message,
        client.require_address()?,
        false,
        Some("RE: "),
        text,
    );
    client.inbox().send(&draft).await.map(|_| ())
}

/// A chat message to the bot: direct or in a group.
#[derive(Debug, Clone)]
pub struct BotMessage {
    pub(super) client: SocialboxClient,
    /// The direct chat it came in.
    pub direct: Option<DirectChat>,
    /// The group it came in.
    pub group: Option<SpaceAddress>,
    /// The chat message.
    pub message: ChatMessage,
    /// Its content, newest edit and standing.
    pub view: ChatMessageView,
}

impl BotMessage {
    /// Who wrote the message.
    #[must_use]
    pub fn sender(&self) -> &PeerAddress {
        &self.message.author
    }

    /// Text (empty when none).
    #[must_use]
    pub fn text(&self) -> &str {
        self.view
            .content
            .as_ref()
            .and_then(|c| c.text.as_deref())
            .unwrap_or("")
    }

    /// Replies where the message came, as a reply to it.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn reply(&self, text: &str) -> Result<ChatMessage> {
        let reply_to = Some(self.message.message_uuid);
        match (&self.direct, &self.group) {
            (Some(d), _) => {
                self.client
                    .chats()
                    .send_direct(&d.chat_uuid, ChatContent::text(text), reply_to)
                    .await
            }
            (None, Some(g)) => {
                self.client
                    .chats()
                    .send(g, ChatContent::text(text), reply_to)
                    .await
            }
            (None, None) => Err(Error::invalid("The message came in no chat")),
        }
    }
}

#[derive(Debug, Clone)]
pub(super) enum Replier {
    Mail(Box<OpenedMessage>),
    Chat(Box<BotMessage>),
}

/// A command sent to the bot.
#[derive(Debug, Clone)]
pub struct BotCommandCall {
    pub(super) client: SocialboxClient,
    /// Name, lower-cased, without the slash.
    pub name: String,
    /// What follows the name.
    pub arguments: String,
    /// Who sent the command.
    pub sender: PeerAddress,
    pub(super) replier: Replier,
}

impl BotCommandCall {
    /// Replies where the command came.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn reply(&self, text: &str) -> Result<()> {
        match &self.replier {
            Replier::Mail(m) => reply_mail(&self.client, m, text).await,
            Replier::Chat(m) => m.reply(text).await.map(|_| ()),
        }
    }

    /// A text whose command is a `command` element, or inside other elements, as if it was written plainly. Any other text
    /// is returned as it is.
    fn opening(text: &str) -> Cow<'_, str> {
        let trimmed = text.trim();
        if !trimmed.starts_with('<') {
            return trimmed.into();
        }
        let commands = markup::commands(Some(trimmed), TextFormat::Rich);
        let plain = markup::plain_text(Some(trimmed), TextFormat::Rich).unwrap_or_default();
        let Some(first) = commands
            .first()
            .filter(|c| plain.starts_with(&format!("/{}", c.name)))
        else {
            return trimmed.into();
        };
        let bot = first
            .bot
            .as_ref()
            .map_or(String::new(), |b| format!(":{b}"));
        let arguments = plain
            .split_once(char::is_whitespace)
            .map_or(String::new(), |(_, a)| {
                format!(" {}", markup::escape(a.trim_start()))
            });
        format!("/{}{bot}{arguments}", first.name).into()
    }

    /// Parses `/name args` or `/name:bot@domain args` sent to `bot`: (name, arguments).
    #[must_use]
    pub fn parse(bot: &PeerAddress, text: &str) -> Option<(String, String)> {
        let trimmed = Self::opening(text);
        let rest = trimmed.strip_prefix('/').filter(|r| !r.is_empty())?;
        let (head, arguments) = match rest.find(' ') {
            Some(space) => (&rest[..space], rest[space + 1..].trim()),
            None => (rest, ""),
        };
        let head = match head.find(':') {
            Some(colon) => {
                if PeerAddress::parse(&head[colon + 1..]).ok().as_ref() != Some(bot) {
                    return None;
                }
                &head[..colon]
            }
            None => head,
        };
        (!head.is_empty()).then(|| (head.to_lowercase(), arguments.to_owned()))
    }

    /// Whether a text is a command addressed to another bot (`/name:other@domain`).
    #[must_use]
    pub fn is_for_another_bot(bot: &PeerAddress, text: &str) -> bool {
        let trimmed = Self::opening(text);
        let Some(rest) = trimmed.strip_prefix('/').filter(|r| !r.is_empty()) else {
            return false;
        };
        let head = rest.split(' ').next().unwrap_or("");
        head.find(':').is_some_and(|c| c > 0) && Self::parse(bot, text).is_none()
    }
}

/// An answer to a notification's action.
#[derive(Debug, Clone)]
pub struct BotResponse {
    pub(super) client: SocialboxClient,
    /// The opened notification the bot sent.
    pub message: OpenedMessage,
    /// The recipient's answer, `None` when the message holds none.
    pub response: Option<NotificationResponse>,
}

impl BotResponse {
    /// Who answered.
    #[must_use]
    pub fn sender(&self) -> &PeerAddress {
        &self.message.message.from
    }

    /// The action the recipient chose, `None` without an answer.
    #[must_use]
    pub fn action(&self) -> Option<&str> {
        self.response.as_ref().map(|r| r.action.as_str())
    }

    /// Replies by mail.
    ///
    /// # Errors
    ///
    /// Fails as [`Inbox::send`](crate::client::Inbox::send) does.
    pub async fn reply(&self, text: &str) -> Result<()> {
        reply_mail(&self.client, &self.message, text).await
    }
}

/// A press of one of the bot's buttons.
#[derive(Debug, Clone)]
pub struct BotPress {
    pub(super) client: SocialboxClient,
    pub(super) presser: PeerAddress,
    /// The press.
    pub press: ButtonPress,
    /// When the bot's server took it, in milliseconds since the Unix epoch.
    pub time: i64,
}

impl BotPress {
    /// Who pressed.
    #[must_use]
    pub fn presser(&self) -> &PeerAddress {
        &self.presser
    }

    /// The button's action.
    #[must_use]
    pub fn action(&self) -> &str {
        &self.press.action
    }

    /// The mail, chat message or board item the button is on.
    #[must_use]
    pub fn message_uuid(&self) -> Uuid {
        self.press.message_uuid
    }

    /// Whether the content can be edited: everything but mail.
    #[must_use]
    pub fn is_editable(&self) -> bool {
        self.press.chat_uuid.is_some() || self.press.space.is_some()
    }

    /// Replaces the pressed content's text with `markup` (rich markup), for example to update its buttons.
    ///
    /// # Errors
    ///
    /// Fails for mail, which is never edited, when a board item is gone, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn edit(&self, markup: &str) -> Result<()> {
        let chats = self.client.chats();
        match (&self.press.chat_uuid, self.space()?) {
            (Some(chat), _) => chats
                .edit_direct(chat, self.message_uuid(), content(markup))
                .await
                .map(|_| ()),
            (None, Some(space)) if space.kind() == SpaceType::Chat => chats
                .edit(&space, self.message_uuid(), content(markup))
                .await
                .map(|_| ()),
            (None, Some(board)) => {
                let target = self.item(&board).await?;
                let old = target.content.clone().unwrap_or_default();
                let edited = BoardContent {
                    text: Some(markup.to_owned()),
                    ..old
                };
                self.client
                    .boards()
                    .edit(&board, &target, edited)
                    .await
                    .map(|_| ())
            }
            (None, None) => Err(Error::invalid(
                "Mail is never edited, so its buttons stay as sent",
            )),
        }
    }

    /// Answers where the button was: in the chat as a reply, as a comment on the board item, or by mail.
    ///
    /// # Errors
    ///
    /// Fails when a board item is gone, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn reply(&self, markup: &str) -> Result<()> {
        let chats = self.client.chats();
        let reply_to = Some(self.message_uuid());
        match (&self.press.chat_uuid, self.space()?) {
            (Some(chat), _) => chats
                .send_direct(chat, content(markup), reply_to)
                .await
                .map(|_| ()),
            (None, Some(space)) if space.kind() == SpaceType::Chat => chats
                .send(&space, content(markup), reply_to)
                .await
                .map(|_| ()),
            (None, Some(board)) => {
                let target = self.item(&board).await?;
                self.client
                    .boards()
                    .comment(&board, &target, markup)
                    .await
                    .map(|_| ())
            }
            (None, None) => {
                let draft = MailDraft {
                    subject: None,
                    ..MailDraft::mail(vec![self.presser().clone()], "", markup)
                };
                send(&self.client, &draft).await.map(|_| ())
            }
        }
    }

    pub(super) fn space(&self) -> Result<Option<SpaceAddress>> {
        self.press
            .space
            .as_deref()
            .map(SpaceAddress::parse)
            .transpose()
    }

    pub(super) async fn item(&self, board: &SpaceAddress) -> Result<BoardItemView> {
        self.client
            .boards()
            .get_items(board, &[self.message_uuid()])
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| Error::protocol(StandardError::NotFound, "The board item is gone"))
    }
}

/// Chat content of raw rich markup, which a bot's buttons need (`ChatContent::text` escapes).
pub(super) fn content(markup: &str) -> ChatContent {
    ChatContent {
        text: Some(markup.to_owned()),
        ..Default::default()
    }
}

impl SocialboxBot {
    /// Sends mail whose recipients may press its buttons.
    ///
    /// # Errors
    ///
    /// Fails as [`Inbox::send`](crate::client::Inbox::send) does.
    pub async fn send(&self, draft: &MailDraft) -> Result<SendResult> {
        send(&self.client(), draft).await
    }
}
