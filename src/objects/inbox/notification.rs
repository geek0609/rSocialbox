//! Notifications, their actions and the answers to them.

use crate::crypto::{hash, uuid_from_hash};
use crate::encoding::LpWriter;
use crate::objects::PeerAddress;
use crate::protocol::label;
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use uuid::Uuid;

/// How a notification action is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum NotificationActionStyle {
    Primary,
    Danger,
    /// Also any style this version does not know.
    #[default]
    #[serde(other)]
    Default,
}

/// What a notification action does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum NotificationActionType {
    Open,
    Client,
    Respond,
    #[serde(other)]
    Unknown,
}

/// Client commands of notification actions.
pub mod notification_command {
    /// Join a chat.
    pub const CHAT_JOIN: &str = "chats.join";
    /// Decline a chat.
    pub const CHAT_DECLINE: &str = "chats.decline";
    /// Join a board.
    pub const BOARD_JOIN: &str = "boards.join";
    /// Decline a board.
    pub const BOARD_DECLINE: &str = "boards.decline";
}

/// The categories of notifications servers send.
pub mod notification_category {
    #![allow(missing_docs)]
    pub const CHAT_MENTION: &str = "chats.mention";
    pub const CHAT_REPLY: &str = "chats.reply";
    pub const CHAT_INVITED: &str = "chats.invited";
    pub const CHAT_ROLE: &str = "chats.role";
    pub const CHAT_BANNED: &str = "chats.banned";
    pub const CHAT_UNBANNED: &str = "chats.unbanned";
    pub const CHAT_MUTED: &str = "chats.muted";
    pub const CHAT_UNMUTED: &str = "chats.unmuted";
    pub const CHAT_TRANSFER: &str = "chats.transfer";
    pub const CHAT_REQUEST: &str = "chats.request";
    pub const BOARD_REPLY: &str = "boards.reply";
    pub const BOARD_COMMENT: &str = "boards.comment";
    pub const BOARD_MENTION: &str = "boards.mention";
    pub const BOARD_REMOVED: &str = "boards.removed";
    pub const BOARD_RESTORED: &str = "boards.restored";
    pub const BOARD_INVITED: &str = "boards.invited";
    pub const BOARD_ROLE: &str = "boards.role";
    pub const BOARD_BANNED: &str = "boards.banned";
    pub const BOARD_MUTED: &str = "boards.muted";
    pub const BOARD_UNMUTED: &str = "boards.unmuted";
    pub const BOARD_UNBANNED: &str = "boards.unbanned";
    pub const BOARD_TRANSFER: &str = "boards.transfer";
    pub const REPORTS_RECEIVED: &str = "reports.received";
    pub const ACCOUNT_ERASE: &str = "account.erase";
    pub const ACCOUNT_RECOVERY: &str = "account.recovery";
    pub const ACCOUNT_FACTORS: &str = "account.factors";
    pub const ACCOUNT_ADMINISTRATOR: &str = "account.administrator";
    pub const ACCOUNT_ANNOUNCEMENT: &str = "account.announcement";

    /// Every category servers send.
    pub const ALL: [&str; 28] = [
        CHAT_MENTION,
        CHAT_REPLY,
        CHAT_INVITED,
        CHAT_ROLE,
        CHAT_BANNED,
        CHAT_UNBANNED,
        CHAT_MUTED,
        CHAT_UNMUTED,
        CHAT_TRANSFER,
        CHAT_REQUEST,
        BOARD_REPLY,
        BOARD_COMMENT,
        BOARD_MENTION,
        BOARD_REMOVED,
        BOARD_RESTORED,
        BOARD_INVITED,
        BOARD_ROLE,
        BOARD_BANNED,
        BOARD_MUTED,
        BOARD_UNMUTED,
        BOARD_UNBANNED,
        BOARD_TRANSFER,
        REPORTS_RECEIVED,
        ACCOUNT_ERASE,
        ACCOUNT_RECOVERY,
        ACCOUNT_FACTORS,
        ACCOUNT_ADMINISTRATOR,
        ACCOUNT_ANNOUNCEMENT,
    ];

    /// Whether devices alert each other about it, so no server may send it.
    #[must_use]
    pub fn is_alert(category: &str) -> bool {
        matches!(category, CHAT_MENTION | CHAT_REPLY)
    }

    /// Whether an account may mute it. The ones about its own safety always arrive.
    #[must_use]
    pub fn is_unsubscribable(category: &str) -> bool {
        !matches!(category, ACCOUNT_ERASE | ACCOUNT_RECOVERY | ACCOUNT_FACTORS)
    }
}

/// A button of a notification.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationAction {
    /// The action's identifier within the notification, what a response names.
    pub id: String,
    /// Label, left out for `open`, `accept` and `decline`, which readers word themselves.
    pub label: Option<String>,
    /// How the button is presented.
    #[serde(default)]
    pub style: NotificationActionStyle,
    /// What the action does.
    #[serde(rename = "type")]
    pub kind: NotificationActionType,
    /// Client command (client actions).
    pub command: Option<String>,
}

/// Longest action id or label.
pub const MAX_ACTION_ID: usize = 64;

impl NotificationAction {
    /// Opens the link.
    #[must_use]
    pub fn open() -> Self {
        Self {
            id: "open".into(),
            label: None,
            style: NotificationActionStyle::Default,
            kind: NotificationActionType::Open,
            command: None,
        }
    }

    /// Runs a client command.
    pub fn client(
        id: &str,
        label: Option<&str>,
        style: NotificationActionStyle,
        command: &str,
    ) -> Self {
        Self {
            id: id.into(),
            label: label.map(str::to_owned),
            style,
            kind: NotificationActionType::Client,
            command: Some(command.into()),
        }
    }

    /// Accepts with a command.
    #[must_use]
    pub fn accept(command: &str) -> Self {
        Self::client("accept", None, NotificationActionStyle::Primary, command)
    }

    /// Declines with a command.
    #[must_use]
    pub fn decline(command: &str) -> Self {
        Self::client("decline", None, NotificationActionStyle::Danger, command)
    }

    /// Answers the sender.
    pub fn respond(id: &str, label: Option<&str>, style: NotificationActionStyle) -> Self {
        Self {
            id: id.into(),
            label: label.map(str::to_owned),
            style,
            kind: NotificationActionType::Respond,
            command: None,
        }
    }

    /// Whether it is well formed.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        let command_ok = self
            .command
            .as_ref()
            .is_some_and(|c| !c.trim().is_empty() && crate::objects::utf16_len(c) <= MAX_ACTION_ID);
        crate::objects::is_label(&self.id, MAX_ACTION_ID)
            && match &self.label {
                Some(l) => crate::objects::is_label(l, MAX_ACTION_ID),
                None => matches!(self.id.as_str(), "open" | "accept" | "decline"),
            }
            && self.kind != NotificationActionType::Unknown
            && (self.kind == NotificationActionType::Client) == command_ok
    }
}

/// A notification's content.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationContent {
    /// What happened, namespaced by the function set (e.g. `boards.reply`).
    pub category: String,
    /// Title, plain text (a space's title, for a host's notifications).
    pub title: Option<String>,
    /// An excerpt, basic markup.
    pub text: Option<String>,
    /// How many events it stands for.
    #[serde(default = "one")]
    pub count: i64,
    /// The hotlink of what it is about, on the sender's own domain.
    pub link: Option<crate::objects::Hotlink>,
    /// Whether the recipient may unsubscribe.
    #[serde(default)]
    pub unsubscribable: bool,
    /// The buttons, at most `MAX_ACTIONS`.
    #[serde(default)]
    pub actions: Vec<NotificationAction>,
    /// The facts readers word the notification with.
    pub details: Option<NotificationDetails>,
    /// The accounts it is about, newest first, at most [`MAX_PARTICIPANTS`].
    #[serde(default)]
    pub participants: Vec<PeerAddress>,
}

/// Most accounts a notification names.
pub const MAX_PARTICIPANTS: usize = 50;

/// The facts of a notification, which readers put into words.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NotificationDetails {
    /// The role given or offered.
    pub role: Option<crate::objects::SpaceRole>,
    /// When a ban or mute ends (0 never).
    #[serde(default)]
    pub until: i64,
    /// The type of the board item it is about.
    pub item_type: Option<crate::objects::BoardItemType>,
    /// The report it is about.
    pub report: Option<ReportDetails>,
}

/// A report a notification is about.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportDetails {
    /// The reported reason, by its name.
    pub reason: String,
    /// How many accounts reported it.
    pub reporters: i64,
    /// What the reporter wrote, `None` if nothing.
    pub note: Option<String>,
    /// What federation hosts know of the entities in it.
    #[serde(default)]
    pub known: Vec<KnownEntity>,
}

/// An entity a federation host knows.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownEntity {
    /// The account or the server, as the database names it.
    pub entity: String,
    /// Blacklists it is on.
    #[serde(default)]
    pub blacklists: Vec<String>,
    /// The action the host suggests.
    pub suggested: Option<String>,
}

/// Most known entities of a report.
pub const MAX_KNOWN_ENTITIES: usize = 10;

impl NotificationDetails {
    pub(super) fn is_well_formed(&self) -> bool {
        self.until >= 0
            && self.report.as_ref().is_none_or(|r| {
                crate::objects::utf16_len(&r.reason) <= 64
                    && r.reporters >= 1
                    && r.known.len() <= MAX_KNOWN_ENTITIES
                    && r.note
                        .as_ref()
                        .is_none_or(|n| crate::objects::utf16_len(n) <= 10_000)
            })
    }
}

fn one() -> i64 {
    1
}

/// Length of notification excerpts.
pub const EXCERPT_LENGTH: usize = 280;

impl NotificationContent {
    /// The thread of a sender's topic.
    #[must_use]
    pub fn thread_uuid(sender: &PeerAddress, topic: &str) -> Uuid {
        uuid_from_hash(&hash(
            &LpWriter::label(label::NOTIFICATION_THREAD)
                .str(&sender.to_string())
                .str(topic)
                .finish(),
        ))
    }

    /// Whether this sender may send the notification to this account: servers send the standard categories, bots only
    /// their own, links stay with the sender, and only the account's own server speaks of the account.
    #[must_use]
    pub fn may_come_from(&self, sender: &PeerAddress, recipient: &PeerAddress) -> bool {
        let known = notification_category::ALL.contains(&self.category.as_str());
        let links_to_own = self.link.as_ref().is_none_or(|link| {
            link.target().domain() == sender.domain()
                || (matches!(link.target(), crate::objects::Address::Peer(_))
                    && link.file_uuid().is_none())
        });
        (sender.is_host() || (sender.is_bot() && !known))
            && !notification_category::is_alert(&self.category)
            && links_to_own
            && (!self.category.starts_with("account.") || sender.domain() == recipient.domain())
    }

    /// An action by id.
    #[must_use]
    pub fn action(&self, id: &str) -> Option<&NotificationAction> {
        self.actions.iter().find(|a| a.id == id)
    }

    /// Whether it is well formed.
    pub fn is_well_formed(&self) -> bool {
        let mut ids: Vec<&str> = self.actions.iter().map(|a| a.id.as_str()).collect();
        ids.sort();
        ids.dedup();
        !self.category.trim().is_empty()
            && crate::objects::utf16_len(&self.category) <= 64
            && self
                .title
                .as_ref()
                .is_none_or(|t| crate::objects::utf16_len(t) <= 500)
            && self
                .text
                .as_ref()
                .is_none_or(|t| crate::objects::utf16_len(t) <= 10_000)
            && self.count >= 1
            && self.actions.len() <= 4
            && self.participants.len() <= MAX_PARTICIPANTS
            && self.actions.iter().all(NotificationAction::is_well_formed)
            && self
                .details
                .as_ref()
                .is_none_or(NotificationDetails::is_well_formed)
            && ids.len() == self.actions.len()
    }

    /// The plain text excerpt a notification quotes from rich markup (a message, a post), whitespace collapsed and
    /// shortened. Escape it ([`crate::objects::markup::escape`]) to carry it as a notification's text.
    #[must_use]
    pub fn excerpt(text: &str) -> String {
        let plain =
            crate::objects::markup::plain_text(Some(text), crate::objects::TextFormat::Rich)
                .unwrap_or_default();
        Self::shorten(
            &plain.split_whitespace().collect::<Vec<_>>().join(" "),
            EXCERPT_LENGTH,
        )
    }

    /// The text as a reader shows it, parsed as basic markup.
    #[must_use]
    pub fn body(&self) -> Vec<crate::objects::markup::Node> {
        crate::objects::markup::parse(self.text.as_deref(), crate::objects::TextFormat::Basic, &[])
    }

    /// The text without its markup.
    #[must_use]
    pub fn plain_text(&self) -> Option<String> {
        crate::objects::markup::plain_text(self.text.as_deref(), crate::objects::TextFormat::Basic)
    }

    /// Shortens text to `max` characters with an ellipsis.
    #[must_use]
    pub fn shorten(text: &str, max: usize) -> String {
        if text.chars().count() <= max {
            text.to_owned()
        } else {
            text.chars().take(max - 1).chain(['\u{2026}']).collect()
        }
    }
}

/// An answer to a notification (`inbox.response`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationResponse {
    /// The notification answered (16 bytes).
    pub message_uuid: Uuid,
    /// Its thread (16 bytes).
    pub thread_uuid: Uuid,
    /// The chosen action's identifier, or `UNSUBSCRIBE`.
    pub action: String,
}

impl NotificationResponse {
    /// The unsubscribe action.
    pub const UNSUBSCRIBE: &'static str = "unsubscribe";

    /// Whether it is well formed.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        !self.message_uuid.is_nil()
            && !self.thread_uuid.is_nil()
            && crate::objects::is_label(&self.action, MAX_ACTION_ID)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notification(category: &str, link: Option<&str>) -> NotificationContent {
        NotificationContent {
            category: category.into(),
            title: None,
            text: None,
            count: 1,
            link: link.map(|l| crate::objects::Hotlink::parse(l).unwrap()),
            unsubscribable: true,
            actions: vec![],
            details: None,
            participants: vec![],
        }
    }

    #[test]
    fn unknown_action_styles_are_the_default() {
        let style = |name: &str| {
            crate::encoding::from_value::<NotificationActionStyle>(name.into()).unwrap()
        };
        assert_eq!(style("danger"), NotificationActionStyle::Danger);
        assert_eq!(style("default"), NotificationActionStyle::Default);
        assert_eq!(style("sparkle"), NotificationActionStyle::Default);
    }

    #[test]
    fn a_notification_names_a_bounded_number_of_accounts() {
        let bob = PeerAddress::parse("bob@coffee.com").unwrap();
        let mut content = notification("boards.reply", None);
        content.participants = vec![bob.clone(); MAX_PARTICIPANTS];
        assert!(content.is_well_formed());
        content.participants.push(bob);
        assert!(!content.is_well_formed());
    }

    #[test]
    fn notifications_come_from_who_may_send_them() {
        let bob = PeerAddress::parse("bob@coffee.com").unwrap();
        let may = |category, link, sender: &str| {
            let sender = PeerAddress::parse(sender).unwrap();
            notification(category, link).may_come_from(&sender, &bob)
        };
        let board = Some("!tech@coffee.com");
        assert!(may("boards.reply", board, "host@coffee.com"));
        assert!(!may("boards.reply", board, "host@teapot.com"));
        assert!(!may("boards.reply", board, "mallory@coffee.com"));
        assert!(!may("chats.mention", None, "host@coffee.com"), "an alert");
        assert!(may("account.erase", None, "host@coffee.com"));
        assert!(!may("account.erase", None, "host@teapot.com"));
        assert!(!may("account.newer", None, "host@teapot.com"));
        assert!(may(
            "reports.received",
            Some("mallory@teapot.com"),
            "host@coffee.com"
        ));
        assert!(may("news.daily", None, "news.bot@coffee.com"));
        assert!(!may("boards.reply", board, "news.bot@coffee.com"));
    }

    #[test]
    fn only_standard_buttons_need_no_label() {
        let with = |action| NotificationContent {
            actions: vec![action],
            ..notification("chats.role", None)
        };
        let reply = |label: Option<&str>| NotificationAction {
            id: "reply".into(),
            label: label.map(str::to_owned),
            ..NotificationAction::open()
        };
        assert!(with(NotificationAction::open()).is_well_formed());
        assert!(!with(reply(None)).is_well_formed());
        assert!(with(reply(Some("Reply"))).is_well_formed());
        assert!(!with(reply(Some("Re\u{202E}ply"))).is_well_formed());
    }
}
