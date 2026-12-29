//! Messages as recipients open them.

use super::delivery::{InboxCategory, SharedCategory};
use crate::encoding::Value;
use crate::objects::markup::Node;
use crate::objects::{
    Alias, FileReference, PeerAddress, ReachPass, Shareable, SharedPass, Standing, TextFormat,
};
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use std::collections::BTreeMap;
use uuid::Uuid;

named_enum! {
    /// How important a sender calls a message.
    pub enum Importance { Unknown = "unknown", Low = "low", Normal = "normal", High = "high" } default Unknown
}

named_enum! {
    /// What a message is.
    pub enum InboxMessageType {
        Mail = "inbox.mail",
        Share = "inbox.share",
        BoardInvite = "boards.invite",
        Notification = "inbox.notification",
        Response = "inbox.response",
        ChatInvite = "chats.invite",
        ChatDecline = "chats.decline",
        BoardRequest = "boards.request",
        ChatRequest = "chats.request",
        ContactGrant = "core.grant",
        AccountMoved = "core.moved",
        FileRequest = "files.request",
        ContactRequest = "core.request",
        Receipt = "inbox.receipt",
        Alert = "inbox.alert",
        Unknown = "unknown",
    } default Unknown
}

impl InboxMessageType {
    /// The category deliveries of this type travel under.
    #[must_use]
    pub fn category(self) -> InboxCategory {
        match self {
            Self::Mail => InboxCategory::Message,
            Self::Share => InboxCategory::Share,
            Self::BoardInvite
            | Self::ChatInvite
            | Self::BoardRequest
            | Self::ChatRequest
            | Self::ContactRequest => InboxCategory::Invitation,
            Self::Notification => InboxCategory::Notification,
            Self::Response
            | Self::ChatDecline
            | Self::ContactGrant
            | Self::AccountMoved
            | Self::FileRequest
            | Self::Receipt => InboxCategory::System,
            Self::Alert => InboxCategory::Alert,
            Self::Unknown => InboxCategory::Unknown,
        }
    }
}

/// An address's role in a message (aliases).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum AliasRole {
    From,
    To,
    Cc,
    #[serde(other)]
    Unknown,
}

/// Mail content.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MailContent {
    /// The body, rich markup whose images are files of the message's items.
    pub text: Option<String>,
    /// Where answers go instead of to the sender, see [`Self::reply_targets`].
    #[serde(default)]
    pub reply_to: Vec<PeerAddress>,
    /// Whether the sender asks to hear when the mail was read.
    #[serde(default)]
    pub read_receipt: bool,
}

/// The most accounts a mail names for answers.
pub const MAX_REPLY_TO: usize = 16;

impl MailContent {
    /// Where answers go, empty when the mail names too many accounts or a server.
    #[must_use]
    pub fn reply_targets(&self) -> &[PeerAddress] {
        let valid =
            self.reply_to.len() <= MAX_REPLY_TO && !self.reply_to.iter().any(PeerAddress::is_host);
        if valid { &self.reply_to } else { &[] }
    }

    /// The body as a reader shows it, parsed as rich markup, with `author` the sender it verified, whose being a bot
    /// or host keeps buttons live ([`crate::objects::markup::render`]).
    #[must_use]
    pub fn body(&self, items: &[Shareable], author: Option<&PeerAddress>) -> Vec<Node> {
        crate::objects::markup::render(self.text.as_deref(), TextFormat::Rich, items, author)
    }

    /// The body without its markup.
    #[must_use]
    pub fn plain_text(&self) -> Option<String> {
        crate::objects::markup::plain_text(self.text.as_deref(), TextFormat::Rich)
    }
}

/// An alias of an address in a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageAlias {
    /// The part.
    pub role: AliasRole,
    /// The alias.
    pub alias: Alias,
}

impl MessageAlias {
    /// Whether it is well formed.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.alias.is_well_formed()
    }
}

/// An opened message.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    /// What kind of message it is.
    #[serde(rename = "type")]
    pub kind: InboxMessageType,
    /// The message (16 random bytes), shared by all of its deliveries.
    pub message_uuid: Uuid,
    /// The thread (16 bytes): the message id of the thread's first message.
    pub thread_uuid: Option<Uuid>,
    /// The sender.
    pub from: PeerAddress,
    /// The primary recipients.
    #[serde(default)]
    pub to: Vec<PeerAddress>,
    /// The copied recipients.
    #[serde(default)]
    pub cc: Vec<PeerAddress>,
    /// Blind copies (only in the sender's own copy).
    #[serde(default)]
    pub bcc: Vec<PeerAddress>,
    /// The subject, may be `None`.
    pub subject: Option<String>,
    /// When it happened, in milliseconds since the Unix epoch.
    pub time: i64,
    /// The message it answers.
    pub in_reply_to_uuid: Option<Uuid>,
    /// Earlier messages of the thread.
    #[serde(default)]
    pub reference_uuids: Vec<Uuid>,
    /// The type's content.
    #[serde(default)]
    pub content: BTreeMap<String, Value>,
    /// What the message shares (files, media, contacts, spaces); its files are hosted on the sender's server.
    #[serde(default)]
    pub items: Vec<Shareable>,
    /// Identities of other networks the message speaks for or names (a bridge's `from`); they never replace `from`.
    #[serde(default)]
    pub aliases: Vec<MessageAlias>,
    /// The standing that proves the sender's session after the account is deleted.
    pub standing: Option<Standing>,
    /// Passes that reach the other recipients in this thread.
    #[serde(default)]
    pub passes: Vec<SharedPass>,
}

impl Message {
    /// The files it carries.
    #[must_use]
    pub fn attachments(&self) -> Vec<&FileReference> {
        Shareable::all_references(&self.items)
    }

    /// The content decoded as a type.
    ///
    /// # Errors
    ///
    /// Fails when the content does not have the shape of `T`.
    pub fn content_as<T: serde::de::DeserializeOwned>(&self) -> crate::Result<T> {
        let map = Value::Map(
            self.content
                .iter()
                .map(|(k, v)| (Value::from(k.as_str()), v.clone()))
                .collect(),
        );
        crate::encoding::from_value(map)
    }
}

/// Says when a message was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadReceipt {
    /// The message.
    pub message_uuid: Uuid,
    /// When it was read, in milliseconds since the Unix epoch.
    pub read: i64,
}

impl ReadReceipt {
    /// Whether it names a message and a time.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        !self.message_uuid.is_nil() && self.read > 0
    }
}

/// A sealed summary (what an inbox listing shows before the body is read).
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageSummary {
    /// What kind of message it is.
    #[serde(rename = "type")]
    pub kind: InboxMessageType,
    /// The sender.
    pub from: PeerAddress,
    /// The subject, may be `None`.
    pub subject: Option<String>,
    /// When it happened, in milliseconds since the Unix epoch.
    pub time: i64,
    /// The start of the text, may be `None`.
    pub snippet: Option<String>,
    /// The number of attachments.
    #[serde(default)]
    pub attachments: i64,
    /// The thread the message belongs to (16 bytes), the message id of its first message.
    pub thread_uuid: Option<Uuid>,
    /// The message (16 bytes).
    pub message_uuid: Option<Uuid>,
    /// What a share carries.
    pub shared: Option<SharedCategory>,
    /// The sender's contact reach pass, handed with the first message it writes the recipient.
    pub pass: Option<ReachPass>,
    /// How important the sender calls it.
    pub importance: Option<Importance>,
}
