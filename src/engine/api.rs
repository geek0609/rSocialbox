//! What an app sends to the engine and what comes back: requests, objects and updates.

use crate::client::inbox::{MailDraft, MailboxEntry, VerificationStatus};
use crate::encoding::{Bytes, Value};
use crate::objects::{
    Alias, AuthorStatus, Challenge, ChatContent, ChatMessage, ChatMessageView, DeliveryResult,
    DirectChat, Event, InboxCategory, MailContent, Message, MessageSummary, Peer, PeerAddress,
    UpdatePage,
};
use crate::protocol::TransportType;
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use std::collections::BTreeMap;
use std::path::PathBuf;
use uuid::Uuid;

/// A client (one account at a time) of a [`super::ClientManager`].
pub type ClientId = u32;

/// The app's number for a request, echoed in its response. 0 marks updates, so requests use other numbers.
pub type RequestId = u64;

/// One response or update.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Response {
    /// The client it is for.
    pub client_id: ClientId,
    /// The request it answers, 0 for an update.
    pub request_id: RequestId,
    /// The object the request produced.
    pub object: Object,
}

/// The key that seals the data directory: a random secret (from the system keychain, say) or a passphrase.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "@type", rename_all = "camelCase")]
pub enum DeviceKey {
    /// The data directory is sealed under a random key the caller keeps.
    Secret {
        /// The 32-byte key.
        key: Bytes,
    },
    /// The data directory is sealed under a key derived from a passphrase with Argon2id.
    Passphrase {
        /// The passphrase the key derives from.
        passphrase: String,
    },
}

impl std::fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Secret { .. } => "DeviceKey::Secret(..)",
            Self::Passphrase { .. } => "DeviceKey::Passphrase(..)",
        })
    }
}

/// How the engine reaches Socialbox servers. Kept, sealed, in the data directory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ConnectionSettings {
    /// The transports to try, in order. Empty means whatever the server offers.
    pub transports: Vec<TransportType>,
    /// A DNS server to ask instead of the system's.
    pub nameserver: Option<String>,
    /// A file of `domain TXT-record` lines answered before DNS (test servers).
    pub dns_overrides: Option<PathBuf>,
    /// Seconds before a call times out (5 to 300).
    pub timeout_seconds: u64,
}

impl Default for ConnectionSettings {
    fn default() -> Self {
        Self {
            transports: Vec::new(),
            nameserver: None,
            dns_overrides: None,
            timeout_seconds: 30,
        }
    }
}

/// The engine's settings for a client, sent first.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Parameters {
    /// The data directory. Every client of one app uses the same one.
    pub data_directory: PathBuf,
    /// The key that seals it.
    pub device_key: DeviceKey,
    /// The app's name, sent to servers.
    pub client_name: String,
    /// The app's version, sent to servers.
    pub client_version: String,
}

/// An account kept in the data directory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccountEntry {
    /// The account's address.
    pub address: PeerAddress,
    /// Its display name when last seen.
    pub display_name: Option<String>,
    /// When it was last signed in (ms).
    pub last_used: i64,
}

/// An update stream to follow, and from where.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StreamPosition {
    /// The stream, such as `inbox`, `direct` or a public space's address.
    pub stream: String,
    /// The `cursor` of the last page that was handled, or `None` to start from where the stream stands now.
    #[serde(default)]
    pub after: Option<i64>,
}

/// A mail of the mailbox, as listed.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MailEntry {
    /// The delivery, which [`Request::OpenMail`] takes.
    pub delivery_uuid: Uuid,
    /// The stored item, which the `inbox` methods take.
    pub item_uuid: Uuid,
    /// Its category.
    pub category: InboxCategory,
    /// When it arrived (ms).
    pub received: i64,
    /// Whether a bot sent it.
    pub bot: bool,
    /// How far its sender was verified. Anything but `verified` needs to be shown to the user.
    pub status: VerificationStatus,
    /// Why, when not verified.
    pub reason: Option<String>,
    /// What it is about, `None` when it did not open.
    pub summary: Option<MessageSummary>,
}

impl From<&MailboxEntry> for MailEntry {
    fn from(entry: &MailboxEntry) -> Self {
        Self {
            delivery_uuid: entry.item.delivery_uuid,
            item_uuid: entry.item.item_uuid,
            category: entry.category(),
            received: entry.item.received,
            bot: entry.item.bot,
            status: entry.verification.status,
            reason: entry.verification.reason.clone(),
            summary: entry.summary.clone(),
        }
    }
}

/// A mail with its content.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OpenedMail {
    /// The mail as listed.
    pub entry: MailEntry,
    /// The message, with only the items that passed the checks.
    pub message: Message,
    /// The content of a mail, `None` for other kinds of message.
    pub mail: Option<MailContent>,
}

/// What sending a mail did.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MailSent {
    /// The message.
    pub message_uuid: Uuid,
    /// The sender's own copy.
    pub sent_delivery_uuid: Uuid,
    /// The outcome of each delivery.
    pub results: Vec<DeliveryResult>,
}

/// A direct chat, without its keys.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DirectChatEntry {
    /// The chat.
    pub chat_uuid: Uuid,
    /// The other account.
    pub peer: PeerAddress,
    /// `pending`, `active`, `declined` or `closed`.
    pub state: String,
    /// Whether this account started it.
    pub initiator: bool,
    /// When it was created (ms).
    pub created: i64,
    /// Who of another network the peer speaks for.
    pub alias: Option<Alias>,
}

impl From<&DirectChat> for DirectChatEntry {
    fn from(chat: &DirectChat) -> Self {
        Self {
            chat_uuid: chat.chat_uuid,
            peer: chat.peer.clone(),
            state: chat.state.clone(),
            initiator: chat.initiator,
            created: chat.created,
            alias: chat.alias.clone(),
        }
    }
}

/// A chat message with its content, newest edit and reactions.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatMessageEntry {
    /// The signed message.
    pub message: ChatMessage,
    /// Its content (of the newest edit), `None` once deleted.
    pub content: Option<ChatContent>,
    /// The newest edit.
    pub edit: Option<ChatMessage>,
    /// Its position in the chat.
    pub seq: i64,
    /// Whether its author deleted it.
    pub deleted: bool,
    /// How many reacted, by emoji.
    pub reactions: BTreeMap<String, i64>,
    /// How far its author was verified.
    pub author: Option<AuthorStatus>,
}

impl ChatMessageEntry {
    /// The entry of a view, `None` for a service message.
    pub(crate) fn of(view: ChatMessageView) -> Option<Self> {
        Some(Self {
            message: view.message?,
            content: view.content,
            edit: view.edit,
            seq: view.seq,
            deleted: view.deleted,
            reactions: view.reactions,
            author: view.author,
        })
    }
}

/// Where a client is in signing in. Pushed as [`Object::UpdateAccountState`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "@type", rename_all = "camelCase")]
pub enum AccountState {
    /// Waiting for [`Request::SetParameters`].
    WaitParameters,
    /// Waiting for an account: [`Request::UseAccount`], [`Request::SignIn`] or [`Request::CreateAccount`].
    WaitAccount,
    /// Connecting to the account's server.
    Connecting {
        /// The account signing in.
        address: PeerAddress,
    },
    /// The server asks something: answer with [`Request::AnswerChallenge`].
    WaitChallenge {
        /// The challenge the server asks to be answered next.
        challenge: Challenge,
    },
    /// The account is signed in and its session is open.
    Ready {
        /// The signed-in account.
        address: PeerAddress,
    },
    /// Closed. The client takes no more requests.
    Closed,
}

/// A request to a client.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "@type", rename_all = "camelCase")]
pub enum Request {
    /// Opens the data directory. Answered with [`Object::Ok`].
    SetParameters(Parameters),
    /// The accounts in the data directory, most recently used first. Answered with [`Object::Accounts`].
    ListAccounts,
    /// The connection settings. Answered with [`Object::ConnectionSettings`].
    GetConnectionSettings,
    /// Changes the connection settings for the next connection. Answered with [`Object::Ok`].
    SetConnectionSettings {
        /// The settings every connection uses.
        settings: ConnectionSettings,
    },
    /// Asks an address's server about it before signing in. Answered with [`Object::AddressProbe`].
    ProbeAddress {
        /// The address to ask about.
        address: PeerAddress,
    },
    /// Signs in to an account in the data directory: its saved session, else its kept account key.
    UseAccount {
        /// The account to sign in.
        address: PeerAddress,
    },
    /// Signs in with an identity file (`.sbkey`) and keeps it in the data directory.
    SignIn {
        /// The identity file's bytes.
        identity: Bytes,
        /// Its passphrase, if sealed.
        passphrase: Option<String>,
    },
    /// Makes a recovery code for a new account. Show it before [`Request::CreateAccount`]; nothing keeps it. Answered
    /// with [`Object::RecoveryCode`].
    NewRecoveryCode,
    /// Makes a new account key and registers the account.
    CreateAccount {
        /// The address to register.
        address: PeerAddress,
        /// The recovery code the user wrote down, the only way back into the account when its key is lost.
        recovery_code: String,
    },
    /// Answers the pending challenge; `None` skips an optional one.
    AnswerChallenge {
        /// The answer, or `None` to skip an optional challenge.
        answer: Option<String>,
    },
    /// The signed-in account. Answered with [`Object::Peer`].
    GetMe,
    /// The kept account key as an identity file, sealed under a passphrase or open without one. Answered with
    /// [`Object::File`].
    ExportIdentity {
        /// The passphrase to seal the file under, `None` for an open file.
        passphrase: Option<String>,
    },
    /// Calls a method of the protocol by its name, as the signed-in account. The arguments and the result are as the
    /// protocol defines them: sealed content is neither opened nor sealed. Answered with [`Object::MethodResult`].
    CallMethod {
        /// The method's name, such as `ping`.
        method: String,
        /// Its arguments by name, `None` for a method without any.
        #[serde(default)]
        arguments: Option<Value>,
    },
    /// Follows update streams until the client logs out or closes, in place of those it followed before: every page is
    /// pushed once and in order, also after a reconnect. Answered with [`Object::Ok`].
    FollowUpdates {
        /// The streams. `None` follows the account's own from where they stand now, and an empty list stops.
        #[serde(default)]
        streams: Option<Vec<StreamPosition>>,
    },
    /// Reads what changed in the mailbox since the last call of this client, everything the first time. Answered with
    /// [`Object::MailEntries`].
    SyncMail,
    /// The mailbox as of the last [`Request::SyncMail`]. Answered with [`Object::MailEntries`].
    ListMail,
    /// Opens a mail of the mailbox. Answered with [`Object::OpenedMail`].
    OpenMail {
        /// The mail's delivery.
        delivery_uuid: Uuid,
    },
    /// Seals and sends a mail. Answered with [`Object::MailSent`].
    SendMail {
        /// The mail.
        draft: Box<MailDraft>,
    },
    /// Accepts or declines a chat invitation that came by mail. Answered with [`Object::ChatAnswered`].
    AnswerChatInvitation {
        /// The invitation's delivery.
        delivery_uuid: Uuid,
        /// Whether to join.
        accept: bool,
    },
    /// Starts a direct chat, or returns the open one. Answered with [`Object::DirectChat`].
    StartDirectChat {
        /// The other account.
        peer: PeerAddress,
    },
    /// The account's direct chats. Answered with [`Object::DirectChats`].
    ListDirectChats,
    /// A direct chat with its newest messages. Answered with [`Object::DirectChatView`].
    GetDirectChat {
        /// The chat.
        chat_uuid: Uuid,
    },
    /// Takes in what arrived in direct chats, and keeps it in the data directory before the server forgets it. Answered
    /// with [`Object::ChatMessages`]: the messages that are new, edited, deleted or reacted to.
    SyncDirectChats,
    /// Seals and sends a direct message. Answered with [`Object::ChatMessage`].
    SendDirectMessage {
        /// The chat.
        chat_uuid: Uuid,
        /// The content.
        content: Box<ChatContent>,
        /// The message it answers.
        #[serde(default)]
        reply_to: Option<Uuid>,
    },
    /// Ends the session on the server and forgets it. The account key and local history stay.
    LogOut,
    /// Removes an account from the data directory: its session, account key and local history. Not the signed-in one.
    RemoveAccount {
        /// The account to remove.
        address: PeerAddress,
    },
    /// Saves the session and closes the client.
    Close,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // some carry a key, a passphrase or a code, so only the kind
        f.write_str(match self {
            Self::SetParameters(_) => "SetParameters(..)",
            Self::ListAccounts => "ListAccounts",
            Self::GetConnectionSettings => "GetConnectionSettings",
            Self::SetConnectionSettings { .. } => "SetConnectionSettings(..)",
            Self::ProbeAddress { .. } => "ProbeAddress(..)",
            Self::UseAccount { .. } => "UseAccount(..)",
            Self::SignIn { .. } => "SignIn(..)",
            Self::NewRecoveryCode => "NewRecoveryCode",
            Self::CreateAccount { .. } => "CreateAccount(..)",
            Self::AnswerChallenge { .. } => "AnswerChallenge(..)",
            Self::GetMe => "GetMe",
            Self::ExportIdentity { .. } => "ExportIdentity(..)",
            Self::CallMethod { .. } => "CallMethod(..)",
            Self::FollowUpdates { .. } => "FollowUpdates(..)",
            Self::SyncMail => "SyncMail",
            Self::ListMail => "ListMail",
            Self::OpenMail { .. } => "OpenMail(..)",
            Self::SendMail { .. } => "SendMail(..)",
            Self::AnswerChatInvitation { .. } => "AnswerChatInvitation(..)",
            Self::StartDirectChat { .. } => "StartDirectChat(..)",
            Self::ListDirectChats => "ListDirectChats",
            Self::GetDirectChat { .. } => "GetDirectChat(..)",
            Self::SyncDirectChats => "SyncDirectChats",
            Self::SendDirectMessage { .. } => "SendDirectMessage(..)",
            Self::LogOut => "LogOut",
            Self::RemoveAccount { .. } => "RemoveAccount(..)",
            Self::Close => "Close",
        })
    }
}

/// A result or an update.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "@type", rename_all = "camelCase")]
pub enum Object {
    /// The request succeeded and has nothing to return.
    Ok,
    /// The request failed.
    Error {
        /// The protocol error code, or -1 for a local failure.
        code: i64,
        /// What went wrong, for people to read.
        message: String,
    },
    /// A fresh recovery code, for the user to write down.
    RecoveryCode {
        /// The code as it is shown.
        code: String,
    },
    /// The accounts in the data directory.
    Accounts {
        /// Most recently used first.
        accounts: Vec<AccountEntry>,
    },
    /// The connection settings in use.
    ConnectionSettings {
        /// The settings every connection uses.
        settings: ConnectionSettings,
    },
    /// What a server says about an address.
    AddressProbe {
        /// Whether the account exists.
        exists: bool,
        /// Its display name, when it exists.
        display_name: Option<String>,
        /// Whether the server registers new accounts.
        registration_open: bool,
        /// Whether the server registers accounts that have an invitation code, while it is not open to everyone.
        registration_invitation: bool,
        /// What the server says about itself, its public profile as `host@domain`.
        server: Option<Peer>,
        /// Whether the server's host keys were pinned just now.
        first_contact: bool,
        /// Whether the data directory keeps this account's key.
        key_kept: bool,
    },
    /// A peer's resolved information.
    Peer(Peer),
    /// The bytes of a file.
    File {
        /// The file's bytes.
        data: Bytes,
    },
    /// What a method answered.
    MethodResult {
        /// The result as the protocol defines it.
        value: Value,
    },
    /// Mail of the mailbox, newest last.
    MailEntries {
        /// The mail.
        entries: Vec<MailEntry>,
    },
    /// A mail with its content.
    OpenedMail(Box<OpenedMail>),
    /// What sending a mail did.
    MailSent(MailSent),
    /// An invitation was answered.
    ChatAnswered {
        /// The joined chat, `None` when declined.
        chat: Option<String>,
    },
    /// A direct chat.
    DirectChat(DirectChatEntry),
    /// The account's direct chats.
    DirectChats {
        /// The chats.
        chats: Vec<DirectChatEntry>,
    },
    /// A direct chat with its messages.
    DirectChatView {
        /// The chat.
        chat: DirectChatEntry,
        /// Its newest messages, oldest first.
        messages: Vec<ChatMessageEntry>,
        /// The newest message each side read, by address.
        read_markers: BTreeMap<String, Uuid>,
    },
    /// Messages of direct chats.
    ChatMessages {
        /// The messages.
        messages: Vec<ChatMessageEntry>,
    },
    /// A message that was sent.
    ChatMessage {
        /// The signed message.
        message: ChatMessage,
    },
    /// The next page of a followed stream.
    UpdatePage(UpdatePage),
    /// An event of the signed-in account.
    UpdateEvent {
        /// The event.
        event: Event,
    },
    /// A followed stream started over: whatever was derived from it must be read again.
    UpdateStreamReset {
        /// The stream.
        stream: String,
    },
    /// The client's sign-in state changed.
    UpdateAccountState {
        /// The account's new state.
        state: AccountState,
    },
    /// The server took or refused the last challenge answer.
    UpdateChallengeAnswered {
        /// Whether it was accepted.
        accepted: bool,
    },
}

impl std::fmt::Debug for Object {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ok => f.write_str("Ok"),
            Self::Error { code, message } => f
                .debug_struct("Error")
                .field("code", code)
                .field("message", message)
                .finish(),
            // the code opens the account, and a file may be its open key
            Self::RecoveryCode { .. } => f.write_str("RecoveryCode(..)"),
            Self::File { data } => write!(f, "File({} bytes)", data.len()),
            Self::Accounts { accounts } => f.debug_tuple("Accounts").field(accounts).finish(),
            Self::ConnectionSettings { settings } => {
                f.debug_tuple("ConnectionSettings").field(settings).finish()
            }
            Self::AddressProbe { exists, .. } => f
                .debug_struct("AddressProbe")
                .field("exists", exists)
                .finish_non_exhaustive(),
            Self::Peer(peer) => f.debug_tuple("Peer").field(peer).finish(),
            Self::MethodResult { .. } => f.write_str("MethodResult(..)"),
            // what people wrote each other stays out of logs
            Self::MailEntries { entries } => write!(f, "MailEntries({})", entries.len()),
            Self::OpenedMail(_) => f.write_str("OpenedMail(..)"),
            Self::MailSent(_) => f.write_str("MailSent(..)"),
            Self::ChatAnswered { .. } => f.write_str("ChatAnswered(..)"),
            Self::DirectChat(_) => f.write_str("DirectChat(..)"),
            Self::DirectChats { chats } => write!(f, "DirectChats({})", chats.len()),
            Self::DirectChatView { .. } => f.write_str("DirectChatView(..)"),
            Self::ChatMessages { messages } => write!(f, "ChatMessages({})", messages.len()),
            Self::ChatMessage { .. } => f.write_str("ChatMessage(..)"),
            Self::UpdatePage(page) => f
                .debug_struct("UpdatePage")
                .field("stream", &page.stream)
                .field("cursor", &page.cursor)
                .finish_non_exhaustive(),
            Self::UpdateEvent { .. } => f.write_str("UpdateEvent(..)"),
            Self::UpdateStreamReset { stream } => {
                f.debug_tuple("UpdateStreamReset").field(stream).finish()
            }
            Self::UpdateAccountState { state } => {
                f.debug_tuple("UpdateAccountState").field(state).finish()
            }
            Self::UpdateChallengeAnswered { accepted } => f
                .debug_tuple("UpdateChallengeAnswered")
                .field(accepted)
                .finish(),
        }
    }
}

impl Object {
    /// The error object of a failure.
    #[must_use]
    pub fn error(error: &crate::Error) -> Self {
        Object::Error {
            code: error.standard().map_or(-1, |e| e.code()),
            message: error.to_string(),
        }
    }
}
