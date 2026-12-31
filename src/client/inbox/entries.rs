//! Mailbox entries: what the device knows of each message, and its verification.

use super::SNIPPET_LENGTH;
use crate::client::files::Folder;
use crate::crypto::{TypedKey, hash, uuid_from_hash};
use crate::encoding::{Encoding, LpWriter, decode_typed, encode_typed};
use crate::error::{Error, Result};
use crate::files::portable::MailFile;
use crate::objects::{InboxCategory, InboxItem, InboxMessageType, InboxStamp, MessageSummary};
use crate::protocol::label;
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use uuid::Uuid;

/// Standard folders and flags.
pub mod mail_folder {
    use super::*;

    fn standard(name: &str) -> Uuid {
        uuid_from_hash(&hash(
            &LpWriter::label(label::INBOX_FOLDER).str(name).finish(),
        ))
    }

    macro_rules! folders {
        ($($fn_name:ident => $name:literal, $title:literal;)*) => {
            $(
                #[doc = concat!("The ", $title, " folder.")]
                pub fn $fn_name() -> Uuid {
                    standard($name)
                }
            )*
            /// Every standard folder, as the protocol names them.
            pub fn standard_folders() -> Vec<Folder> {
                vec![$(Folder { folder_uuid: $fn_name(), name: $title.into(), parent_uuid: None, created: 0, modified: 0 }),*]
            }
        };
    }

    folders! {
        inbox => "inbox", "Inbox";
        notifications => "notifications", "Notifications";
        invitations => "invitations", "Invitations";
        shared => "shared", "Shared";
        sent => "sent", "Sent";
        archive => "archive", "Archive";
        spam => "spam", "Spam";
        trash => "trash", "Trash";
    }

    /// Whether a folder is standard.
    #[must_use]
    pub fn is_standard(folder_uuid: &Uuid) -> bool {
        standard_folders()
            .iter()
            .any(|f| &f.folder_uuid == folder_uuid)
    }

    /// The message was read.
    pub const FLAG_SEEN: &str = "seen";
    /// The message is flagged for attention.
    pub const FLAG_FLAGGED: &str = "flagged";
    /// The message was answered.
    pub const FLAG_ANSWERED: &str = "answered";
    /// The message was forwarded.
    pub const FLAG_FORWARDED: &str = "forwarded";
    /// A read receipt was sent.
    pub const FLAG_RECEIPT: &str = "receipt";
    /// Prefix of the flag recording a notification answer.
    pub const ANSWER_PREFIX: &str = "answer:";
}

/// How far a message's sender was verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum VerificationStatus {
    Verified,
    /// The sender's account was deleted, and its server vouched for the session while it existed.
    Deleted,
    /// The sender's account no longer exists, and nothing proves who signed.
    AccountGone,
    KeyChanged,
    /// Another account holds the sender's address than the one seen there before, which was deleted rather than moved.
    /// Not a key change: the sender is a stranger until the user takes it as the contact.
    AccountReplaced,
    /// This device holds evidence that a server showed it two account logs, or a domain two histories, that cannot both
    /// be true. Only signed data it fetched itself counts, never what a sender claims.
    Forked,
    /// The sender's witness disagrees with what this account sees, and nothing proves which side lies. Shown against
    /// the sender, never blamed on a server.
    WitnessInvalid,
    Unavailable,
    Invalid,
}

/// The verification of a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageVerification {
    /// The outcome of the checks.
    pub status: VerificationStatus,
    /// Why, when not verified.
    pub reason: Option<String>,
    /// The key that signed it.
    pub signer: Option<TypedKey>,
    /// The sender's log seq it was checked against (-1 if none).
    pub log_seq: i64,
}

impl MessageVerification {
    pub(super) fn of(
        status: VerificationStatus,
        reason: impl Into<String>,
        signer: Option<&TypedKey>,
        log_seq: i64,
    ) -> Self {
        Self {
            status,
            reason: Some(reason.into()),
            signer: signer.cloned(),
            log_seq,
        }
    }

    /// Whether every check passed.
    #[must_use]
    pub fn is_verified(&self) -> bool {
        self.status == VerificationStatus::Verified
    }

    pub(super) fn invalid(reason: impl Into<String>, signer: Option<&TypedKey>) -> Self {
        Self {
            status: VerificationStatus::Invalid,
            reason: Some(reason.into()),
            signer: signer.cloned(),
            log_seq: -1,
        }
    }

    pub(super) fn unavailable(reason: impl Into<String>, signer: Option<&TypedKey>) -> Self {
        Self {
            status: VerificationStatus::Unavailable,
            reason: Some(reason.into()),
            signer: signer.cloned(),
            log_seq: -1,
        }
    }
}

/// An opened (not yet read) mailbox entry.
#[derive(Debug, Clone)]
pub struct MailboxEntry {
    /// The item as the server stores it.
    pub item: InboxItem,
    /// Its summary (none if it did not open).
    pub summary: Option<MessageSummary>,
    /// The sender's stamp, `None` until opened.
    pub stamp: Option<InboxStamp>,
    /// The key the message is sealed under, `None` until opened.
    pub message_key: Option<Vec<u8>>,
    /// How the message checked against its sender.
    pub verification: MessageVerification,
}

impl MailboxEntry {
    /// The name of its state record.
    #[must_use]
    pub fn state_name(&self) -> String {
        self.item.delivery_uuid.to_string()
    }

    /// Its category: the summary type's, or the server's.
    #[must_use]
    pub fn category(&self) -> InboxCategory {
        match self.summary.as_ref().map(|s| s.kind) {
            Some(kind)
                if kind != InboxMessageType::Unknown
                    && Some(kind.category()) == self.item.category =>
            {
                kind.category()
            }
            _ => self.item.category.unwrap_or(InboxCategory::Unknown),
        }
    }
}

/// Folder, flags and labels of an entry.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MailboxState {
    /// Folder (none: filed by rules).
    pub folder_uuid: Option<Uuid>,
    /// The flags set on the entry.
    #[serde(default)]
    pub flags: Vec<String>,
    /// The labels given to the entry.
    #[serde(default)]
    pub labels: Vec<String>,
}

impl MailboxState {
    /// Whether a flag is set.
    #[must_use]
    pub fn has_flag(&self, flag: &str) -> bool {
        self.flags.iter().any(|f| f == flag)
    }
}

pub(super) fn snippet(text: Option<&str>) -> Option<String> {
    let collapsed = text?.split_whitespace().collect::<Vec<_>>().join(" ");
    Some(collapsed.chars().take(SNIPPET_LENGTH).collect())
}

pub(super) fn msgpack<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    encode_typed(Encoding::Msgpack, value)
}

pub(super) fn answer_in(state: &MailboxState) -> Option<String> {
    state.flags.iter().find_map(|f| {
        f.strip_prefix(mail_folder::ANSWER_PREFIX)
            .map(str::to_owned)
    })
}

pub(super) fn with_answer(mut state: MailboxState, answer: Option<&str>) -> MailboxState {
    state
        .flags
        .retain(|f| !f.starts_with(mail_folder::ANSWER_PREFIX));
    if let Some(answer) = answer {
        for flag in [mail_folder::FLAG_ANSWERED, mail_folder::FLAG_SEEN] {
            if !state.has_flag(flag) {
                state.flags.push(flag.into());
            }
        }
        state
            .flags
            .push(format!("{}{answer}", mail_folder::ANSWER_PREFIX));
    }
    state
}

pub(super) fn decode_state(value: Option<&[u8]>) -> Result<MailboxState> {
    value.map_or(Ok(MailboxState::default()), |v| {
        decode_typed(Encoding::Msgpack, v)
    })
}

/// Whether an entry is a message only this device kept (the server no longer lists it).
#[must_use]
pub fn is_kept(entry: &MailboxEntry) -> bool {
    entry.item.key.is_none() && entry.item.summary.is_none() && entry.stamp.is_some()
}

/// The mailbox entry of a kept mail file.
///
/// # Errors
///
/// Fails when the file holds no stamp, or its summary or message does not decode.
pub fn entry_of(file: &MailFile) -> Result<MailboxEntry> {
    let stamp = file
        .stamp
        .clone()
        .ok_or_else(|| Error::crypto("The mail file has no stamp"))?;
    let item = InboxItem {
        item_uuid: stamp.delivery_uuid,
        delivery_uuid: stamp.delivery_uuid,
        generation: 0,
        key: None,
        summary: None,
        body_size: file.message.0.len() as i64,
        origin: file.origin.clone(),
        received: file.received,
        modseq: 0,
        deleted: false,
        category: Some(stamp.category),
        bot: stamp.sender.is_bot(),
        forgotten: false,
        pass_uuid: None,
        body: None,
        pass_scope: None,
    };
    let verification = if file.check() && file.verified {
        MessageVerification {
            status: VerificationStatus::Verified,
            reason: None,
            signer: Some(stamp.signer.clone()),
            log_seq: 0,
        }
    } else {
        MessageVerification {
            status: VerificationStatus::Unavailable,
            reason: Some("Kept on this device; it could not be rechecked".into()),
            signer: Some(stamp.signer.clone()),
            log_seq: 0,
        }
    };
    Ok(MailboxEntry {
        item,
        summary: Some(file.decode_summary()?),
        stamp: Some(stamp),
        message_key: None,
        verification,
    })
}
