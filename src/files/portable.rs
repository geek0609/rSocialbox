//! Portable files: mail, posts and chat messages saved to be checked without a server.
//!
//! Each holds the exact bytes its authors signed and the account logs that vouch for the signers, so any client can
//! check it.

use crate::crypto::{TypedKey, hash};
use crate::encoding::schema::MAX_UNPACKED;
use crate::encoding::{Bytes, Encoding, Value, decode_typed};
use crate::error::{Error, Result};
use crate::files::{FileBlob, FileKey, SocialboxFile};
use crate::objects::{
    AccountLogEntry, AccountState, BoardContent, BoardItem, BoardItemType, ChatContent,
    ChatMessage, ChatMessageType, ChatType, FileReference, InboxStamp, Message, MessageSummary,
    PeerAddress, Signed, SpaceAddress,
};
use crate::protocol::now_ms;
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;

/// Mime type of a mail file.
pub const MAIL_MIME: &str = "socialbox/mail";
/// Mime type of a post file.
pub const POST_MIME: &str = "socialbox/x-post";
/// Mime type of a chat file.
pub const CHAT_MIME: &str = "socialbox/x-chat";

/// An author's account log, which vouches for the sessions that signed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuthorProof {
    /// The author's address.
    pub address: PeerAddress,
    /// The author's log entries, up to the ones that show the signing session.
    #[serde(default)]
    pub entries: Vec<AccountLogEntry>,
}

impl AuthorProof {
    /// The replayed account (`None` if the log does not check out).
    #[must_use]
    pub fn state(&self) -> Option<AccountState> {
        AccountState::replay(self.address.clone(), &self.entries)
            .ok()
            .filter(|s| s.seq() >= 0 && s.is_known_address(&self.address))
    }

    /// Whether a session of the account vouches for what it signed at a time. Once revoked, a retired session counts up
    /// to its revocation and a compromised one not at all.
    #[must_use]
    pub fn vouches(&self, signer: &TypedKey, time: i64) -> bool {
        self.state()
            .and_then(|s| {
                s.session(signer)
                    .map(|session| session.vouches_for(time, crate::protocol::now_ms()))
            })
            .unwrap_or(false)
    }

    /// The proof of an author.
    #[must_use]
    pub fn of<'a>(proofs: &'a [AuthorProof], author: &PeerAddress) -> Option<&'a AuthorProof> {
        proofs.iter().find(|p| p.address == *author)
    }

    fn vouched(proofs: &[AuthorProof], author: &PeerAddress, signer: &TypedKey, time: i64) -> bool {
        Self::of(proofs, author).is_some_and(|p| p.vouches(signer, time))
    }
}

/// A file a portable file carries: its reference and (when embedded) its plaintext.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmbeddedFile {
    /// The file's reference, as the message carried it.
    pub reference: FileReference,
    /// The file's plaintext, `None` when it was left out.
    pub data: Option<Bytes>,
}

impl EmbeddedFile {
    /// Whether its data is there and of the referenced size.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.data
            .as_ref()
            .is_some_and(|d| d.0.len() as i64 == self.reference.size)
    }
}

fn sha_matches(data: &[u8], sha: &[u8]) -> bool {
    hash(data)[..] == *sha
}

/// A saved mail: the exact bytes its sender signed, with proofs to check them offline.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MailFile {
    /// The account the mail was delivered to.
    pub recipient: PeerAddress,
    /// The server it came from.
    pub origin: Option<String>,
    /// When it was received.
    #[serde(default)]
    pub received: i64,
    /// The signed summary bytes.
    pub summary: Bytes,
    /// The sender's stamp.
    pub stamp: Option<InboxStamp>,
    /// The signed message bytes.
    pub message: Bytes,
    /// Whether the sender was verified when it arrived.
    #[serde(default)]
    pub verified: bool,
    /// When it was saved.
    #[serde(default)]
    pub exported: i64,
    /// The attachments, embedded when asked for.
    #[serde(default)]
    pub files: Vec<EmbeddedFile>,
    /// The account logs that show who signed the mail.
    #[serde(default)]
    pub authors: Vec<AuthorProof>,
}

impl MailFile {
    /// The summary.
    ///
    /// # Errors
    ///
    /// Fails when the stored summary is not a valid message summary.
    pub fn decode_summary(&self) -> Result<MessageSummary> {
        crate::encoding::schema::decode_typed(
            "objects/inbox.capnp:MessageSummary",
            &self.summary.0,
            MAX_PLAINTEXT,
        )
    }

    /// The message.
    ///
    /// # Errors
    ///
    /// Fails when the stored message is not a valid message.
    pub fn decode_message(&self) -> Result<Message> {
        crate::encoding::schema::decode_typed(
            "objects/inbox.capnp:Message",
            &self.message.0,
            MAX_PLAINTEXT,
        )
    }

    /// Whether it is what its sender signed.
    #[must_use]
    pub fn check(&self) -> bool {
        self.is_signed()
            && self.stamp.as_ref().is_some_and(|stamp| {
                AuthorProof::vouched(&self.authors, &stamp.sender, &stamp.signer, stamp.time)
            })
    }

    /// Whether a file from this account's own archive may be read. A host has no account log that could vouch for its
    /// key, so its mail opens without one. That proves nothing of the sender: only [`Self::check`] does.
    #[must_use]
    pub(crate) fn check_kept(&self) -> bool {
        let of_host = self.stamp.as_ref().is_some_and(|s| s.sender.is_host());
        self.check() || (of_host && self.is_signed())
    }

    /// Whether the stamp's signature covers these bytes and they agree with it. Says nothing of who holds the key.
    fn is_signed(&self) -> bool {
        let Some(stamp) = &self.stamp else {
            return false;
        };
        if !stamp.verify_signature()
            || stamp.recipient != self.recipient
            || !sha_matches(&self.summary.0, &stamp.summary_sha256.0)
            || !sha_matches(&self.message.0, &stamp.body_sha256.0)
        {
            return false;
        }
        let (Ok(summary), Ok(message)) = (self.decode_summary(), self.decode_message()) else {
            return false;
        };
        stamp.sender == summary.from
            && stamp.sender == message.from
            && stamp.message_uuid == message.message_uuid
            && message.kind == summary.kind
            && self.files.iter().all(|f| {
                f.is_well_formed()
                    && message
                        .attachments()
                        .iter()
                        .any(|r| r.file_uuid == f.reference.file_uuid)
            })
    }
}

/// A saved message: its signed bytes and, when edited, the edit's.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedChatMessage {
    /// The signed message.
    pub message: Bytes,
    /// Its content (absent when edited).
    pub content: Option<Bytes>,
    /// The signed edit.
    pub edit: Option<Bytes>,
    /// The edit's content.
    pub edit_content: Option<Bytes>,
}

/// Saved chat messages: the exact bytes their authors signed, with proofs to check them offline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatFile {
    /// The chat's address.
    pub chat: String,
    /// What kind of chat it is.
    #[serde(rename = "type")]
    pub kind: ChatType,
    /// The messages, oldest first.
    #[serde(default)]
    pub messages: Vec<SignedChatMessage>,
    /// The account logs that show who signed the messages.
    #[serde(default)]
    pub authors: Vec<AuthorProof>,
    /// The files the messages carry, embedded when asked for.
    #[serde(default)]
    pub files: Vec<EmbeddedFile>,
    /// When it was saved.
    #[serde(default)]
    pub exported: i64,
}

const MAX_PLAINTEXT: usize = MAX_UNPACKED;

/// Decodes the newest of a saved content and its edit's, Cap'n Proto encoded as the struct `name`.
fn content_of<T: serde::de::DeserializeOwned>(
    name: &str,
    content: &Option<Bytes>,
    edit_content: &Option<Bytes>,
) -> Option<T> {
    edit_content
        .as_ref()
        .or(content.as_ref())
        .filter(|b| !b.0.is_empty())
        .and_then(|b| crate::encoding::schema::decode_typed(name, &b.0, MAX_PLAINTEXT).ok())
}

impl ChatFile {
    /// A message's (newest) content.
    #[must_use]
    pub fn content_of(signed: &SignedChatMessage) -> Option<ChatContent> {
        content_of(
            "objects/chats.capnp:ChatContent",
            &signed.content,
            &signed.edit_content,
        )
    }

    /// Whether every message is what its author signed.
    pub fn check(&self) -> bool {
        !self.messages.is_empty()
            && self
                .messages
                .iter()
                .all(|s| self.check_one(s).unwrap_or(false))
            && self.files.iter().all(EmbeddedFile::is_well_formed)
    }

    fn check_one(&self, signed: &SignedChatMessage) -> Result<bool> {
        let message: ChatMessage = decode_typed(Encoding::Msgpack, &signed.message.0)?;
        let content_ok = match &signed.content {
            None => signed.edit.is_some(),
            Some(c) => sha_matches(&c.0, &message.content_sha256.0),
        };
        if message.chat != self.chat
            || message.kind != ChatMessageType::Message
            || !message.verify_signature()
            || !content_ok
            || !AuthorProof::vouched(
                &self.authors,
                &message.author,
                &message.signer,
                message.time,
            )
        {
            return Ok(false);
        }
        let Some(edit) = &signed.edit else {
            return Ok(true);
        };
        let edit: ChatMessage = decode_typed(Encoding::Msgpack, &edit.0)?;
        Ok(edit.kind == ChatMessageType::Edit
            && edit.target_uuid == Some(message.message_uuid)
            && edit.author == message.author
            && edit.chat == self.chat
            && edit.verify_signature()
            && signed
                .edit_content
                .as_ref()
                .is_some_and(|c| sha_matches(&c.0, &edit.content_sha256.0))
            && AuthorProof::vouched(&self.authors, &edit.author, &edit.signer, edit.time))
    }
}

/// A saved board item: its signed bytes and, when edited, the edit's.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedBoardItem {
    /// The signed item.
    pub item: Bytes,
    /// Its content (absent when edited).
    pub content: Option<Bytes>,
    /// The signed edit.
    pub edit: Option<Bytes>,
    /// The edit's content.
    pub edit_content: Option<Bytes>,
}

/// A saved post and comments.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PostFile {
    /// The board the post belongs to.
    pub board: SpaceAddress,
    /// Whether the board is private.
    #[serde(default)]
    pub secret: bool,
    /// Items (the post first).
    #[serde(default)]
    pub items: Vec<SignedBoardItem>,
    /// The account logs that show who signed the post and comments.
    #[serde(default)]
    pub authors: Vec<AuthorProof>,
    /// The files the post and comments carry, embedded when asked for.
    #[serde(default)]
    pub files: Vec<EmbeddedFile>,
    /// When it was saved.
    #[serde(default)]
    pub exported: i64,
}

impl PostFile {
    /// An item's (newest) content.
    #[must_use]
    pub fn content_of(signed: &SignedBoardItem) -> Option<BoardContent> {
        content_of(
            "objects/boards.capnp:BoardContent",
            &signed.content,
            &signed.edit_content,
        )
    }

    /// Whether every item is what its author signed.
    pub fn check(&self) -> bool {
        !self.items.is_empty()
            && self
                .items
                .iter()
                .all(|s| self.check_one(s).unwrap_or(false))
            && self.files.iter().all(EmbeddedFile::is_well_formed)
    }

    fn check_one(&self, signed: &SignedBoardItem) -> Result<bool> {
        let item: BoardItem = decode_typed(Encoding::Msgpack, &signed.item.0)?;
        let content_ok = match &signed.content {
            None => signed.edit.is_some(),
            Some(c) => sha_matches(&c.0, &item.content_sha256.0),
        };
        if item.board != self.board
            || !item.verify_signature()
            || !content_ok
            || !AuthorProof::vouched(&self.authors, &item.author, &item.signer, item.time)
        {
            return Ok(false);
        }
        let Some(edit) = &signed.edit else {
            return Ok(true);
        };
        let edit: BoardItem = decode_typed(Encoding::Msgpack, &edit.0)?;
        Ok(edit.kind == BoardItemType::Edit
            && edit.parent_uuid == Some(item.item_uuid)
            && edit.author == item.author
            && edit.verify_signature()
            && signed
                .edit_content
                .as_ref()
                .is_some_and(|c| sha_matches(&c.0, &edit.content_sha256.0))
            && AuthorProof::vouched(&self.authors, &edit.author, &edit.signer, edit.time))
    }
}

/// Any portable file: mail, a post or chat messages.
#[derive(Debug, Clone, PartialEq)]
#[allow(
    clippy::large_enum_variant,
    reason = "short-lived values that callers match on; boxing gains nothing"
)]
pub enum PortableFile {
    /// A saved mail.
    Mail(MailFile),
    /// A saved post with comments.
    Post(PostFile),
    /// Saved chat messages.
    Chat(ChatFile),
}

impl PortableFile {
    /// The MIME type the file is saved under.
    #[must_use]
    pub fn mime(&self) -> &'static str {
        match self {
            Self::Mail(_) => MAIL_MIME,
            Self::Post(_) => POST_MIME,
            Self::Chat(_) => CHAT_MIME,
        }
    }

    /// Whether it is what its authors signed.
    #[must_use]
    pub fn check(&self) -> bool {
        match self {
            Self::Mail(f) => f.check(),
            Self::Post(f) => f.check(),
            Self::Chat(f) => f.check(),
        }
    }

    /// The files embedded in it.
    #[must_use]
    pub fn files(&self) -> &[EmbeddedFile] {
        match self {
            Self::Mail(f) => &f.files,
            Self::Post(f) => &f.files,
            Self::Chat(f) => &f.files,
        }
    }

    /// The account logs that vouch for its authors.
    #[must_use]
    pub fn authors(&self) -> &[AuthorProof] {
        match self {
            Self::Mail(f) => &f.authors,
            Self::Post(f) => &f.authors,
            Self::Chat(f) => &f.authors,
        }
    }

    /// The file with other proofs of its authors.
    #[must_use]
    pub fn with_authors(mut self, authors: Vec<AuthorProof>) -> Self {
        match &mut self {
            Self::Mail(f) => f.authors = authors,
            Self::Post(f) => f.authors = authors,
            Self::Chat(f) => f.authors = authors,
        }
        self
    }

    fn files_mut(&mut self) -> &mut Vec<EmbeddedFile> {
        match self {
            Self::Mail(f) => &mut f.files,
            Self::Post(f) => &mut f.files,
            Self::Chat(f) => &mut f.files,
        }
    }

    /// Encodes it (attachments as blobs), sealed under a passphrase or in the clear.
    ///
    /// # Errors
    ///
    /// Fails when the file does not encode, or the passphrase is empty.
    pub fn to_bytes(&self, passphrase: Option<&str>) -> Result<Vec<u8>> {
        let mut stripped = self.clone();
        let mut blobs = Vec::new();
        for file in stripped.files_mut() {
            if let Some(data) = file.data.take() {
                blobs.push(FileBlob {
                    name: file.reference.file_uuid.to_string(),
                    content_type: Some(file.reference.content_type.clone()),
                    data: data.0,
                });
            }
        }
        let properties = vec![("exported".to_owned(), Value::from(now_ms()))];
        let mut container = match &stripped {
            Self::Mail(f) => SocialboxFile::of(MAIL_MIME, properties, f)?,
            Self::Post(f) => SocialboxFile::of(POST_MIME, properties, f)?,
            Self::Chat(f) => SocialboxFile::of(CHAT_MIME, properties, f)?,
        };
        container.blobs = blobs;
        container.to_bytes(
            &passphrase
                .map(|p| vec![FileKey::Password(p.into())])
                .unwrap_or_default(),
        )
    }

    /// Reads and checks a portable file.
    ///
    /// # Errors
    ///
    /// Fails when the bytes are not a Socialbox file, do not open with the passphrase, are of another type, or do not
    /// hold a well-formed portable file.
    pub fn read(bytes: &[u8], passphrase: Option<&str>) -> Result<Self> {
        let file = Self::parse(bytes, passphrase)?;
        if !file.check() {
            return Err(Error::crypto(
                "The file does not match what its authors signed",
            ));
        }
        Ok(file)
    }

    /// Reads a portable file without checking who signed it.
    pub(crate) fn parse(bytes: &[u8], passphrase: Option<&str>) -> Result<Self> {
        let key = passphrase.map(|p| FileKey::Password(p.into()));
        let container = SocialboxFile::from_bytes(bytes, key.as_ref())?;
        let malformed = |_| Error::invalid("Malformed portable file");
        let mut file = match container.mime.as_str() {
            MAIL_MIME => Self::Mail(container.object().map_err(malformed)?),
            POST_MIME => Self::Post(container.object().map_err(malformed)?),
            CHAT_MIME => Self::Chat(container.object().map_err(malformed)?),
            other => return Err(Error::invalid(format!("Not a portable file: {other}"))),
        };
        for embedded in file.files_mut() {
            let name = embedded.reference.file_uuid.to_string();
            embedded.data = container
                .blobs
                .iter()
                .find(|b| b.name == name)
                .map(|b| Bytes(b.data.clone()));
        }
        Ok(file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::AccountLogEntryType;

    #[test]
    fn rejects_other_files_and_empty_chats() {
        let other = SocialboxFile::of("socialbox/x-other", vec![], &1)
            .unwrap()
            .to_bytes(&[])
            .unwrap();
        assert!(PortableFile::read(&other, None).is_err());
        let chat = ChatFile {
            chat: "#main@coffee.com".into(),
            kind: ChatType::Public,
            messages: vec![],
            authors: vec![],
            files: vec![],
            exported: 1,
        };
        let bytes = PortableFile::Chat(chat).to_bytes(None).unwrap();
        assert!(PortableFile::read(&bytes, None).is_err());
    }

    #[test]
    fn mail_files_round_trip_and_reject_changes() {
        use crate::crypto::{KexKeyPair, SigningKeyPair};
        use crate::encoding::map;
        use crate::objects::InboxCategory;
        let sender = PeerAddress::parse("alice@coffee.com").unwrap();
        let recipient = PeerAddress::parse("bob@teapot.com").unwrap();
        let identity = crate::files::IdentityFile::generate(sender.clone());
        let mut state = AccountState::empty(sender.clone());
        let genesis = identity.genesis();
        state.apply(&genesis).unwrap();
        let recovery = AccountLogEntry::create(
            Some(&state),
            &sender,
            AccountLogEntryType::RecoveryKeySet,
            SigningKeyPair::generate().public_key().clone(),
            None,
            vec![],
            None,
            None,
            &identity.account_key,
        );
        state.apply(&recovery).unwrap();
        let session = SigningKeyPair::generate();
        let added = identity.add_session(
            &state,
            session.public_key(),
            KexKeyPair::generate().public_key(),
        );
        let message_uuid = crate::crypto::uuid_v7();
        let summary = crate::encoding::schema::encode(
            "objects/inbox.capnp:MessageSummary",
            &map([
                ("type", "mail".into()),
                ("from", sender.to_string().into()),
                ("time", Value::from(1)),
            ]),
        )
        .unwrap();
        let message = crate::encoding::schema::encode(
            "objects/inbox.capnp:Message",
            &map([
                ("type", "mail".into()),
                ("message_uuid", message_uuid.to_string().into()),
                ("from", sender.to_string().into()),
                ("time", Value::from(1)),
            ]),
        )
        .unwrap();
        let mut seen = state.clone();
        seen.apply(&added).unwrap();
        let witness = crate::objects::Witness {
            author: seen.head(),
            peer: None,
            author_size: 0,
            author_root: None,
            peer_size: 0,
            peer_root: None,
        };
        let stamp = InboxStamp::create(
            &sender,
            &recipient,
            crate::crypto::uuid_v7(),
            message_uuid,
            InboxCategory::Message,
            hash(&summary).to_vec(),
            hash(&message).to_vec(),
            now_ms(),
            Some(witness),
            &session,
        );
        let file = MailFile {
            recipient,
            origin: None,
            received: 2,
            summary: Bytes(summary),
            stamp: Some(stamp),
            message: Bytes(message),
            verified: true,
            exported: 3,
            files: vec![],
            authors: vec![AuthorProof {
                address: sender,
                entries: vec![genesis, recovery, added],
            }],
        };
        assert!(file.check());
        let bytes = PortableFile::Mail(file.clone())
            .to_bytes(Some("pass"))
            .unwrap();
        assert_eq!(
            PortableFile::read(&bytes, Some("pass")).unwrap(),
            PortableFile::Mail(file.clone())
        );
        let mut changed = file.clone();
        changed.message.0.push(0);
        assert!(!changed.check());
        let mut unvouched = file;
        unvouched.authors[0].entries.pop();
        assert!(!unvouched.check());
    }

    #[test]
    fn blobs_survive_the_container() {
        let mut file = SocialboxFile::of(CHAT_MIME, vec![], &"x").unwrap();
        file.blobs = vec![FileBlob {
            name: "a".into(),
            content_type: Some("text/plain".into()),
            data: vec![1; 70_000],
        }];
        let lock = FileKey::Secret {
            id: "archive:1".into(),
            key: vec![7; 32],
        };
        let read = SocialboxFile::from_bytes(
            &file.to_bytes(std::slice::from_ref(&lock)).unwrap(),
            Some(&lock),
        )
        .unwrap();
        assert_eq!(read.blobs, file.blobs);
    }
}
