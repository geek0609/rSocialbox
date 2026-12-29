//! Bot objects (`bots` function set).

use super::{
    AccountLogHead, HostKey, MAX_GRANT_SCOPE, MAX_GRANT_SCOPES, PeerAddress, SpacePermission,
};
use crate::crypto::{HASH_LENGTH, TypedKey};
use crate::encoding::Bytes;
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;

/// What a bot may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum BotFeature {
    Inbox,
    Notifications,
    DirectChats,
    Groups,
    Boards,
    Files,
    Remote,
    Admin,
    Aliases,
    Calls,
    #[serde(other)]
    Unknown,
}

/// A bot command.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BotCommand {
    /// The command's name, 1 to 32 characters of `[a-z0-9_]`.
    pub command: String,
    /// Description, at most 256 characters.
    pub description: Option<String>,
}

impl BotCommand {
    /// Whether the command is well formed.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        (1..=32).contains(&self.command.len())
            && self
                .command
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            && super::is_optional_label(self.description.as_deref(), 256)
    }
}

/// What a bot asks for, shown when resolving it. It is a request and gives the bot nothing: whoever adds the bot to a
/// space or trusts it decides what to give.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BotRequirements {
    /// The administrator permissions it asks for in a space.
    #[serde(default)]
    pub permissions: Vec<SpacePermission>,
    /// The scopes it asks for in a user's trust grant, by name.
    #[serde(default)]
    pub scopes: Vec<String>,
}

impl BotRequirements {
    /// Whether every permission and scope is known by name and named once.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        let once = |i: usize| !self.permissions[..i].contains(&self.permissions[i]);
        !self.permissions.contains(&SpacePermission::Unknown)
            && (0..self.permissions.len()).all(once)
            && self.scopes.len() <= MAX_GRANT_SCOPES
            && (0..self.scopes.len()).all(|i| !self.scopes[..i].contains(&self.scopes[i]))
            && self.scopes.iter().all(|s| {
                (1..=MAX_GRANT_SCOPE).contains(&s.len())
                    && s.bytes()
                        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
            })
    }
}

/// What resolving a bot shows.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BotProfile {
    /// The features it has, allowed by its server and enabled by its owner.
    #[serde(default)]
    pub features: Vec<BotFeature>,
    /// The commands it answers.
    #[serde(default)]
    pub commands: Vec<BotCommand>,
    /// Who holds its account key, `server` (its server can act as the bot).
    pub custody: Option<String>,
    /// What it asks for.
    #[serde(default)]
    pub requirements: BotRequirements,
}

/// A bot as its owner sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BotInfo {
    /// The bot.
    pub address: PeerAddress,
    /// The features its owner enabled.
    #[serde(default)]
    pub enabled: Vec<BotFeature>,
    /// Features the server allows.
    #[serde(default)]
    pub features: Vec<BotFeature>,
    /// The commands it answers.
    #[serde(default)]
    pub commands: Vec<BotCommand>,
    /// Issued key signing keys.
    #[serde(default)]
    pub keys: Vec<TypedKey>,
    /// When it was created, in milliseconds since the Unix epoch.
    pub created: i64,
    /// What it asks for.
    #[serde(default)]
    pub requirements: BotRequirements,
}

/// A bot's key file contents: the session keys a bot program signs in with.
#[skip_serializing_none]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BotKey {
    /// The bot.
    pub address: PeerAddress,
    /// Session signing key, `ml-dsa-65:<seed>`.
    pub signing_key: String,
    /// Session kex key, `x25519-mlkem768:<seed>`.
    pub kex_key: String,
    /// The server's host keys.
    #[serde(default)]
    pub host_keys: Vec<HostKey>,
    /// The bot's log head.
    pub log_head: Option<AccountLogHead>,
    /// When it was created, in milliseconds since the Unix epoch.
    pub created: i64,
}

impl std::fmt::Debug for BotKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BotKey")
            .field("address", &self.address)
            .field("created", &self.created)
            .finish_non_exhaustive()
    }
}

/// The answer of `botsCreate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BotCreated {
    /// The bot.
    pub bot: BotInfo,
    /// Its first key file.
    pub key: BotKey,
}

/// A press of a bot's button (`bots.press` event): who pressed which action on which content.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ButtonPress {
    /// The account that pressed, named by the bot's server from the session.
    pub presser: Option<PeerAddress>,
    /// The button's `action`.
    pub action: String,
    /// The mail, chat message or board item the button is on.
    pub message_uuid: uuid::Uuid,
    /// The direct chat, `None` otherwise.
    pub chat_uuid: Option<uuid::Uuid>,
    /// The public group chat or board, `None` otherwise.
    pub space: Option<String>,
    /// The hash of the content the button was in, for messages of a chat or space, whose text its author can edit.
    pub content_sha256: Option<Bytes>,
}

impl ButtonPress {
    /// Whether the press is well formed: an action, a message, and at most one of a direct chat or a public space.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        super::validate::text(&self.action, super::markup::MAX_ACTION)
            && !self.message_uuid.is_nil()
            && (self.chat_uuid.is_none() || self.space.is_none())
            && self.chat_uuid.is_none_or(|u| !u.is_nil())
            && self
                .space
                .as_deref()
                .is_none_or(|s| Self::public_space(s).is_some())
            && match &self.content_sha256 {
                None => self.chat_uuid.is_none() && self.space.is_none(),
                Some(hash) => {
                    hash.len() == HASH_LENGTH && (self.chat_uuid.is_some() || self.space.is_some())
                }
            }
    }

    /// The feature the bot needs for the content pressed on.
    #[must_use]
    pub fn feature(&self) -> BotFeature {
        match (&self.chat_uuid, &self.space) {
            (Some(_), _) => BotFeature::DirectChats,
            (None, None) => BotFeature::Inbox,
            (None, Some(s)) if s.starts_with('#') => BotFeature::Groups,
            (None, Some(_)) => BotFeature::Boards,
        }
    }

    /// The public group chat or board a space names, `None` for a private or malformed one.
    #[must_use]
    pub fn public_space(space: &str) -> Option<super::SpaceAddress> {
        super::SpaceAddress::parse(space)
            .ok()
            .filter(|a| !a.is_private())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requirements_name_each_thing_once() {
        let of = |permissions: &[SpacePermission], scopes: &[&str]| {
            BotRequirements {
                permissions: permissions.to_vec(),
                scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
            }
            .is_well_formed()
        };
        use SpacePermission::{Moderate, Pin, Promote, Unknown};
        assert!(of(&[], &[]) && of(&[Pin, Promote], &["chats", "contact"]));
        assert!(!of(&[Unknown], &[]) && !of(&[Moderate, Moderate], &[]));
        assert!(!of(&[], &["chats", "chats"]) && !of(&[], &["Chats"]) && !of(&[], &[""]));
    }
}
