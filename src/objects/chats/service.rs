//! Service messages: the changes a chat records among its messages.

use super::messages::ChatEntry;
use super::roster::ChatRosterBatch;
use super::state::ChatState;
use super::{ChatEntryType, ChatRosterEventType, ChatServiceType};
use crate::objects::{
    PeerAddress, SpaceProperty, SpacePropertyChange, SpacePropertyName, SpaceRole,
};
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use uuid::Uuid;

/// What a service message says: a change of a group, made from a verified log entry or roster batch.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatServiceMessage {
    /// What the service message reports.
    #[serde(rename = "type")]
    pub kind: ChatServiceType,
    /// Who acted (none: the accounts themselves joined or left).
    pub actor: Option<PeerAddress>,
    /// Whom it is about.
    #[serde(default)]
    pub peers: Vec<PeerAddress>,
    /// Role offered or given.
    pub role: Option<SpaceRole>,
    /// Properties whose values changed.
    #[serde(default)]
    pub properties: Vec<SpacePropertyChange>,
    /// Whether the picture changed.
    #[serde(default)]
    pub picture: bool,
    /// The message acted on (pins, removals), `None` if none.
    pub message_uuid: Option<Uuid>,
    /// When a ban or mute ends (0 never).
    #[serde(default)]
    pub until: i64,
    /// When it happened, in milliseconds since the Unix epoch.
    pub time: i64,
}

impl ChatServiceMessage {
    fn make(entry: &ChatEntry, kind: ChatServiceType) -> Self {
        Self {
            kind,
            actor: Some(entry.actor.clone()),
            peers: entry.target.iter().cloned().collect(),
            role: None,
            properties: Vec::new(),
            picture: false,
            message_uuid: entry.message_uuid,
            until: entry.until,
            time: entry.time,
        }
    }

    fn of_peers(kind: ChatServiceType, peers: Vec<PeerAddress>, time: i64) -> Self {
        Self {
            kind,
            actor: None,
            peers,
            role: None,
            properties: Vec::new(),
            picture: false,
            message_uuid: None,
            until: 0,
            time,
        }
    }

    /// The service message of a log entry, given the state before it; some entries make none.
    #[must_use]
    pub fn of(entry: &ChatEntry, before: &ChatState) -> Option<Self> {
        use ChatEntryType as E;
        use ChatServiceType as S;
        let kind = match entry.kind {
            E::Create => S::Created,
            E::Settings => {
                let (previous, next) = (before.settings.as_ref()?, entry.settings.as_ref()?);
                return Some(Self {
                    properties: SpaceProperty::changes(&previous.properties, &next.properties),
                    picture: previous.picture != next.picture,
                    ..Self::make(entry, S::SettingsChanged)
                });
            }
            E::Invite => {
                return Some(Self {
                    role: entry.role,
                    ..Self::make(entry, S::Invited)
                });
            }
            E::Join => {
                return Some(Self::of_peers(
                    S::Joined,
                    vec![entry.actor.clone()],
                    entry.time,
                ));
            }
            E::Leave => {
                return Some(Self::of_peers(
                    S::Left,
                    vec![entry.actor.clone()],
                    entry.time,
                ));
            }
            E::Role => {
                let kind = match entry.role {
                    Some(SpaceRole::Visitor) => S::Kicked,
                    Some(SpaceRole::Admin) => S::Promoted,
                    _ => S::Demoted,
                };
                return Some(Self {
                    role: entry.role,
                    ..Self::make(entry, kind)
                });
            }
            E::Transfer => S::Transferred,
            E::Ban => S::Banned,
            E::Unban => S::Unbanned,
            E::Mute => S::Muted,
            E::Unmute => S::Unmuted,
            E::Pin => S::Pinned,
            E::Unpin => S::Unpinned,
            E::RemoveMessage => S::MessageRemoved,
            E::RestoreMessage => S::MessageRestored,
            E::Delete => S::Deleted,
            _ => return None,
        };
        Some(Self::make(entry, kind))
    }

    /// The service messages of a roster batch, one for each run of joins or leaves.
    #[must_use]
    pub fn of_roster(batch: &ChatRosterBatch) -> Vec<Self> {
        let mut made: Vec<Self> = Vec::new();
        for change in &batch.changes {
            let kind = match change.kind {
                ChatRosterEventType::Join => ChatServiceType::Joined,
                ChatRosterEventType::Leave => ChatServiceType::Left,
                ChatRosterEventType::Unknown => continue,
            };
            match made.last_mut().filter(|m| m.kind == kind) {
                Some(run) => {
                    run.peers.push(change.account.clone());
                    run.time = change.time;
                }
                None => made.push(Self::of_peers(
                    kind,
                    vec![change.account.clone()],
                    change.time,
                )),
            }
        }
        made
    }

    /// A readable English line; `names` renders accounts and `time` renders the end of a ban or mute.
    pub fn describe(
        &self,
        names: impl Fn(&PeerAddress) -> String,
        time: impl Fn(i64) -> String,
    ) -> String {
        let actor = self
            .actor
            .as_ref()
            .map_or_else(|| "Someone".to_owned(), &names);
        let peers = match self.peers.as_slice() {
            [] => "someone".to_owned(),
            [only] => names(only),
            [first, second] => format!("{} and {}", names(first), names(second)),
            [first, rest @ ..] => format!("{} and {} others", names(first), rest.len()),
        };
        let until = if self.until > 0 {
            format!(" until {}", time(self.until))
        } else {
            String::new()
        };
        use ChatServiceType as S;
        match self.kind {
            S::Created => format!("{actor} created the group"),
            S::SettingsChanged => match (self.properties.as_slice(), self.picture) {
                ([], true) => format!("{actor} changed the group's picture"),
                ([SpacePropertyChange { name, value }], false) => {
                    let what = name.name().replace('_', " ");
                    match value {
                        None => format!("{actor} removed the {what}"),
                        Some(_) if *name == SpacePropertyName::Rules => {
                            format!("{actor} changed the rules")
                        }
                        Some(value) => format!("{actor} changed the {what} to “{value}”"),
                    }
                }
                _ => format!("{actor} changed the group's settings"),
            },
            S::Invited => format!(
                "{actor} invited {peers}{}",
                if self.role == Some(SpaceRole::Admin) {
                    " as an administrator"
                } else {
                    ""
                }
            ),
            S::Joined => format!("{peers} joined"),
            S::Left => format!("{peers} left"),
            S::Kicked => format!("{actor} removed {peers}"),
            S::Promoted => format!("{actor} made {peers} an administrator"),
            S::Demoted => format!("{actor} made {peers} a member"),
            S::Banned => format!("{actor} banned {peers}{until}"),
            S::Unbanned => format!("{actor} lifted the ban on {peers}"),
            S::Muted => format!("{actor} muted {peers}{until}"),
            S::Unmuted => format!("{actor} unmuted {peers}"),
            S::Pinned => format!("{actor} pinned a message"),
            S::Unpinned => format!("{actor} unpinned a message"),
            S::MessageRemoved => format!("{actor} removed a message of {peers}"),
            S::MessageRestored => format!("{actor} restored a message of {peers}"),
            S::Transferred => format!("{actor} handed the group to {peers}"),
            S::Deleted => format!("{actor} deleted the group"),
            S::Unknown => format!("{actor} changed the group"),
        }
    }
}
