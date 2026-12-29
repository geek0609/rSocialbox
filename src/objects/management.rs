//! What the management function set answers a server's local administrators.

use super::{
    HostKeyFingerprint, InformationField, Invitation, PeerAddress, PeerFlag, StandingStatus,
    UsageEntry,
};
use crate::crypto::hash;
use crate::encoding::{Bytes, LpWriter};
use crate::protocol::label;
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use uuid::Uuid;

/// The server at a glance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementServerInfo {
    /// The server's domain.
    pub domain: String,
    /// Function sets it offers.
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// The administrators its configuration names.
    #[serde(default)]
    pub administrators: Vec<PeerAddress>,
    /// The active accounts, bots included.
    #[serde(default)]
    pub accounts: i64,
    /// Accounts waiting for approval.
    #[serde(default)]
    pub pending_accounts: i64,
    /// The disabled accounts.
    #[serde(default)]
    pub disabled_accounts: i64,
    /// The bots.
    #[serde(default)]
    pub bots: i64,
    /// The open sessions of local accounts.
    #[serde(default)]
    pub sessions: i64,
    /// The completed files.
    #[serde(default)]
    pub files: i64,
    /// The bytes of the completed files.
    #[serde(default)]
    pub file_bytes: i64,
    /// The public and personal boards.
    #[serde(default)]
    pub boards: i64,
    /// The public group chats.
    #[serde(default)]
    pub chats: i64,
    /// The private boards and group chats.
    #[serde(default)]
    pub private_spaces: i64,
    /// The reported subjects.
    #[serde(default)]
    pub reports: i64,
    /// Whether anyone may register; when off, invitation codes admit people.
    #[serde(default)]
    pub registration: bool,
    /// Who besides the operator may create invitation codes: `operator`, `administrators` or `everyone`.
    #[serde(default)]
    pub invitations: String,
    /// The accounts and domains the server blocks.
    #[serde(default)]
    pub blocks: i64,
    /// Whether an administrator set registration and invitations over the configuration.
    #[serde(default)]
    pub registration_set: bool,
}

/// An account of the server.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementAccountInfo {
    /// The account's address.
    pub address: PeerAddress,
    /// The account's identifier.
    pub account_uuid: Uuid,
    /// Whether it is active or disabled.
    pub status: Option<StandingStatus>,
    /// Its peer flags.
    #[serde(default)]
    pub flags: Vec<PeerFlag>,
    /// Information fields, whatever their privacy.
    #[serde(default)]
    pub information: Vec<InformationField>,
    /// The account owning it when it is a bot, `None` otherwise.
    pub owner: Option<PeerAddress>,
    /// Its open sessions.
    #[serde(default)]
    pub sessions: i64,
    /// Its usage against its limits.
    #[serde(default)]
    pub usage: Vec<UsageEntry>,
    /// When it was created, in milliseconds since the Unix epoch.
    #[serde(default)]
    pub created: i64,
    /// When it last changed, in milliseconds since the Unix epoch.
    #[serde(default)]
    pub updated: i64,
    /// When the account finished registering, 0 while it is pending.
    #[serde(default)]
    pub admitted: i64,
}

/// A board or group chat hosted by the server. A private space shows only what the server holds of it.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementSpaceInfo {
    /// The space's address.
    pub address: String,
    /// Whether it is a private (end-to-end encrypted) space.
    #[serde(default)]
    pub private_space: bool,
    /// Its owner as its log says, `None` for private spaces.
    pub owner: Option<PeerAddress>,
    /// Listed in the directory.
    #[serde(default)]
    pub listed: bool,
    /// Items, messages or records.
    #[serde(default)]
    pub count: i64,
    /// The bytes it counts against its limits.
    #[serde(default)]
    pub bytes: i64,
    /// Withheld by the administrators.
    #[serde(default)]
    pub withheld: bool,
    /// When it was created, in milliseconds since the Unix epoch.
    #[serde(default)]
    pub created: i64,
}

/// A reported subject, with its reporters counted as the reports function set counts them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementReportInfo {
    /// The subject, as its notification topic, such as `report:alice@example.com`.
    pub subject: String,
    /// The reporters counted, at most `reports.per_domain` of each domain.
    #[serde(default)]
    pub reporters: i64,
    /// The reasons given.
    #[serde(default)]
    pub reasons: Vec<String>,
    /// When it was first reported in the window, in milliseconds.
    #[serde(default)]
    pub created: i64,
    /// When it was last reported, in milliseconds.
    #[serde(default)]
    pub updated: i64,
}

/// One reporter's report of a subject.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementReportEntry {
    /// Who reported it.
    pub reporter: PeerAddress,
    /// Why it was reported.
    pub reason: String,
    /// What the reporter added, `None` if nothing.
    pub note: Option<String>,
    /// When it was created, in milliseconds since the Unix epoch.
    #[serde(default)]
    pub created: i64,
}

/// One action an administrator took.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementLogEntry {
    /// The entry's identifier.
    pub entry_uuid: Uuid,
    /// The administrator.
    pub actor: PeerAddress,
    /// The management method called.
    pub method: String,
    /// What it acted on.
    pub target: Option<String>,
    /// What it changed, `None` if the method says it all.
    pub detail: Option<String>,
    /// When it was created, in milliseconds since the Unix epoch.
    #[serde(default)]
    pub created: i64,
    /// Why, in the administrator's words.
    pub reason: Option<String>,
    /// Its position in the log, from 1.
    #[serde(default)]
    pub seq: i64,
    /// The hash of the entry before it, 32 zero bytes for the first.
    #[serde(default)]
    pub previous: Bytes,
    /// Its own hash, see [`Self::compute_hash`].
    #[serde(default)]
    pub hash: Bytes,
}

/// An account of another domain, or a whole domain as its host, that the server refuses.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementBlockEntry {
    /// The account, or `host@domain`.
    pub subject: PeerAddress,
    /// A note for the other administrators, `None` if none.
    pub note: Option<String>,
    /// The administrator who blocked it.
    pub actor: PeerAddress,
    /// When it was created, in milliseconds since the Unix epoch.
    #[serde(default)]
    pub created: i64,
}

impl ManagementLogEntry {
    /// The hash that chains the log of a server.
    #[must_use]
    pub fn compute_hash(&self, domain: &str) -> [u8; 32] {
        let text = |t: &Option<String>| t.clone().unwrap_or_default();
        let input = LpWriter::label(label::MANAGEMENT_LOG)
            .str(domain)
            .int(self.seq)
            .lp(&self.previous)
            .uuid(Some(&self.entry_uuid))
            .str(&self.actor.to_string())
            .str(&self.method)
            .str(&text(&self.target))
            .str(&text(&self.detail))
            .str(&text(&self.reason))
            .int(self.created);
        hash(&input.finish())
    }

    /// Whether the entry is the one its hash names.
    #[must_use]
    pub fn is_intact(&self, domain: &str) -> bool {
        self.hash.as_slice() == self.compute_hash(domain)
    }

    /// Whether the entry comes right after another.
    #[must_use]
    pub fn follows(&self, before: &Self) -> bool {
        self.seq == before.seq + 1 && self.previous == before.hash
    }
}

named_enum! {
    /// What an administrator may do.
    pub enum ManagementPermission {
        Unknown = "unknown", Accounts = "accounts", Content = "content", Blocks = "blocks", Reports = "reports",
        Invitations = "invitations", Server = "server", Promote = "promote",
    } default Unknown
}

/// An administrator of a server.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementAdministrator {
    /// The administrator.
    pub address: PeerAddress,
    /// What they may do.
    #[serde(default)]
    pub permissions: Vec<ManagementPermission>,
    /// Whether the server's configuration names them, so nobody can demote them.
    #[serde(default)]
    pub configured: bool,
    /// Who promoted them.
    pub promoted_by: Option<PeerAddress>,
    /// When they were promoted.
    #[serde(default)]
    pub created: i64,
    /// When their permissions last changed.
    #[serde(default)]
    pub updated: i64,
}

/// Deliveries waiting for another server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementDeliveries {
    /// The server.
    pub domain: String,
    /// How many wait.
    pub waiting: i64,
}

/// The host keys of another server, as this one holds them and as its DNS record publishes them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementHostKeys {
    /// The other server.
    pub domain: String,
    /// The keys held.
    #[serde(default)]
    pub known: Vec<HostKeyFingerprint>,
    /// The keys published now.
    #[serde(default)]
    pub published: Vec<HostKeyFingerprint>,
}

/// An invitation with who made it.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementInvitationEntry {
    /// The invitation.
    pub invitation: Invitation,
    /// Who made it.
    pub creator: Option<PeerAddress>,
}

/// How a server is doing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementStatus {
    /// The server software's version.
    pub version: String,
    /// When it started, in milliseconds since the Unix epoch.
    #[serde(default)]
    pub started: i64,
    /// How long its database takes to answer, in milliseconds.
    #[serde(default)]
    pub database_latency: i64,
    /// Bytes in its file store.
    #[serde(default)]
    pub store_bytes: i64,
    /// Bytes of memory used.
    #[serde(default)]
    pub memory_used: i64,
    /// Bytes of memory it may use.
    #[serde(default)]
    pub memory_max: i64,
    /// Bytes free on its disk.
    #[serde(default)]
    pub disk_free: i64,
    /// Bytes of its disk.
    #[serde(default)]
    pub disk_total: i64,
    /// Open connections.
    #[serde(default)]
    pub connections: i64,
    /// Deliveries waiting, by server.
    #[serde(default)]
    pub deliveries: Vec<ManagementDeliveries>,
    /// Servers whose host keys changed without an endorsement, see [`ManagementHostKeys`].
    #[serde(default)]
    pub changed_domains: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_entries_chain() {
        // Specification test vectors
        let mut entry = ManagementLogEntry {
            entry_uuid: Uuid::from_bytes(std::array::from_fn(|i| i as u8)),
            actor: PeerAddress::parse("alice@example.com").unwrap(),
            method: "managementBlock".into(),
            target: Some("host@example.org".into()),
            detail: None,
            created: 1,
            reason: Some("spam".into()),
            seq: 1,
            previous: Bytes(vec![0; 32]),
            hash: Bytes::default(),
        };
        entry.hash = Bytes(entry.compute_hash("example.com").to_vec());
        assert_eq!(
            hex::encode(&*entry.hash),
            "4e03f05cd2f89aabb8c8c10abb0e087037b83532559eaeaf5084598cc4bcde36"
        );
        assert!(entry.is_intact("example.com") && !entry.is_intact("example.org"));
        let next = ManagementLogEntry {
            seq: 2,
            previous: entry.hash.clone(),
            ..entry.clone()
        };
        assert!(next.follows(&entry) && !entry.follows(&next));
        assert!(!next.is_intact("example.com"));
    }
}
