//! Changes to a public chat's roster, single and batched.

use super::ChatRosterEventType;
use crate::crypto::{SigningKeyPair, TypedKey};
use crate::encoding::{Bytes, LpWriter};
use crate::objects::{PeerAddress, Signed, SpaceAddress};
use crate::protocol::{label, now_ms};
use serde::{Deserialize, Serialize};

/// One roster change of a public chat, signed by the session of the account that joined or left.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatRosterChange {
    /// The chat.
    pub chat: SpaceAddress,
    /// Join or leave.
    #[serde(rename = "type")]
    pub kind: ChatRosterEventType,
    /// The account that joined or left.
    pub account: PeerAddress,
    /// When it happened, in milliseconds since the Unix epoch.
    pub time: i64,
    /// The account's session key.
    pub signer: TypedKey,
    /// The signature over its signing bytes.
    pub signature: Bytes,
}

impl ChatRosterChange {
    /// A change signed now by the account's session.
    #[must_use]
    pub fn create(
        chat: &SpaceAddress,
        kind: ChatRosterEventType,
        account: &PeerAddress,
        session: &SigningKeyPair,
    ) -> Self {
        let mut change = Self {
            chat: chat.clone(),
            kind,
            account: account.clone(),
            time: now_ms(),
            signer: session.public_key().clone(),
            signature: Bytes::default(),
        };
        change.signature = Bytes(session.sign(&change.tbs()));
        change
    }
}

impl Signed for ChatRosterChange {
    fn tbs(&self) -> Vec<u8> {
        LpWriter::label(label::CHAT_ROSTER_CHANGE)
            .str(&self.chat.to_string())
            .str(self.kind.name())
            .str(&self.account.to_string())
            .int(self.time)
            .key(Some(&self.signer))
            .finish()
    }
    fn signer(&self) -> Option<&TypedKey> {
        Some(&self.signer)
    }
    fn signature(&self) -> &[u8] {
        &self.signature
    }
    fn is_well_formed(&self) -> bool {
        self.kind != ChatRosterEventType::Unknown && !self.account.is_host() && self.time > 0
    }
}

/// Most changes in one roster batch.
pub const MAX_ROSTER_CHANGES: usize = 1000;
/// The longest an origin collects changes before it signs them.
pub const MAX_ROSTER_WINDOW_MS: i64 = 60_000;

/// Roster changes of a public chat, signed by its host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatRosterBatch {
    /// The chat.
    pub chat: SpaceAddress,
    /// The modification sequence of its last change. It only grows, so a client can ask for what changed after one it knows.
    pub modseq: i64,
    /// When it happened, in milliseconds since the Unix epoch.
    pub time: i64,
    /// The changes, oldest first; at most `MAX_CHANGES`.
    #[serde(default)]
    pub changes: Vec<ChatRosterChange>,
    /// The origin's host key.
    pub signer: TypedKey,
    /// The signature over its signing bytes.
    pub signature: Bytes,
}

impl ChatRosterBatch {
    /// A chat's roster changes, signed now by its host.
    #[must_use]
    pub fn create(
        chat: &SpaceAddress,
        modseq: i64,
        changes: Vec<ChatRosterChange>,
        host: &SigningKeyPair,
    ) -> Self {
        let mut batch = Self {
            chat: chat.clone(),
            modseq,
            time: now_ms(),
            changes,
            signer: host.public_key().clone(),
            signature: Bytes::default(),
        };
        batch.signature = Bytes(host.sign(&batch.tbs()));
        batch
    }
}

impl Signed for ChatRosterBatch {
    fn tbs(&self) -> Vec<u8> {
        let mut w = LpWriter::label(label::CHAT_ROSTER)
            .str(&self.chat.to_string())
            .int(self.modseq)
            .int(self.time)
            .int(self.changes.len() as i64);
        for c in &self.changes {
            w = w.lp(&c.hash());
        }
        w.key(Some(&self.signer)).finish()
    }
    fn signer(&self) -> Option<&TypedKey> {
        Some(&self.signer)
    }
    fn signature(&self) -> &[u8] {
        &self.signature
    }
    fn is_well_formed(&self) -> bool {
        !self.chat.is_private()
            && self.modseq > 0
            && self.time > 0
            && !self.changes.is_empty()
            && self.changes.len() <= MAX_ROSTER_CHANGES
            && self
                .changes
                .iter()
                .all(|c| c.is_well_formed() && c.chat == self.chat)
    }
}
