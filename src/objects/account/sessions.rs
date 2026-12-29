//! An account's sessions as its server lists them.

use super::log::RelationshipHead;
use crate::crypto::TypedKey;
use crate::encoding::Bytes;
use crate::protocol::constant;
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;

/// A session's status in its account log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum SessionStatus {
    Active,
    Revoked,
    Expired,
    NotFound,
    #[serde(other)]
    Unknown,
}

/// A session listed in an account log.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSession {
    /// The session signing key.
    pub signing_key: TypedKey,
    /// The session kex key.
    pub kex_key: Option<TypedKey>,
    /// When it was added.
    pub added: i64,
    /// When it was revoked (0 if not).
    #[serde(default)]
    pub revoked: i64,
    /// Whether the session is active or revoked.
    pub status: SessionStatus,
    /// Blocks list head at revocation.
    pub blocks_head: Option<RelationshipHead>,
    /// Revocations list head at revocation.
    pub revocations_head: Option<RelationshipHead>,
    /// Whether its revocation said it was taken.
    #[serde(default)]
    pub compromised: bool,
    /// The space log heads its compromised revocation stands by.
    #[serde(default)]
    pub space_heads: Vec<Bytes>,
}

impl AccountSession {
    /// Whether the session is active.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.status == SessionStatus::Active
    }

    /// Whether the session vouches for what it signed at `time`. A retired session counts up to its revocation by the
    /// signed time. A thief chooses that time, so a compromised session counts only for what this device stored before
    /// the revocation, `arrival` by its own clock.
    #[must_use]
    pub fn vouches_for(&self, time: i64, arrival: i64) -> bool {
        if self.added > time.saturating_add(constant::MAX_CLOCK_SKEW_MS) {
            return false;
        }
        if self.is_active() {
            return true;
        }
        if self.compromised {
            arrival < self.revoked
        } else {
            time <= self.revoked
        }
    }
}
