//! Invitations to register on a server with registration off.

use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use uuid::Uuid;

/// An invitation as its creator sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invitation {
    /// The invitation's identifier.
    pub invitation_uuid: Uuid,
    /// How many accounts may register with it, 0 for any number.
    #[serde(default)]
    pub max_uses: i64,
    /// How many did.
    #[serde(default)]
    pub uses: i64,
    /// When its code stops working in milliseconds since the Unix epoch, 0 for never.
    #[serde(default)]
    pub expires: i64,
    /// When it was created, in milliseconds since the Unix epoch.
    #[serde(default)]
    pub created: i64,
}

/// A created invitation with its code, which the server does not keep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvitationCreated {
    /// The invitation.
    pub invitation: Invitation,
    /// The code, which works whatever its case, spaces and hyphens.
    pub code: String,
}

/// How many invitations an account may still make.
#[skip_serializing_none]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvitationAllowance {
    /// Whether the account may make one now.
    #[serde(default)]
    pub allowed: bool,
    /// When the account is old enough to make any, in milliseconds, 0 if its age does not matter.
    #[serde(default)]
    pub available: i64,
    /// Its open invitations.
    #[serde(default)]
    pub open: i64,
    /// The most it may have open, 0 for any number.
    #[serde(default)]
    pub max_open: i64,
    /// The most uses of one, 0 for any number.
    #[serde(default)]
    pub max_uses: i64,
    /// How many more accounts it may bring in until the count starts again, `None` for any number.
    pub remaining: Option<i64>,
    /// When the count starts again, 0 if none runs.
    #[serde(default)]
    pub resets: i64,
}
