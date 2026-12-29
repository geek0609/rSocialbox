//! What makes boards and chats two kinds of space.

use super::SpaceMethods;
use super::session::PrivateSpaceSession;
use crate::client::SocialboxClient;
use crate::client::inbox::OpenedMessage;
use crate::crypto::SigningKeyPair;
use crate::encoding::{Bytes, Value};
use crate::error::{Error, Result, StandardError};
use crate::objects::{
    AccountLogHead, BoardEntryType, BoardSubscription, ChatEntryType, ChatSubscription, HostKey,
    InboxMessageType, PeerAddress, SpaceAddress, SpacePermission, SpaceRole, SpaceSecrets,
};
use crate::verify::{EntryOf, ReplayKind, SpaceReplay};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex as StdMutex};
use tokio::sync::Mutex;

/// The log entries boards and chats have in common.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Governance {
    Invite,
    Withdraw,
    Join,
    Decline,
    Ban,
    Unban,
    Mute,
    Unmute,
    Role,
    Transfer,
}

macro_rules! space_kind {
    ($entry:ident, $subscription:ident, $space:ident) => {
        impl From<Governance> for $entry {
            fn from(action: Governance) -> Self {
                match action {
                    Governance::Invite => Self::Invite,
                    Governance::Withdraw => Self::Withdraw,
                    Governance::Join => Self::Join,
                    Governance::Decline => Self::Decline,
                    Governance::Ban => Self::Ban,
                    Governance::Unban => Self::Unban,
                    Governance::Mute => Self::Mute,
                    Governance::Unmute => Self::Unmute,
                    Governance::Role => Self::Role,
                    Governance::Transfer => Self::Transfer,
                }
            }
        }
        impl SpaceSubscription for $subscription {
            fn space(&self) -> &SpaceAddress {
                &self.$space
            }
            fn added(&self) -> i64 {
                self.added
            }
            fn log_head(&self) -> Option<&AccountLogHead> {
                self.log_head.as_ref()
            }
            fn nonce(&self) -> Option<&Bytes> {
                self.nonce.as_ref()
            }
            fn secrets(&self) -> &[SpaceSecrets] {
                &self.secrets
            }
            fn owner_secret(&self) -> Option<&Bytes> {
                self.owner_secret.as_ref()
            }
            fn with_keys(
                self,
                log_head: Option<AccountLogHead>,
                secrets: Vec<SpaceSecrets>,
                owner_secret: Option<Bytes>,
            ) -> Self {
                Self {
                    log_head,
                    secrets,
                    owner_secret,
                    ..self
                }
            }
        }
    };
}

space_kind!(BoardEntryType, BoardSubscription, board);

space_kind!(ChatEntryType, ChatSubscription, chat);

/// A space this account follows, as its subscriptions keep it.
pub trait SpaceSubscription: Serialize + DeserializeOwned + Clone + Send + Sync {
    /// The space.
    fn space(&self) -> &SpaceAddress;
    /// When it was followed.
    fn added(&self) -> i64;
    /// The pinned head of its log.
    fn log_head(&self) -> Option<&AccountLogHead>;
    /// A private space's nonce.
    fn nonce(&self) -> Option<&Bytes>;
    /// A private space's secrets, by epoch.
    fn secrets(&self) -> &[SpaceSecrets];
    /// The owner secret, held only by the owner.
    fn owner_secret(&self) -> Option<&Bytes>;
    /// The subscription with other keys.
    #[must_use]
    fn with_keys(
        self,
        log_head: Option<AccountLogHead>,
        secrets: Vec<SpaceSecrets>,
        owner_secret: Option<Bytes>,
    ) -> Self;
}

/// What an invitation to a private space carries.
#[derive(Debug, Clone)]
pub struct PrivateInvite {
    /// The space.
    pub space: SpaceAddress,
    /// Its nonce.
    pub nonce: Bytes,
    /// The secrets of its newest epoch.
    pub secrets: Vec<SpaceSecrets>,
    /// The origin's host keys.
    pub host_keys: Vec<HostKey>,
    /// The log's head when it was sent.
    pub log_head: Option<AccountLogHead>,
    /// The role offered.
    pub role: SpaceRole,
    /// The permissions offered with the administrator role.
    pub permissions: Vec<SpacePermission>,
}

pub(super) type Replay<K> = Arc<Mutex<SpaceReplay<K>>>;

/// The hashes of a public space's log, by position, and when it was read.
#[derive(Default)]
#[allow(
    missing_debug_implementations,
    reason = "holds opened content or secrets"
)]
pub struct PublicHeads {
    pub(super) hashes: Vec<[u8; 32]>,
    pub(super) read: i64,
}

/// What a client holds of its boards, or of its chats.
#[allow(
    missing_debug_implementations,
    reason = "holds opened content or secrets"
)]
pub struct SpacesState<K: ReplayKind> {
    pub(super) sessions: Mutex<HashMap<String, Arc<PrivateSpaceSession<K::Record>>>>,
    #[allow(clippy::type_complexity)]
    pub(super) replays: StdMutex<(HashMap<String, Replay<K>>, VecDeque<String>)>,
    /// When this device last showed its standing in a private space, by the standing's time.
    pub(super) attested: StdMutex<HashMap<String, i64>>,
    pub(super) pinned: StdMutex<HashMap<String, i64>>,
    pub(super) public_heads: StdMutex<HashMap<String, Arc<Mutex<PublicHeads>>>>,
    pub(super) forked: StdMutex<HashSet<String>>,
}

impl<K: ReplayKind> Default for SpacesState<K> {
    fn default() -> Self {
        Self {
            sessions: Mutex::default(),
            replays: StdMutex::default(),
            attested: StdMutex::default(),
            pinned: StdMutex::default(),
            public_heads: StdMutex::default(),
            forked: StdMutex::default(),
        }
    }
}

/// The record type of a kind of space.
pub type RecordOf<M> = <<M as Space>::Kind as ReplayKind>::Record;

/// The state type of a kind of space.
pub type StateOf<M> = <<M as Space>::Kind as ReplayKind>::State;

/// What tells [`Boards`](crate::client::Boards) and [`Chats`](crate::client::Chats) apart: how each keeps, reads and
/// changes its spaces. Everything they do alike builds on it.
#[allow(
    async_fn_in_trait,
    reason = "outside the crate nobody can name or implement it"
)]
pub trait Space: Sized + Sync {
    /// How a private space of this kind is replayed.
    type Kind: ReplayKind;

    /// How a followed space is kept.
    type Subscription: SpaceSubscription;

    /// The sync collection of followed spaces.
    const FOLLOWED: &'static str;

    /// The mail type of an invitation.
    const INVITE: InboxMessageType;

    /// The client.
    fn owner(&self) -> &SocialboxClient;

    fn spaces(&self) -> &SpacesState<Self::Kind>;

    fn new_replay(space: &SpaceAddress) -> SpaceReplay<Self::Kind>;

    /// One page of a public space's log.
    async fn public_log(
        &self,
        space: &SpaceAddress,
        after: i64,
    ) -> Result<Vec<EntryOf<Self::Kind>>>;

    /// A public space's verified state.
    async fn public_state(&self, space: &SpaceAddress) -> Result<StateOf<Self>>;

    #[allow(clippy::too_many_arguments)]
    async fn append_governance(
        &self,
        space: &SpaceAddress,
        action: Governance,
        target: Option<&PeerAddress>,
        role: Option<SpaceRole>,
        permissions: Vec<SpacePermission>,
        until: i64,
        secret: Option<Vec<u8>>,
    ) -> Result<StateOf<Self>>;

    async fn append_public(
        &self,
        space: &SpaceAddress,
        action: Governance,
        target: Option<&PeerAddress>,
        role: Option<SpaceRole>,
        permissions: Vec<SpacePermission>,
        until: i64,
    ) -> Result<()>;

    /// The entry that starts an epoch after `state`.
    fn rekey_entry(
        &self,
        space: &SpaceAddress,
        state: &StateOf<Self>,
        epoch_keys: Vec<u8>,
    ) -> Result<EntryOf<Self::Kind>>;

    /// Whether members who join later read what was written before.
    fn keeps_history(state: &StateOf<Self>) -> bool;

    fn invite_content(&self, invite: PrivateInvite) -> Result<BTreeMap<String, Value>>;

    /// The private space an invitation is for, `None` when it is for something else.
    fn read_private_invite(&self, message: &OpenedMessage) -> Option<PrivateInvite>;

    fn replayed(&self, _space: &SpaceAddress, _replay: &mut SpaceReplay<Self::Kind>) {}

    fn own_address(&self) -> Result<PeerAddress> {
        self.owner().require_address().cloned()
    }

    fn session_key(&self) -> Result<&SigningKeyPair> {
        self.owner().identity_key().ok_or_else(|| {
            Error::protocol(
                StandardError::Unauthorized,
                "only signed-in accounts sign in a space",
            )
        })
    }

    fn require_not_bot(&self) -> Result<()> {
        if self.own_address()?.is_bot() {
            return Err(Error::forbidden("Bots never create spaces"));
        }
        Ok(())
    }

    /// The spaces whose logs this account may have signed.
    async fn known_spaces(&self) -> Result<Vec<SpaceAddress>> {
        let followed = self.list_subscriptions().await?;
        Ok(followed.iter().map(|s| s.space().clone()).collect())
    }

    fn joined_with(
        space: &SpaceAddress,
        nonce: &Bytes,
        head: Option<AccountLogHead>,
        secrets: Vec<SpaceSecrets>,
    ) -> Result<Self::Subscription>;
}
