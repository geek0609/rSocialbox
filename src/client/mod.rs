//! The Socialbox client: connects to a server, completes its challenges and calls its methods.

mod account;
pub mod archive;
mod batch;
pub mod boards;
pub mod bot;
pub mod bots;
mod builder;
mod calls;
mod challenges;
pub mod chats;
mod connection;
pub mod contacts;
pub mod files;
pub mod history;
pub mod host;
pub mod inbox;
pub mod invitations;
mod keys;
pub mod linking;
pub mod links;
pub mod management;
pub mod moving;
pub mod notifications;
pub mod outbox;
pub mod p2p;
pub mod pictures;
mod proxy;
mod refusals;
pub mod reports;
mod restore;
pub mod retries;
pub mod spaces;
mod state;
pub mod sync;
pub mod transparency;
pub mod updates;

pub use account::Document;
pub use archive::{Archive, PortableStatus};
pub use batch::{Batch, BatchCall};
pub use boards::{
    BoardChange, BoardLiveEvent, BoardLiveStream, Boards, MediaFile, PrivateBoardView, TimelineItem,
};
pub use bots::Bots;
pub use builder::{AddressProbe, Builder};
pub use challenges::ChallengeHandler;
pub use chats::{
    ChatChange, ChatLiveEvent, ChatLiveStream, ChatTypists, Chats, DirectChatView, PrivateChatView,
};
pub use contacts::{ContactGroup, Contacts, PeerCache, PeerCacheEntry};
pub use files::{
    ChunkStore, ContainerProver, DataTransferClient, FileStream, Files, Folder, FolderTree,
    Reconciliation, TransferProgress,
};
pub use host::Host;
pub use inbox::Inbox;
pub use invitations::Invitations;
pub use linking::{DeviceLink, LinkedAccount};
pub use links::{Links, ResolvedLink};
pub use management::Management;
pub use moving::{Moved, Moving, Recovered, RecoveryCode, RecoveryPlan};
pub use notifications::Notifications;
pub use p2p::{P2p, P2pCallView, P2pParticipant, P2pReceived};
pub use pictures::Pictures;
pub use proxy::ProxyTunnel;
pub use reports::Reports;
pub use spaces::{InvitationStatus, PrivateSpaceSession, SpaceMethods};
pub use state::Hold;
pub use sync::{Replica, SyncStore};
pub use transparency::Transparency;
pub use updates::{StreamList, StreamProver, StreamUpdate, UpdateStream, Updates};

use crate::crypto::{KexKeyPair, SigningKeyPair};
use crate::error::{Error, Result, StandardError};
use crate::locks::{Lock, Shared};
use crate::objects::{
    AccountLogEntry, AccountLogHead, AccountLogPage, AccountPins, AccountState, BotKey, DnsRecord,
    PeerAddress, ServerInfo, SessionInfo, TransparencyProof, UpdatePage,
};
use crate::protocol::{TransportType, method, now_ms};
use crate::resolver::ServerResolver;
use crate::transport::Traffic;
use refusals::{
    back_off, does_not_open, is_restarted, is_stale_head, not_connected, replay_refusal, restarted,
};
use state::{Arrival, RpcSlot};
pub(crate) use state::{BoxKeys, Inner};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast;

/// The client name reported when none is set.
pub const DEFAULT_CLIENT_NAME: &str = "rsocialbox";

/// The client version reported when none is set: this crate's version.
pub const DEFAULT_CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// How long a call waits for its answer when no timeout is set.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// How often streaming connections are pinged.
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(45);

const MAX_SENDS: usize = 3;

/// How often a call is sent again after other calls' refusals restarted the RPC.
const MAX_RESTARTS: usize = 10;

/// How long acknowledgements wait for an envelope to travel in before one is sent for them.
const ACK_DELAY: Duration = Duration::from_secs(1);

/// Update pages taken before they are acknowledged at once, so a busy stream never waits for its window.
const ACK_PAGES: usize = 4;

/// Least time between two such acknowledgements.
const ACK_PAUSE_MS: i64 = 250;

/// How long a call waits on a silent connection before the connection is checked.
const CALL_PATIENCE: Duration = Duration::from_secs(5);

/// How long a server's information is reused when reconnecting.
const INFORMATION_FRESHNESS_MS: i64 = 600_000;

/// Tries of an account log append. Devices of one account append at once, so a stale head is retried.
const LOG_ATTEMPTS: u64 = 8;

/// The proxy ticket is renewed this long before it expires (ms).
const RENEW_BEFORE_MS: i64 = 60_000;

/// Builds call parameters, leaving out `None` values: `params!{"peer" => peer, "after" => 5}`.
#[macro_export]
macro_rules! params {
    ($($name:literal => $value:expr),* $(,)?) => {{
        #[allow(unused_mut)]
        let mut entries: Vec<($crate::encoding::Value, $crate::encoding::Value)> = Vec::new();
        $(
            let value = $crate::encoding::to_value(&$value)?;
            if !value.is_nil() {
                entries.push(($crate::encoding::Value::from($name), value));
            }
        )*
        $crate::encoding::Value::Map(entries)
    }};
}

/// A session's keys: its signing key and its kex key, for an account.
#[derive(Debug, Clone)]
pub struct SessionIdentity {
    /// The account the session belongs to.
    pub address: PeerAddress,
    /// The key the session signs with.
    pub signing_key: SigningKeyPair,
    /// The key the session agrees keys with.
    pub kex_key: KexKeyPair,
}

impl SessionIdentity {
    /// New keys for an account.
    #[must_use]
    pub fn generate(address: PeerAddress) -> Self {
        Self {
            address,
            signing_key: SigningKeyPair::generate(),
            kex_key: KexKeyPair::generate(),
        }
    }

    /// The keys of a bot key file.
    ///
    /// # Errors
    ///
    /// Fails when the key file's keys are not valid seeds.
    pub fn from_bot_key(key: &BotKey) -> Result<Self> {
        Ok(Self {
            address: key.address.clone(),
            signing_key: SigningKeyPair::from_private_string(&key.signing_key)?,
            kex_key: KexKeyPair::from_private_string(&key.kex_key)?,
        })
    }
}

/// A server whose DNS record and information were verified.
#[derive(Debug, Clone)]
pub struct ResolvedServer {
    /// The server's domain.
    pub domain: String,
    /// The domain's DNS record.
    pub record: DnsRecord,
    /// The server's signed information.
    pub info: ServerInfo,
}

/// A connection to a Socialbox server. Cheap to clone; every clone shares the session.
#[derive(Clone)]
pub struct SocialboxClient {
    pub(crate) inner: Arc<Inner>,
}

impl std::fmt::Debug for SocialboxClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SocialboxClient")
            .field("domain", &self.inner.domain)
            .field("address", &self.inner.address)
            .finish_non_exhaustive()
    }
}

/// Fails unless a replayed log held `address`, so a server cannot answer with another account's log.
pub(crate) fn require_held(state: &AccountState, address: &PeerAddress) -> Result<()> {
    if state.is_empty() || state.is_known_address(address) {
        Ok(())
    } else {
        Err(Error::verification(
            crate::error::VerificationReason::LogInvalid,
            format!("the account log answered for {address} is another account's"),
        ))
    }
}

impl SocialboxClient {
    /// A builder for a client.
    #[must_use]
    pub fn builder() -> Builder {
        Builder::default()
    }

    /// The encrypted sync store.
    #[must_use]
    pub fn sync(&self) -> SyncStore<'_> {
        SyncStore { client: self }
    }

    /// Contacts, blocks and trust grants.
    #[must_use]
    pub fn contacts(&self) -> Contacts<'_> {
        Contacts { client: self }
    }

    /// The update streams.
    #[must_use]
    pub fn updates(&self) -> Updates<'_> {
        Updates { client: self }
    }

    /// Stored files and the drive.
    #[must_use]
    pub fn files(&self) -> Files<'_> {
        Files { client: self }
    }

    /// The `boards` methods.
    #[must_use]
    pub fn boards(&self) -> Boards<'_> {
        Boards { client: self }
    }

    /// Opens (or creates) this device's local history in a directory and attaches it to the client.
    ///
    /// # Errors
    ///
    /// Fails for an anonymous session, when the key ring cannot be fetched, or when the directory cannot be opened or
    /// holds a history of another account.
    pub async fn open_history(
        &self,
        directory: &std::path::Path,
    ) -> Result<crate::client::history::LocalHistory> {
        crate::client::history::LocalHistory::open(self, directory).await
    }

    /// The attached local history.
    #[must_use]
    pub fn history(&self) -> Option<crate::client::history::LocalHistory> {
        self.inner.history.locked().clone()
    }

    pub(crate) fn attach_history(&self, history: Option<crate::client::history::LocalHistory>) {
        let attached = history.is_some();
        *self.inner.history.locked() = history;
        if attached {
            // the new directory holds none of the own log yet
            self.inner.own.locked().kept = None;
            self.resend_outbox_later();
        }
    }

    /// Sends what the outbox still holds in the background (after a reconnect, or when the history opens).
    fn resend_outbox_later(&self) {
        if self.history().is_some() {
            let client = self.clone();
            tokio::spawn(async move {
                let _ = client.resend_outbox().await;
            });
        }
    }

    pub(crate) fn detach_history(&self, history: &crate::client::history::LocalHistory) {
        let mut attached = self.inner.history.locked();
        if attached.as_ref().is_some_and(|h| h.same(history)) {
            *attached = None;
        }
    }

    /// The archive key that opens a file locked under secret ids (`archive:<generation>`), from the local key ring.
    #[must_use]
    pub fn archive_key_for(&self, ids: &[String]) -> Option<crate::files::FileKey> {
        let mut ring = self.inner.key_ring.locked();
        ids.iter()
            .filter_map(|id| id.strip_prefix("archive:")?.parse::<i64>().ok())
            .find_map(|g| {
                ring.archive_key(g)
                    .ok()
                    .map(|key| crate::files::FileKey::Secret {
                        id: format!("archive:{g}"),
                        key,
                    })
            })
    }

    /// The newest archive key, which locks new archives.
    ///
    /// # Errors
    ///
    /// Fails for an anonymous session, or when the key ring cannot be fetched.
    pub fn archive_lock(&self) -> Result<crate::files::FileKey> {
        let mut ring = self.inner.key_ring.locked();
        let generation = ring.archive_generation();
        if generation < 1 {
            return Err(Error::crypto("The account has no archive key yet"));
        }
        Ok(crate::files::FileKey::Secret {
            id: format!("archive:{generation}"),
            key: ring.archive_key(generation)?,
        })
    }

    /// Exports to portable files.
    #[must_use]
    pub fn archive(&self) -> crate::client::Archive<'_> {
        crate::client::Archive { client: self }
    }

    /// The `chats` methods.
    #[must_use]
    pub fn chats(&self) -> Chats<'_> {
        Chats { client: self }
    }

    /// Bots of this account.
    #[must_use]
    pub fn bots(&self) -> Bots<'_> {
        Bots { client: self }
    }

    /// Resolving hotlinks.
    #[must_use]
    pub fn links(&self) -> Links<'_> {
        Links { client: self }
    }

    /// Moving home and recovery.
    #[must_use]
    pub fn moving(&self) -> crate::client::Moving<'_> {
        crate::client::Moving { client: self }
    }

    /// Mail, shares and notifications.
    #[must_use]
    pub fn inbox(&self) -> Inbox<'_> {
        Inbox { client: self }
    }

    /// The notifications in the mailbox.
    #[must_use]
    pub fn notifications(&self) -> Notifications<'_> {
        Notifications { client: self }
    }

    /// Calls (direct chat and group call signals).
    #[must_use]
    pub fn p2p(&self) -> crate::client::P2p<'_> {
        crate::client::P2p { client: self }
    }

    /// Managing this server (its local administrators only).
    #[must_use]
    pub fn management(&self) -> crate::client::Management<'_> {
        crate::client::Management {
            client: self,
            reason: None,
        }
    }

    /// This account's invitations to register on its server.
    #[must_use]
    pub fn invitations(&self) -> crate::client::Invitations<'_> {
        crate::client::Invitations { client: self }
    }

    /// Reports to servers' administrators.
    #[must_use]
    pub fn reports(&self) -> crate::client::Reports<'_> {
        crate::client::Reports { client: self }
    }

    /// How many mailbox entries are kept in memory.
    #[must_use]
    pub fn inbox_window(&self) -> usize {
        self.inner.inbox_window
    }

    /// Display pictures of accounts, servers and spaces.
    #[must_use]
    pub fn pictures(&self) -> Pictures<'_> {
        Pictures { client: self }
    }

    /// Server-to-server calls (host sessions).
    #[must_use]
    pub fn host(&self) -> Host<'_> {
        Host { client: self }
    }

    /// Update pages pushed on streaming transports (see [`crate::client::UpdateStream`] to follow streams).
    #[must_use]
    pub fn subscribe_events(&self) -> broadcast::Receiver<UpdatePage> {
        self.inner.events.subscribe()
    }

    /// The account (none for anonymous sessions).
    #[must_use]
    pub fn address(&self) -> Option<&PeerAddress> {
        self.inner.address.as_ref()
    }

    /// The account, or an error for anonymous sessions.
    ///
    /// # Errors
    ///
    /// Fails with an invalid-request error for an anonymous session.
    pub fn require_address(&self) -> Result<&PeerAddress> {
        self.inner.address.as_ref().ok_or_else(|| {
            Error::protocol(
                StandardError::Unauthorized,
                "anonymous sessions have no address",
            )
        })
    }

    /// The account's own log as last verified, from the local history when this session has not read it yet.
    #[must_use]
    pub fn own_log(&self) -> Vec<AccountLogEntry> {
        self.own_page().entries
    }

    /// The proofs that came with the own log.
    #[must_use]
    pub fn own_receipts(&self) -> Vec<TransparencyProof> {
        self.own_page().receipts
    }

    fn own_page(&self) -> AccountLogPage {
        let held = self.inner.own.locked().log.clone();
        if !held.entries.is_empty() {
            return held;
        }
        self.history()
            .and_then(|h| {
                crate::client::history::LocalHistory::load_account(h.directory())
                    .ok()
                    .flatten()
            })
            .map(|k| AccountLogPage {
                entries: k.entries,
                receipts: k.receipts,
            })
            .unwrap_or_default()
    }

    async fn send_import_log(&self) -> Result<()> {
        let Some(log) = self.inner.arrival.locked().log.clone() else {
            return Err(Error::protocol(
                StandardError::UnsupportedChallenge,
                "the server asks for an account log this client does not bring",
            ));
        };
        for page in log.entries.chunks(crate::objects::MAX_APPEND) {
            let within =
                |r: &&TransparencyProof| (page[0].seq..=page[page.len() - 1].seq).contains(&r.seq);
            let receipts: Vec<_> = log.receipts.iter().filter(within).collect();
            let receipts = (!receipts.is_empty()).then_some(receipts);
            let head: AccountLogHead = self
                .call(
                    method::ACCOUNTS_IMPORT_LOG,
                    params! {"entries" => page, "receipts" => receipts},
                )
                .await?;
            self.pin_own(&head);
        }
        self.inner.arrival.locked().log = None;
        Ok(())
    }

    fn pin_own(&self, head: &AccountLogHead) {
        let mut pins = self.inner.log_pins.locked();
        *pins = match pins.as_ref() {
            Some(seen) => Some(seen.advance_head(head, now_ms())),
            None => AccountPins::of_head(head, now_ms()),
        };
    }

    /// The address the account was created with, which its key derivations bind; the address when it never moved.
    ///
    /// # Errors
    ///
    /// Fails for an anonymous session, or when the account's state cannot be resolved.
    pub fn require_account_origin(&self) -> Result<PeerAddress> {
        let address = self.require_address()?;
        Ok(self
            .inner
            .key_ring
            .locked()
            .address()
            .cloned()
            .unwrap_or_else(|_| address.clone()))
    }

    /// The server's domain.
    #[must_use]
    pub fn domain(&self) -> &str {
        &self.inner.domain
    }

    /// The server, verified against its DNS record; `None` before connecting.
    #[must_use]
    pub fn server(&self) -> Option<ResolvedServer> {
        self.inner.connection.reading().server.clone()
    }

    /// The resolver the client looks servers up with.
    #[must_use]
    pub fn resolver(&self) -> &Arc<ServerResolver> {
        &self.inner.resolver
    }

    /// The last session state seen.
    #[must_use]
    pub fn session_info(&self) -> Option<SessionInfo> {
        self.inner.session_info.reading().clone()
    }

    /// The transport in use.
    #[must_use]
    pub fn transport_type(&self) -> TransportType {
        self.inner.connection.reading().kind
    }

    /// This session's keys (none for anonymous or host sessions).
    #[must_use]
    pub fn session_identity(&self) -> Option<SessionIdentity> {
        Some(SessionIdentity {
            address: self.inner.address.clone()?,
            signing_key: self.inner.identity_key.clone()?,
            kex_key: self.inner.box_keys.locked().keys.first()?.clone(),
        })
    }

    /// The session signing key.
    #[must_use]
    pub fn identity_key(&self) -> Option<&SigningKeyPair> {
        self.inner.identity_key.as_ref()
    }

    /// The account log head last verified.
    #[must_use]
    pub fn log_head(&self) -> Option<AccountLogHead> {
        self.inner.log_pins.locked().as_ref().map(AccountPins::head)
    }

    /// How long a call waits for its answer.
    #[must_use]
    pub fn timeout(&self) -> Duration {
        self.inner.route.locked().1
    }

    /// The bytes this client moved since it was made, its connections to other servers and its file transfers included.
    #[must_use]
    pub fn traffic(&self) -> Arc<Traffic> {
        self.inner.traffic.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::Value;

    #[test]
    fn params_skip_none() -> Result<()> {
        let none: Option<i64> = None;
        let p = params! {"a" => 1, "b" => none, "c" => "x"};
        assert_eq!(
            p,
            crate::encoding::map([("a", Value::from(1)), ("c", Value::from("x"))])
        );
        Ok(())
    }
}
