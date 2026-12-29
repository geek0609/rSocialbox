//! What a client holds: its connection, keys, own account and the state of each method group.

use super::ProxyTunnel;
use super::challenges::Work;
use super::{DEFAULT_CLIENT_NAME, DEFAULT_CLIENT_VERSION, DEFAULT_TIMEOUT};
use super::{ResolvedServer, SocialboxClient};
use crate::client::history::LocalHistory;
use crate::client::inbox::DEFAULT_INBOX_WINDOW;
use crate::client::p2p::P2pState;
use crate::client::transparency::TransparencyState;
use crate::client::{
    boards::BoardsState,
    chats::ChatsState,
    contacts::ContactsState,
    files::{ChunkStore, FilesState},
    inbox::InboxState,
    notifications::NotificationsState,
    pictures::PicturesState,
    sync::SyncState,
};
use crate::crypto::sync::KeyRing;
use crate::crypto::{KexKeyPair, SigningKeyPair, TypedKey};
use crate::error::Error;
use crate::files::IdentityFile;
use crate::locks::Lock;
use crate::objects::{
    AccountLogPage, AccountPins, AccountState, PeerAddress, SessionInfo, Standing, UpdatePage,
};
use crate::protocol::TransportType;
use crate::resolver::ServerResolver;
use crate::rpc::RpcState;
use crate::session::Session;
use crate::transport::{Inbound, Traffic, Transport};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::Duration;
use tokio::sync::broadcast;
use tokio::sync::oneshot;

pub(super) struct Connection {
    pub(super) transport: Option<Arc<Transport>>,
    pub(super) kind: TransportType,
    pub(super) server: Option<ResolvedServer>,
    pub(super) session: Option<Arc<Session>>,
}

/// The session's current RPC state, and whether the update listener was registered on it.
#[derive(Default)]
pub(super) struct RpcSlot {
    pub(super) state: Option<Arc<RpcState>>,
    pub(super) listening: bool,
}

impl RpcSlot {
    /// The session's RPC state, a new one when there is none or it failed.
    pub(super) fn current(&mut self) -> Arc<RpcState> {
        match &self.state {
            Some(state) if !state.is_aborted() => state.clone(),
            _ => {
                let state = Arc::new(RpcState::client());
                *self = Self {
                    state: Some(state.clone()),
                    listening: false,
                };
                state
            }
        }
    }
}

/// Where the session stands beyond its connection: what may renew it, and when.
#[derive(Default)]
pub(super) struct Link {
    /// No reconnect before then.
    pub(super) not_before: i64,
    pub(super) failures: u32,
    /// The session to renew when none is established.
    pub(super) resumes: Option<uuid::Uuid>,
    /// Why the server will not renew the session.
    pub(super) refusal: Option<Error>,
    /// Why the last reconnect failed.
    pub(super) trouble: Option<Error>,
    /// The server forgot the transport keys.
    pub(super) keys_refused: bool,
    pub(super) renew_not_before: i64,
    /// A proof bound to the session was handed out until then, so it is not renewed.
    pub(super) proven_until: i64,
    pub(super) holds: usize,
    /// Reads are answered from what the device kept until then.
    pub(super) offline_until: i64,
}

/// The keys this session's boxes are sealed to, oldest first. An exported file adds one, which is used once the session
/// published it, so a copied file stops opening new boxes.
#[derive(Default)]
pub(crate) struct BoxKeys {
    pub(super) keys: Vec<KexKeyPair>,
    pub(super) pending: Option<KexKeyPair>,
    pub(super) exported: bool,
    pub(super) published: HashMap<TypedKey, TypedKey>,
}

/// What the client knows of its own account.
#[derive(Default)]
pub(super) struct OwnAccount {
    pub(super) state: Option<AccountState>,
    pub(super) log: AccountLogPage,
    pub(super) fetched: i64,
    pub(super) proved: i64,
    /// The seq last saved to the history, and whether its key box was.
    pub(super) kept: Option<(i64, bool)>,
}

/// What a client brings to register, move or link an account.
#[derive(Default)]
pub(super) struct Arrival {
    pub(super) recovery_key: Option<TypedKey>,
    /// The log a moved account brings to its new home, until the server took it.
    pub(super) log: Option<AccountLogPage>,
    pub(super) importing: bool,
    pub(super) linked_password_key: Option<Vec<u8>>,
}

/// Keeps the session from being renewed while something bound to it runs. Dropping it lets go.
#[derive(Debug)]
pub struct Hold(pub(super) Weak<Inner>);

impl Drop for Hold {
    fn drop(&mut self) {
        if let Some(inner) = self.0.upgrade() {
            inner.link.locked().holds -= 1;
        }
    }
}

impl std::fmt::Debug for Inner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Inner").finish_non_exhaustive()
    }
}

pub(crate) struct Inner {
    pub(super) resolver: Arc<ServerResolver>,
    pub(super) domain: String,
    pub(super) address: Option<PeerAddress>,
    /// The transports tried, in order, and how long anything waits for the server.
    pub(super) route: Mutex<(Vec<TransportType>, Duration)>,
    pub(super) traffic: Arc<Traffic>,
    /// Where fetched chunks of files are kept.
    pub(super) chunk_store: Option<Arc<ChunkStore>>,
    pub(super) identity_key: Option<SigningKeyPair>,
    pub(super) box_keys: Mutex<BoxKeys>,
    pub(super) identity: RwLock<Option<IdentityFile>>,
    pub(crate) key_ring: Mutex<KeyRing>,
    pub(super) key_ring_lock: tokio::sync::Mutex<()>,
    pub(crate) sync_heads: Mutex<BTreeMap<String, i64>>,
    pub(super) log_pins: Mutex<Option<AccountPins>>,
    pub(super) arrival: Mutex<Arrival>,
    pub(super) own: Mutex<OwnAccount>,
    /// Held while the own log is fetched.
    pub(super) own_lock: tokio::sync::Mutex<()>,
    pub(super) own_standing: Mutex<Option<(Standing, i64)>>,
    /// When the user accepted the new keys of a domain that started over.
    pub(super) started_over: Mutex<HashMap<String, i64>>,
    pub(super) client_name: String,
    pub(super) client_version: String,
    pub(super) connection: RwLock<Connection>,
    pub(super) rpc: Mutex<RpcSlot>,
    pub(super) send_lock: tokio::sync::Mutex<()>,
    pub(super) flush_scheduled: AtomicBool,
    pub(super) ack_scheduled: AtomicBool,
    pub(super) pages_done: AtomicUsize,
    pub(super) last_ack: AtomicI64,
    /// When the server's information was last verified.
    pub(super) information_at: AtomicI64,
    pub(super) ping_now: Arc<tokio::sync::Notify>,
    /// Takes what arrives while the handshake's FINISH waits for its answer.
    pub(super) finishing: Mutex<Option<oneshot::Sender<Inbound>>>,
    pub(super) session_info: RwLock<Option<SessionInfo>>,
    pub(super) events: broadcast::Sender<UpdatePage>,
    /// The home client whose server's proxy this one travels through.
    pub(super) via: Mutex<Option<Weak<Inner>>>,
    pub(super) tunnel: Mutex<Option<Arc<ProxyTunnel>>>,
    pub(super) proxy_remote: AtomicBool,
    // one slot per domain, so a slow handshake with one server never holds up the others
    pub(crate) remote_clients:
        Mutex<HashMap<String, Arc<tokio::sync::Mutex<Option<SocialboxClient>>>>>,
    // the proofs of work this client did, so no server spends its power on work of its choosing
    pub(super) work: Mutex<Work>,
    pub(crate) sync: SyncState,
    pub(crate) contacts: ContactsState,
    pub(crate) authors: super::spaces::AuthorsState,
    pub(crate) files: FilesState,
    pub(crate) boards: BoardsState,
    pub(crate) chats: ChatsState,
    pub(crate) pictures: PicturesState,
    pub(crate) inbox: InboxState,
    pub(crate) transparency: TransparencyState,
    pub(crate) notifications: NotificationsState,
    pub(crate) p2p: P2pState,
    pub(super) history: Mutex<Option<LocalHistory>>,
    pub(super) inbox_window: usize,
    pub(super) link: Mutex<Link>,
    /// Held while the connection is reopened or the session renewed.
    pub(super) reconnect: tokio::sync::Mutex<()>,
    pub(super) connection_generation: AtomicU64,
    pub(super) closed: AtomicBool,
    pub(super) tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

/// What a client starts with.
pub(super) struct Setup {
    pub(super) resolver: Arc<ServerResolver>,
    pub(super) domain: String,
    pub(super) address: Option<PeerAddress>,
    /// Tried in this order, at least one.
    pub(super) transports: Vec<TransportType>,
    pub(super) identity_key: Option<SigningKeyPair>,
    pub(super) box_keys: Vec<KexKeyPair>,
    pub(super) identity: Option<IdentityFile>,
    pub(super) key_ring: KeyRing,
    pub(super) sync_heads: BTreeMap<String, i64>,
    pub(super) log_pins: Option<AccountPins>,
    pub(super) client_name: String,
    pub(super) client_version: String,
    pub(super) timeout: Duration,
    /// The home client whose server's proxy it travels through.
    pub(super) via: Option<Weak<Inner>>,
    pub(super) traffic: Arc<Traffic>,
    /// Where fetched chunks of files are kept.
    pub(super) chunk_store: Option<Arc<ChunkStore>>,
    pub(super) inbox_window: usize,
}

impl Setup {
    /// An anonymous client of a domain over TCP, for changing the rest with `..`.
    pub(super) fn new(resolver: Arc<ServerResolver>, domain: String, key_ring: KeyRing) -> Self {
        Self {
            resolver,
            domain,
            address: None,
            transports: vec![TransportType::Tcp],
            identity_key: None,
            box_keys: vec![],
            identity: None,
            key_ring,
            sync_heads: BTreeMap::new(),
            log_pins: None,
            client_name: DEFAULT_CLIENT_NAME.into(),
            client_version: DEFAULT_CLIENT_VERSION.into(),
            timeout: DEFAULT_TIMEOUT,
            via: None,
            traffic: Arc::default(),
            chunk_store: None,
            inbox_window: DEFAULT_INBOX_WINDOW,
        }
    }
}

impl SocialboxClient {
    pub(super) fn new(setup: Setup) -> Self {
        let Setup {
            resolver,
            domain,
            address,
            transports,
            identity_key,
            box_keys,
            identity,
            key_ring,
            sync_heads,
            log_pins,
            client_name,
            client_version,
            timeout,
            via,
            traffic,
            chunk_store,
            inbox_window,
        } = setup;
        let kind = transports[0];
        Self {
            inner: Arc::new(Inner {
                resolver,
                domain,
                address,
                route: Mutex::new((transports, timeout)),
                traffic,
                chunk_store,
                identity_key,
                box_keys: Mutex::new(BoxKeys {
                    keys: box_keys,
                    ..Default::default()
                }),
                identity: RwLock::new(identity),
                key_ring: Mutex::new(key_ring),
                key_ring_lock: tokio::sync::Mutex::new(()),
                sync_heads: Mutex::new(sync_heads),
                log_pins: Mutex::new(log_pins),
                arrival: Mutex::default(),
                own: Mutex::default(),
                own_lock: tokio::sync::Mutex::new(()),
                own_standing: Mutex::default(),
                started_over: Mutex::default(),
                client_name,
                client_version,
                rpc: Mutex::new(RpcSlot::default()),
                send_lock: tokio::sync::Mutex::new(()),
                flush_scheduled: AtomicBool::new(false),
                ack_scheduled: AtomicBool::new(false),
                pages_done: AtomicUsize::new(0),
                last_ack: AtomicI64::new(0),
                information_at: AtomicI64::new(0),
                ping_now: Default::default(),
                finishing: Mutex::new(None),
                connection: RwLock::new(Connection {
                    transport: None,
                    kind,
                    server: None,
                    session: None,
                }),
                session_info: RwLock::new(None),
                events: broadcast::channel(256).0,
                via: Mutex::new(via),
                tunnel: Mutex::new(None),
                proxy_remote: AtomicBool::new(false),
                remote_clients: Mutex::new(HashMap::new()),
                work: Mutex::new(Work::default()),
                sync: SyncState::default(),
                contacts: ContactsState::default(),
                authors: super::spaces::AuthorsState::default(),
                files: FilesState::default(),
                boards: BoardsState::default(),
                chats: ChatsState::default(),
                pictures: PicturesState::default(),
                inbox: InboxState::default(),
                transparency: Default::default(),
                notifications: NotificationsState::default(),
                p2p: Default::default(),
                history: Mutex::new(None),
                inbox_window,
                link: Mutex::default(),
                reconnect: tokio::sync::Mutex::new(()),
                connection_generation: AtomicU64::new(0),
                closed: AtomicBool::new(false),
                tasks: Mutex::new(Vec::new()),
            }),
        }
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        for task in self.tasks.get_mut().unwrap().drain(..) {
            task.abort();
        }
        if let Some(t) = self.connection.get_mut().unwrap().transport.take() {
            t.close();
        }
    }
}
