//! Configuring and opening a client: [`Builder`].

use super::state::Setup;
use super::{
    Arrival, ChallengeHandler, DEFAULT_CLIENT_NAME, DEFAULT_CLIENT_VERSION, DEFAULT_TIMEOUT,
    SessionIdentity, SocialboxClient,
};
use crate::client::files::ChunkStore;
use crate::client::inbox::DEFAULT_INBOX_WINDOW;
use crate::client::linking::LinkedAccount;
use crate::crypto::sync::KeyRing;
use crate::crypto::{KexKeyPair, SigningKeyPair, TypedKey};
use crate::error::{Error, Result, StandardError};
use crate::files::{IdentityFile, SessionFile};
use crate::locks::Lock;
use crate::objects::{
    AccountLogHead, AccountLogPage, AccountPins, BotKey, HostKey, HostKeyFingerprint, Peer,
    PeerAddress, ServerInfo,
};
use crate::protocol::{ServerProperty, TransportType, now_ms};
use crate::resolver::ServerResolver;
use crate::transport::Traffic;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

/// What an address's server says about it before signing in ([`Builder::probe`]).
#[derive(Debug, Clone)]
pub struct AddressProbe {
    /// The server's verified information.
    pub server: ServerInfo,
    /// What the server says about itself (`host@domain`): its name, description, website, location, contact, accent
    /// color and picture. `None` when it says nothing.
    pub host: Option<Peer>,
    /// The account, when it exists and anyone may find it. A hidden account is `None` too, as nobody may tell the two
    /// apart, so its owner still signs in with the key.
    pub peer: Option<Peer>,
    /// Whether the server registers new accounts.
    pub registration_open: bool,
    /// Whether the server registers accounts that have an invitation code, while it is not open to everyone.
    pub registration_invitation: bool,
    /// Whether this was the first contact with the domain (its host keys were pinned just now).
    pub first_contact: bool,
}

/// Configures and connects a client.
pub struct Builder {
    resolver: Option<Arc<ServerResolver>>,
    domain: Option<String>,
    address: Option<PeerAddress>,
    transports: Vec<TransportType>,
    identity: Option<IdentityFile>,
    session: Option<SessionIdentity>,
    host_key: Option<SigningKeyPair>,
    bot_key: Option<BotKey>,
    client_name: String,
    client_version: String,
    timeout: Duration,
    challenge_handler: Option<Arc<dyn ChallengeHandler>>,
    via: Option<SocialboxClient>,
    proxy_remote: bool,
    traffic: Arc<Traffic>,
    chunk_store: Option<Arc<ChunkStore>>,
    inbox_window: usize,
    root_secrets: Option<Vec<Vec<u8>>>,
    import_log: Option<AccountLogPage>,
    recovery_key: Option<TypedKey>,
    sync_heads: BTreeMap<String, i64>,
    keeping: Option<(KeyRing, Vec<KexKeyPair>)>,
    linked: Option<LinkedAccount>,
}

impl std::fmt::Debug for Builder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Builder")
            .field("domain", &self.domain)
            .field("address", &self.address)
            .field("transports", &self.transports)
            .finish_non_exhaustive()
    }
}

impl Default for Builder {
    fn default() -> Self {
        Self {
            resolver: None,
            domain: None,
            address: None,
            transports: SocialboxClient::preference_starting_with(TransportType::Tcp),
            identity: None,
            session: None,
            host_key: None,
            bot_key: None,
            client_name: DEFAULT_CLIENT_NAME.into(),
            client_version: DEFAULT_CLIENT_VERSION.into(),
            timeout: DEFAULT_TIMEOUT,
            challenge_handler: None,
            via: None,
            proxy_remote: false,
            traffic: Arc::default(),
            chunk_store: None,
            inbox_window: DEFAULT_INBOX_WINDOW,
            root_secrets: None,
            import_log: None,
            recovery_key: None,
            sync_heads: BTreeMap::new(),
            keeping: None,
            linked: None,
        }
    }
}

impl Builder {
    /// Signs in to (or registers) an account with its identity file; each connection gets new session keys.
    #[must_use]
    pub fn identity(mut self, identity: IdentityFile) -> Self {
        self.address = Some(identity.address.clone());
        self.identity = Some(identity);
        self
    }

    /// The recovery key a new account is registered with, which its log must name right after its genesis: the public
    /// key of a [`RecoveryCode`](crate::client::moving::RecoveryCode) the user has written down.
    #[must_use]
    pub fn recovery_key(mut self, key: TypedKey) -> Self {
        self.recovery_key = Some(key);
        self
    }

    /// Brings a moved account: its whole log with the proofs held of it, its root secrets, and the sync heads its
    /// store must have reached.
    #[must_use]
    pub fn importing(
        mut self,
        log: AccountLogPage,
        root_secrets: Vec<Vec<u8>>,
        sync_heads: BTreeMap<String, i64>,
    ) -> Self {
        self.import_log = Some(log);
        self.root_secrets = Some(root_secrets);
        self.sync_heads = sync_heads;
        self
    }

    /// Carries the secrets and box keys of a session over to the client that takes its place.
    #[must_use]
    pub fn keeping(mut self, ring: KeyRing, box_keys: Vec<KexKeyPair>) -> Self {
        self.keeping = Some((ring, box_keys));
        self
    }

    /// Signs in a session another device linked.
    #[must_use]
    pub fn linked(mut self, account: LinkedAccount) -> Self {
        let session = account.session.clone();
        self.linked = Some(account);
        self.session(session)
    }

    /// Uses existing session keys.
    #[must_use]
    pub fn session(mut self, session: SessionIdentity) -> Self {
        self.address = Some(session.address.clone());
        self.session = Some(session);
        self
    }

    /// Signs in as a bot with its key file.
    ///
    /// # Errors
    ///
    /// Fails when the key file's keys are not valid seeds.
    pub fn bot(mut self, key: BotKey) -> Result<Self> {
        let session = SessionIdentity::from_bot_key(&key)?;
        self.bot_key = Some(key);
        Ok(self.session(session))
    }

    /// Connects as a host with its host key: to another server as this one, or to the domain's own server as its
    /// operator, who administers it and has no account.
    ///
    /// # Errors
    ///
    /// Fails when the domain is not valid.
    pub fn host(mut self, own_domain: &str, host_key: SigningKeyPair) -> Result<Self> {
        self.address = Some(PeerAddress::host(own_domain)?);
        self.host_key = Some(host_key);
        Ok(self)
    }

    /// The server's domain (defaults to the account's).
    #[must_use]
    pub fn server(mut self, domain: &str) -> Self {
        self.domain = Some(domain.to_lowercase());
        self
    }

    /// Connects over this transport only. By default the first one the server offers is used, starting with TCP.
    #[must_use]
    pub fn transport(mut self, transport: TransportType) -> Self {
        self.transports = vec![transport];
        self
    }

    /// Transports in order of preference; ones the server disabled are skipped.
    #[must_use]
    pub fn transports(mut self, transports: Vec<TransportType>) -> Self {
        if !transports.is_empty() {
            self.transports = transports;
        }
        self
    }

    /// The resolver (defaults to one of the system's DNS with pins in memory, which all such clients share).
    pub fn resolver(mut self, resolver: Arc<ServerResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    /// Client name and version sent in the handshake.
    #[must_use]
    pub fn client(mut self, name: &str, version: &str) -> Self {
        self.client_name = name.into();
        self.client_version = version.into();
        self
    }

    /// Call timeout (at least one second).
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_secs(1));
        self
    }

    /// Answers the server's challenges after the handshake.
    pub fn challenge_handler(mut self, handler: Arc<dyn ChallengeHandler>) -> Self {
        self.challenge_handler = Some(handler);
        self
    }

    /// Reaches the server through the account's connected home client (its `/proxy`), over HTTP.
    #[must_use]
    pub fn via(mut self, home: Option<SocialboxClient>) -> Self {
        self.via = home;
        self
    }

    /// Keeps the chunks of files that are downloaded or streamed in a folder, so reading them again fetches nothing.
    /// Every connection the client opens to other servers uses it too.
    #[must_use]
    pub fn chunk_store(mut self, store: Option<Arc<ChunkStore>>) -> Self {
        self.chunk_store = store;
        self
    }

    /// How many mailbox entries the client keeps in memory, the newest ones (at least one). Older mail stays reachable
    /// through the device's history and by listing again.
    #[must_use]
    pub fn inbox_window(mut self, entries: usize) -> Self {
        self.inbox_window = entries.max(1);
        self
    }

    /// Counts what the client moves with another client's ([`SocialboxClient::traffic`]).
    #[must_use]
    pub(crate) fn traffic(mut self, traffic: Arc<Traffic>) -> Self {
        self.traffic = traffic;
        self
    }

    /// Whether connections to other servers go through this account's server when it runs a proxy
    /// ([`SocialboxClient::set_proxy_remote`]). Off by default.
    #[must_use]
    pub fn proxy_remote(mut self, proxy_remote: bool) -> Self {
        self.proxy_remote = proxy_remote;
        self
    }

    /// Asks an address's server about it before signing in, over a short anonymous session: the server's
    /// information and profile, the account (`None` when there is none) and whether the server registers new accounts.
    /// Ask about [`PeerAddress::host`] when only the domain is known.
    ///
    /// # Errors
    ///
    /// Fails when the server cannot be resolved or reached, or refuses the anonymous session.
    pub async fn probe(mut self, address: &PeerAddress) -> Result<AddressProbe> {
        let domain = address.domain().to_owned();
        let resolver = match self.resolver.take() {
            Some(r) => r,
            None => default_resolver()?,
        };
        let first_contact = resolver.host_key_store().pinned_keys(&domain).is_empty();
        let builder = Builder {
            resolver: Some(resolver),
            domain: Some(domain),
            address: None,
            identity: None,
            session: None,
            host_key: None,
            bot_key: None,
            challenge_handler: None,
            via: None,
            ..self
        };
        let client = builder.connect().await?;
        let result = async {
            let server = client.get_server_info().await?;
            // a server that says nothing about itself is still one to sign in to
            let host = client
                .resolve_peer(&PeerAddress::host(&server.domain)?)
                .await
                .ok();
            let peer = if address.is_host() {
                host.clone()
            } else {
                match client.resolve_peer(address).await {
                    Ok(peer) => Some(peer),
                    Err(e) if e.standard() == Some(StandardError::PeerNotFound) => None,
                    Err(e) => return Err(e),
                }
            };
            Ok(AddressProbe {
                registration_open: server.flag(ServerProperty::REGISTRATION),
                registration_invitation: server.flag(ServerProperty::REGISTRATION_INVITATION),
                server,
                host,
                peer,
                first_contact,
            })
        }
        .await;
        let _ = client.close_session().await;
        client.close();
        result
    }

    /// Renews an exported session as [`SocialboxClient::restore`] does, with this builder's resolver, transports and
    /// timeout instead of the transport the session was exported over.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::restore`] does.
    pub async fn restore(self, file: SessionFile) -> Result<SocialboxClient> {
        let client =
            SocialboxClient::restore_over(file, self.resolver, self.transports, self.timeout)
                .await?;
        client.set_proxy_remote(self.proxy_remote);
        Ok(client)
    }

    /// Opens an exported session with its history as [`SocialboxClient::open`] does, with this builder's resolver,
    /// transports and timeout instead of the transport the session was exported over.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::open`] does.
    pub async fn open(
        self,
        file: SessionFile,
        history: &std::path::Path,
    ) -> Result<SocialboxClient> {
        let client =
            SocialboxClient::open_over(file, history, self.resolver, self.transports, self.timeout)
                .await?;
        client.set_proxy_remote(self.proxy_remote);
        Ok(client)
    }

    /// Connects, completes the handshake and then the challenges (or logs the session when that is all that is left).
    ///
    /// # Errors
    ///
    /// Fails when no server is configured, the server cannot be resolved or reached on any transport, its keys do not
    /// verify, the handshake is refused, or a challenge fails.
    pub async fn connect(mut self) -> Result<SocialboxClient> {
        let domain = self
            .domain
            .clone()
            .or_else(|| self.address.as_ref().map(|a| a.domain().to_owned()))
            .ok_or_else(|| Error::invalid("anonymous clients must name the server domain"))?;
        let (ring, box_keys) = self
            .keeping
            .take()
            .map_or((None, None), |(r, k)| (Some(r), Some(k)));
        let (identity_key, box_keys) = self.take_keys(box_keys)?;
        let resolver = match self.resolver.take() {
            Some(r) => r,
            None => default_resolver()?,
        };
        let head = self.seed(&resolver, &domain)?;
        let key_ring = self.key_ring(ring);
        let client = SocialboxClient::new(Setup {
            resolver,
            domain,
            address: self.address,
            transports: self.transports,
            identity_key,
            box_keys,
            identity: self.identity,
            key_ring,
            sync_heads: self.sync_heads,
            log_pins: head
                .as_ref()
                .and_then(|h| AccountPins::of_head(h, now_ms())),
            client_name: self.client_name,
            client_version: self.client_version,
            timeout: self.timeout,
            via: self.via.as_ref().map(|h| Arc::downgrade(&h.inner)),
            traffic: self.traffic,
            chunk_store: self.chunk_store,
            inbox_window: self.inbox_window,
        });
        client.set_proxy_remote(self.proxy_remote);
        *client.inner.arrival.locked() = Arrival {
            recovery_key: self.recovery_key,
            importing: self.import_log.is_some(),
            log: self.import_log,
            linked_password_key: self.linked.and_then(|l| l.password_key),
        };
        let result = async {
            client.open_transport().await?;
            client.handshake(None).await?;
            client.start_keepalive();
            match &self.challenge_handler {
                Some(handler) => client
                    .complete_challenges(handler.as_ref())
                    .await
                    .map(|_| ()),
                None => client.log_session_if_only_challenge().await,
            }
        }
        .await;
        if let Err(e) = result {
            client.close();
            return Err(e);
        }
        if client.session_info().is_some_and(|s| s.authenticated) {
            client.inner.arrival.locked().linked_password_key = None;
        }
        Ok(client)
    }

    /// The key this session signs with and the keys it opens boxes with: the host's, the session's or new ones.
    fn take_keys(
        &mut self,
        kept: Option<Vec<KexKeyPair>>,
    ) -> Result<(Option<SigningKeyPair>, Vec<KexKeyPair>)> {
        if let Some(host) = self.host_key.take() {
            return Ok((Some(host), vec![]));
        }
        if self.session.is_none() && self.identity.is_none() {
            return Ok((None, vec![]));
        }
        let keys = match self.session.take() {
            Some(s) => s,
            None => SessionIdentity::generate(
                self.address
                    .clone()
                    .ok_or_else(|| Error::invalid("an identity needs the account's address"))?,
            ),
        };
        let box_keys = kept.unwrap_or_else(|| vec![keys.kex_key]);
        Ok((Some(keys.signing_key), box_keys))
    }

    /// Pins the host keys the bot key or identity file names, unless the domain has pins; returns the newest log head
    /// known of the account.
    fn seed(&self, resolver: &ServerResolver, domain: &str) -> Result<Option<AccountLogHead>> {
        let store = resolver.host_key_store();
        let seed_pins = |keys: &[HostKey]| -> Result<()> {
            if store.pinned_keys(domain).is_empty() && !keys.is_empty() {
                store.set_pinned_keys(domain, keys.iter().map(HostKeyFingerprint::of).collect())?;
            }
            Ok(())
        };
        let mut head = None;
        if let Some(bot) = &self.bot_key
            && bot.address.domain() == domain
        {
            seed_pins(&bot.host_keys)?;
            head = bot.log_head.clone();
        }
        if let Some(identity) = &self.identity
            && identity.address.domain() == domain
        {
            seed_pins(&identity.host_keys)?;
            head = identity.log_head.clone();
        }
        Ok(self.linked.as_ref().map(|l| l.head.clone()).or(head))
    }

    fn key_ring(&mut self, kept: Option<KeyRing>) -> KeyRing {
        // the ring needs the address to derive keys from its secrets (sending, syncing), as restored sessions have it
        let origin = self
            .identity
            .as_ref()
            .map(|i| i.origin().clone())
            .or_else(|| self.linked.as_ref().map(|l| l.origin.clone()))
            .or_else(|| self.address.clone());
        let (secrets, vaults) = match kept {
            Some(ring) => (ring.secrets().to_vec(), ring.vaults().clone()),
            None => (
                self.root_secrets.take().unwrap_or_default(),
                BTreeMap::new(),
            ),
        };
        KeyRing::new(origin, secrets, vaults, vec![])
    }
}

/// The resolver of clients that were given none. They share it, so a domain's keys stay pinned between them.
#[cfg(feature = "dns")]
pub(super) fn default_resolver() -> Result<Arc<ServerResolver>> {
    static DEFAULT: std::sync::OnceLock<Arc<ServerResolver>> = std::sync::OnceLock::new();
    if let Some(resolver) = DEFAULT.get() {
        return Ok(resolver.clone());
    }
    let resolver = Arc::new(ServerResolver::system()?);
    Ok(DEFAULT.get_or_init(|| resolver).clone())
}

#[cfg(not(feature = "dns"))]
pub(super) fn default_resolver() -> Result<Arc<ServerResolver>> {
    Err(Error::invalid(
        "without the dns feature a resolver must be given",
    ))
}
