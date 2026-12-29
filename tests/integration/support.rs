//! Resolvers, accounts and answers the tests share.

use rsocialbox::BoxFuture;
use rsocialbox::client::{ChallengeHandler, RecoveryCode, SessionIdentity};
use rsocialbox::crypto::{KexKeyPair, SigningKeyPair, uuid_v7};
use rsocialbox::files::IdentityFile;
use rsocialbox::objects::{Challenge, InputType, PeerAddress, SessionFlag};
use rsocialbox::protocol::TransportType;
use rsocialbox::resolver::{MemoryHostKeyStore, ServerResolver};
use rsocialbox::{Error, SocialboxClient, StandardError};
use std::collections::BTreeMap;
use std::sync::Arc;

pub(crate) const COFFEE: &str = "coffee.com";

pub(crate) const MALLORY: &str = "mallory.com";

/// A private server with mail, chats, files and calls; registering takes an invitation of its administrator.
pub(crate) const TEAPOT: &str = "teapot.com";

/// Every test server. Anyone may register on coffee.com only, which runs every function set;
/// milk.com hosts boards and sugar.com chats.
pub(crate) const SERVERS: [&str; 4] = [COFFEE, TEAPOT, "milk.com", "sugar.com"];

pub(crate) const TRANSPORTS: [TransportType; 3] = [
    TransportType::Tcp,
    TransportType::WebSocket,
    TransportType::Http,
];

/// A resolver with the mocks loaded, or `None` to skip.
pub(crate) fn resolver() -> Option<Arc<ServerResolver>> {
    let path = std::env::var("SOCIALBOX_DNS_MOCKS").ok()?;
    let resolver = ServerResolver::new(None, Arc::new(MemoryHostKeyStore::default()));
    resolver
        .load_mocks(path.as_ref())
        .expect("the DNS mock file loads");
    Some(Arc::new(resolver))
}

macro_rules! require_servers {
    () => {
        match resolver() {
            Some(r) => r,
            None => {
                eprintln!("skipped: SOCIALBOX_DNS_MOCKS is not set");
                return;
            }
        }
    };
}
pub(crate) use require_servers;

pub(crate) struct Answers {
    /// Answered once: a server locks out a client that repeats a wrong password.
    pub(crate) password: std::sync::Mutex<Option<String>>,
    pub(crate) invitation: Option<String>,
}

impl ChallengeHandler for Answers {
    fn answer<'a>(&'a self, challenge: &'a Challenge) -> BoxFuture<'a, Option<String>> {
        Box::pin(async move {
            let input = challenge.input.as_ref()?;
            match input.kind {
                InputType::None => Some(String::new()),
                InputType::Password => self.password.lock().unwrap().take(),
                InputType::Text if challenge.flag == SessionFlag::VerInvitation => {
                    self.invitation.clone()
                }
                InputType::Text => {
                    let field = challenge
                        .parameters
                        .as_ref()
                        .and_then(|p| rsocialbox::encoding::map_get(p, "field"))
                        .and_then(|f| f.as_str());
                    (field == Some("display_name")).then(|| "Test User".to_owned())
                }
                _ => None,
            }
        })
    }
}

pub(crate) fn random_address(prefix: &str) -> PeerAddress {
    random_address_at(prefix, COFFEE)
}

pub(crate) fn random_address_at(prefix: &str, domain: &str) -> PeerAddress {
    PeerAddress::new(
        &format!("{prefix}_{}", &uuid_v7().simple().to_string()[20..]),
        domain,
    )
    .unwrap()
}

pub(crate) async fn register(
    resolver: &Arc<ServerResolver>,
    transport: TransportType,
) -> (IdentityFile, SocialboxClient) {
    register_at(resolver, COFFEE, transport).await
}

/// A new account anyone may find, which most tests rely on.
pub(crate) async fn register_at(
    resolver: &Arc<ServerResolver>,
    domain: &str,
    transport: TransportType,
) -> (IdentityFile, SocialboxClient) {
    let (identity, client) = register_hidden(resolver, domain, transport).await;
    client
        .set_discoverable(true)
        .await
        .expect("becomes discoverable");
    (identity, client)
}

/// A new account as every account starts: nobody finds it without a reach pass.
pub(crate) async fn register_hidden(
    resolver: &Arc<ServerResolver>,
    domain: &str,
    transport: TransportType,
) -> (IdentityFile, SocialboxClient) {
    let code = RecoveryCode::generate();
    register_with(resolver, domain, transport, &code).await
}

/// A new hidden account whose recovery code the test keeps.
pub(crate) async fn register_with(
    resolver: &Arc<ServerResolver>,
    domain: &str,
    transport: TransportType,
    code: &RecoveryCode,
) -> (IdentityFile, SocialboxClient) {
    let identity = IdentityFile::generate(random_address_at("rs", domain));
    let client = SocialboxClient::builder()
        .identity(identity.clone())
        .recovery_key(code.public_key())
        .transport(transport)
        .resolver(resolver.clone())
        .challenge_handler(admission(resolver, domain).await)
        .connect()
        .await
        .expect("registers");
    (identity, client)
}

/// Another device of an account.
pub(crate) async fn sign_in(
    resolver: &Arc<ServerResolver>,
    identity: &IdentityFile,
) -> SocialboxClient {
    SocialboxClient::builder()
        .identity(identity.clone())
        .resolver(resolver.clone())
        .connect()
        .await
        .expect("signs in")
}

/// What answers the challenges of a server that takes invitations only.
pub(crate) async fn admission(resolver: &Arc<ServerResolver>, domain: &str) -> Arc<Answers> {
    Arc::new(Answers {
        password: None.into(),
        invitation: invitation_code(resolver, domain).await,
    })
}

pub(crate) fn password(password: &str) -> Arc<Answers> {
    Arc::new(Answers {
        password: Some(password.to_owned()).into(),
        invitation: None,
    })
}

/// A code that admits any number of accounts to a closed server, made once per run; none where anyone may register.
pub(crate) async fn invitation_code(
    resolver: &Arc<ServerResolver>,
    domain: &str,
) -> Option<String> {
    static CODES: tokio::sync::Mutex<BTreeMap<String, String>> =
        tokio::sync::Mutex::const_new(BTreeMap::new());
    if domain == COFFEE {
        return None;
    }
    let mut codes = CODES.lock().await;
    if !codes.contains_key(domain) {
        let keeper = administrator(resolver, domain).await;
        let created = keeper.invitations().create(Some(0), None).await.unwrap();
        keeper.close();
        codes.insert(domain.to_owned(), created.code);
    }
    codes.get(domain).cloned()
}

/// Signs in as the administrator a closed server's configuration names, registering it on a new server. The keys are
/// those of the Socialbox repository's own tests, so both suites run against the same servers.
pub(crate) async fn administrator(resolver: &Arc<ServerResolver>, domain: &str) -> SocialboxClient {
    const PASSWORD: &str = "the keeper of the test servers";
    // tests run at the same time, and only one of them can register it
    static REGISTERING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _registering = REGISTERING.lock().await;
    let client = connect_administrator(resolver, domain, PASSWORD).await;
    if client.management().is_available().await.unwrap() {
        return client;
    }
    // just registered: administering takes a password set before the session started
    client.set_password(PASSWORD).await.unwrap();
    client.close();
    connect_administrator(resolver, domain, PASSWORD).await
}

pub(crate) async fn connect_administrator(
    resolver: &Arc<ServerResolver>,
    domain: &str,
    password: &str,
) -> SocialboxClient {
    let seed = |purpose: &str| {
        rsocialbox::crypto::hash(
            format!("socialbox test administrator {domain} {purpose}").as_bytes(),
        )
    };
    let address = PeerAddress::new("keeper", domain).unwrap();
    let mut identity = IdentityFile::generate(address.clone());
    identity.account_key = SigningKeyPair::from_seed(&seed("account"));
    SocialboxClient::builder()
        .identity(identity)
        .session(SessionIdentity {
            address,
            signing_key: SigningKeyPair::from_seed(&seed("session")),
            kex_key: KexKeyPair::from_seed(&seed("encryption")),
        })
        .recovery_key(
            SigningKeyPair::from_seed(&seed("recovery"))
                .public_key()
                .clone(),
        )
        .resolver(resolver.clone())
        .challenge_handler(self::password(password))
        .connect()
        .await
        .expect("the administrator signs in")
}

/// Whether a call failed with a protocol error.
pub(crate) fn failed_with<T>(result: Result<T, Error>, error: StandardError) -> bool {
    result.is_err_and(|e| e.standard() == Some(error))
}

/// A name for a public board or chat that no other test uses.
pub(crate) fn space_name() -> String {
    format!("rs_{}", &uuid_v7().simple().to_string()[20..])
}

pub(crate) fn scratch_dir(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("rsocialbox-it-{name}-{}", uuid_v7().simple()))
}

pub(crate) struct ForwardMail(pub(crate) tokio::sync::mpsc::UnboundedSender<()>);

impl rsocialbox::BotHandler for ForwardMail {
    fn on_mail(
        &self,
        _mail: rsocialbox::client::bot::BotMail,
    ) -> BoxFuture<'_, rsocialbox::Result<()>> {
        let _ = self.0.send(());
        Box::pin(async { Ok(()) })
    }
}

// Calls (p2p): signals between two real accounts, without media, so a call that won't connect in an app can be
// pinned on the servers and this crate, or on the app

pub(crate) const OFFER_SDP: &str =
    "v=0\r\no=- 1 2 IN IP4 0.0.0.0\r\na=fingerprint:sha-256 AA:BB:CC\r\n";

/// The first mail of a type that arrives.
pub(crate) async fn await_message(
    client: &SocialboxClient,
    kind: rsocialbox::objects::InboxMessageType,
) -> rsocialbox::client::inbox::OpenedMessage {
    for _ in 0..40 {
        for entry in client.inbox().sync().await.unwrap() {
            if let Ok(opened) = client.inbox().open(&entry).await
                && opened.message.kind == kind
            {
                return opened;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    panic!("no {kind:?} arrived");
}

// Recovery, linking, moving, and what a device missed while it was away

/// Tries every 250 ms, for up to ten seconds, until something is there.
pub(crate) async fn eventually<T>(what: &str, mut ask: impl AsyncFnMut() -> Option<T>) -> T {
    for _ in 0..40 {
        if let Some(found) = ask().await {
            return found;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    panic!("{what} never happened");
}
