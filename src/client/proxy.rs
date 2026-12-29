//! Reaching other servers through the home server: [`ProxyTunnel`] and the per-domain clients.

use super::{Inner, RENEW_BEFORE_MS, SocialboxClient, not_connected};
use crate::BoxFuture;
use crate::crypto::{TicketRequest, hash, ticket_id};
use crate::encoding::{Bytes, Encoding, b64, decode_typed, encode_typed};
use crate::error::{Error, Result, StandardError, VerificationReason};
use crate::locks::Lock;
use crate::objects::{HostKeyFingerprint, ProxyTicket};
use crate::protocol::mode;
use crate::protocol::{ServerProperty, TransportType, header, method, now_ms};
use crate::transport::{HttpRequest, RequestFactory, Target};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};

/// A ticket with the session it was given to and the number of its last request.
#[derive(Debug)]
struct Numbered {
    ticket: ProxyTicket,
    session: Option<uuid::Uuid>,
    requests: i64,
}

/// What a user decided about a domain that started over, as the account's devices share it.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct AcceptedHostKeys {
    keys: Vec<HostKeyFingerprint>,
    accepted: i64,
}

/// Reaches another server through the home server's proxy mode: the session to that server travels over HTTP inside the
/// tunnel, so the home server sees only sealed envelopes.
#[derive(Debug)]
pub struct ProxyTunnel {
    home: Weak<Inner>,
    domain: String,
    anonymous: bool,
    ticket: tokio::sync::Mutex<Option<Numbered>>,
}

impl ProxyTunnel {
    /// A tunnel to `domain` through the home server, opened anonymously when the client has no identity.
    pub(super) fn new(home: Weak<Inner>, domain: String, anonymous: bool) -> Self {
        Self {
            home,
            domain,
            anonymous,
            ticket: tokio::sync::Mutex::default(),
        }
    }

    /// The proxied domain.
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// The ticket and the number of the next request made with it.
    async fn ticket(&self, home: &SocialboxClient) -> Result<(Bytes, i64)> {
        let mut held = self.ticket.lock().await;
        let session = home.session_uuid();
        if held
            .as_ref()
            .is_none_or(|t| t.ticket.expires - now_ms() < RENEW_BEFORE_MS || t.session != session)
        {
            let ticket: ProxyTicket = home.call(method::PROXY_OPEN, crate::params! {"domain" => self.domain.as_str(), "anonymous" => self.anonymous}).await?;
            let record = home.resolver().resolve_record(&self.domain).await?;
            let same = |k: &HostKeyFingerprint| {
                let mut theirs = ticket.keys.iter();
                theirs.any(|f| f.as_slice() == k.fingerprint)
            };
            if !record.keys.iter().any(same) {
                return Err(Error::verification(
                    VerificationReason::DnsMismatch,
                    format!(
                        "the home server finds other host keys for {} than this device",
                        self.domain
                    ),
                ));
            }
            *held = Some(Numbered {
                ticket,
                session,
                requests: 0,
            });
        }
        let current = held.as_mut().ok_or(Error::Closed)?;
        current.requests += 1;
        Ok((current.ticket.ticket.clone(), current.requests))
    }
}

impl RequestFactory for ProxyTunnel {
    fn target<'a>(&'a self, request: &'a HttpRequest<'_>) -> BoxFuture<'a, Result<Target>> {
        Box::pin(async move {
            let home = SocialboxClient {
                inner: self.home.upgrade().ok_or(Error::Closed)?,
            };
            let (ticket, number) = self.ticket(&home).await?;
            let server = home.server().ok_or_else(|| not_connected(1))?;
            let base = server.record.endpoint(TransportType::Http);
            let body_hash = hash(&request.body);
            let proof = TicketRequest {
                method: request.method.as_str(),
                mode: request.mode.unwrap_or_default(),
                path: request.path,
                number,
                chunk: 0,
                range: "",
                length: request.body.len() as i64,
                body_hash: &body_hash,
            }
            .proof(&ticket);
            let mut headers = vec![
                (header::MODE, mode::PROXY.to_owned()),
                (header::PROXY_TICKET, b64(&ticket_id(&ticket))),
                (header::PROXY_REQUEST, number.to_string()),
                (header::PROXY_BODY_HASH, b64(&body_hash)),
                (header::PROXY_PROOF, b64(&proof)),
                (header::PROXY_PATH, request.path.to_owned()),
            ];
            if let Some(mode) = request.mode {
                headers.push((header::PROXY_MODE, mode.to_owned()));
            }
            Ok(Target {
                url: format!("{}/", base.trim_end_matches('/')),
                headers,
            })
        })
    }
}

impl SocialboxClient {
    /// The proxy tunnel this client travels through, if any.
    #[must_use]
    pub fn tunnel(&self) -> Option<Arc<ProxyTunnel>> {
        self.inner.tunnel.locked().clone()
    }

    /// Whether connections to other servers go through this server's proxy.
    #[must_use]
    pub fn is_proxy_remote(&self) -> bool {
        self.inner.proxy_remote.load(Ordering::SeqCst)
    }

    /// Sends connections to other servers through this server's proxy (hiding the client's address from them).
    pub fn set_proxy_remote(&self, proxy_remote: bool) {
        self.inner
            .proxy_remote
            .store(proxy_remote, Ordering::SeqCst);
    }

    /// Whether a connection to another domain goes through this client's proxy.
    #[must_use]
    pub fn proxies(&self, other_domain: &str) -> bool {
        self.is_proxy_remote()
            && other_domain != self.domain()
            && self.server().is_some_and(|s| s.info.supports("proxy"))
    }

    /// The client of the domain a public space is created at, refusing a domain that creates spaces for its own
    /// accounts only (`remote_create` unset).
    pub(crate) async fn for_create(
        &self,
        other_domain: &str,
        remote_create: ServerProperty,
    ) -> Result<SocialboxClient> {
        let origin = self.for_domain(other_domain).await?;
        if !other_domain.eq_ignore_ascii_case(self.domain())
            && !origin.server().is_some_and(|s| s.info.flag(remote_create))
        {
            return Err(Error::protocol(
                StandardError::Forbidden,
                format!("{other_domain} creates spaces for its own accounts only"),
            ));
        }
        Ok(origin)
    }

    /// Refuses to create a private space on a server that hosts none, before anything is made for it.
    pub(crate) async fn require_private_spaces(&self, domain: &str) -> Result<()> {
        let origin = self.for_domain(domain).await?;
        if !origin
            .server()
            .is_some_and(|s| s.info.flag(ServerProperty::PRIVATE_SPACES))
        {
            return Err(Error::protocol(
                StandardError::FeatureDisabled,
                format!("{domain} hosts no private spaces"),
            ));
        }
        Ok(())
    }

    /// A client of another server signed in as this session (a remote peer session), opened on first use and kept
    /// until this client closes; this client's own domain returns this client.
    ///
    /// # Errors
    ///
    /// Fails for an anonymous session, or when the other server cannot be resolved or reached, or refuses the remote
    /// session.
    pub async fn for_domain(&self, other_domain: &str) -> Result<SocialboxClient> {
        let other_domain = other_domain.to_lowercase();
        if other_domain == self.domain() {
            return Ok(self.clone());
        }
        let identity = self.session_identity().ok_or_else(|| {
            Error::protocol(
                StandardError::Unauthorized,
                "only user sessions can sign in to other servers",
            )
        })?;
        let slot = self
            .inner
            .remote_clients
            .locked()
            .entry(other_domain.clone())
            .or_default()
            .clone();
        let mut slot = slot.lock().await;
        if let Some(existing) = slot.as_ref() {
            if existing.is_connected() {
                return Ok(existing.clone());
            }
            // a dropped connection keeps its session, and reopening the transport is far cheaper than a handshake
            if existing.resume_connection().await {
                return Ok(existing.clone());
            }
            existing.close();
        }
        // the other server may not offer this client's transport, so the others are tried after it
        let client = SocialboxClient::builder()
            .session(identity)
            .server(&other_domain)
            .resolver(self.inner.resolver.clone())
            .client(&self.inner.client_name, &self.inner.client_version)
            .transports(Self::preference_starting_with(self.transport_type()))
            .timeout(self.timeout())
            .traffic(self.traffic())
            .chunk_store(self.inner.chunk_store.clone())
            .via(self.proxies(&other_domain).then(|| self.clone()))
            .connect()
            .await?;
        *slot = Some(client.clone());
        Ok(client)
    }

    /// An anonymous client of another server, through the proxy when the home server runs it. Public things content
    /// names, such as hotlink cards, are resolved with it, so a sender cannot use them to learn who read its content
    /// and when. This client's own domain returns this client, since the home server knows its user anyway.
    ///
    /// # Errors
    ///
    /// Fails when the other server cannot be resolved or reached, or refuses the session.
    pub async fn anonymous_of(&self, other_domain: &str) -> Result<SocialboxClient> {
        let other_domain = other_domain.to_lowercase();
        if other_domain == self.domain() {
            return Ok(self.clone());
        }
        let key = format!("anonymous:{other_domain}");
        let slot = self
            .inner
            .remote_clients
            .locked()
            .entry(key)
            .or_default()
            .clone();
        let mut slot = slot.lock().await;
        if let Some(existing) = slot.as_ref() {
            if existing.is_connected() {
                return Ok(existing.clone());
            }
            existing.close();
        }
        let client = SocialboxClient::builder()
            .server(&other_domain)
            .resolver(self.inner.resolver.clone())
            .client(&self.inner.client_name, &self.inner.client_version)
            .traffic(self.traffic())
            .chunk_store(self.inner.chunk_store.clone())
            .via(self.proxies(&other_domain).then(|| self.clone()))
            .connect()
            .await?;
        *slot = Some(client.clone());
        Ok(client)
    }

    /// The signed in connections to other servers that are open now.
    pub(crate) fn connected_remotes(&self) -> Vec<SocialboxClient> {
        let slots: Vec<_> = self
            .inner
            .remote_clients
            .locked()
            .values()
            .cloned()
            .collect();
        slots
            .into_iter()
            .filter_map(|slot| slot.try_lock().ok()?.clone())
            .filter(|c| c.is_connected() && c.session_identity().is_some())
            .collect()
    }

    /// Accepts the keys a domain published after it lost its old ones, on the user's word alone: it counts as another
    /// server from now on. The account's other devices follow.
    ///
    /// # Errors
    ///
    /// Fails when the domain publishes other keys, or the decision cannot be shared.
    pub async fn accept_host_keys(
        &self,
        other_domain: &str,
        keys: &[HostKeyFingerprint],
    ) -> Result<()> {
        self.inner
            .resolver
            .accept_host_keys(other_domain, keys)
            .await?;
        if other_domain == self.domain() || self.address().is_none() {
            return Ok(());
        }
        let decision = AcceptedHostKeys {
            keys: keys.to_vec(),
            accepted: now_ms(),
        };
        let encoded = encode_typed(Encoding::Msgpack, &decision)?;
        self.sync()
            .put(super::sync::HOST_KEYS, other_domain, encoded)
            .await?;
        self.start_over(other_domain, decision).await;
        for key in [other_domain.to_owned(), format!("anonymous:{other_domain}")] {
            let slot = self.inner.remote_clients.locked().remove(&key);
            if let Some(slot) = slot
                && let Some(remote) = slot.lock().await.take()
            {
                remote.close();
            }
        }
        Ok(())
    }

    pub(crate) async fn on_accepted_host_keys(&self, values: BTreeMap<String, Vec<u8>>) {
        for (domain, value) in values {
            if let Ok(decision) = decode_typed::<AcceptedHostKeys>(Encoding::Msgpack, &value)
                && domain != self.domain()
                && self.started_over(&domain) < decision.accepted
            {
                self.start_over(&domain, decision).await;
            }
        }
    }

    async fn start_over(&self, domain: &str, decision: AcceptedHostKeys) {
        self.inner
            .started_over
            .locked()
            .insert(domain.to_owned(), decision.accepted);
        self.inner.resolver.add_accepted(domain, decision.keys);
        self.transparency().start_over(domain);
        self.boards().start_over(domain).await;
        self.chats().start_over(domain).await;
    }

    /// When the user accepted new keys of a domain, 0 when they never did.
    pub(crate) fn started_over(&self, domain: &str) -> i64 {
        self.inner
            .started_over
            .locked()
            .get(domain)
            .copied()
            .unwrap_or(0)
    }
}
