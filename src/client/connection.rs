//! The connection under a client: transports, the handshake, the RPC session, keepalive and reconnects.

use super::ProxyTunnel;
use super::{
    ACK_DELAY, ACK_PAGES, ACK_PAUSE_MS, CALL_PATIENCE, Hold, INFORMATION_FRESHNESS_MS, Inner,
    KEEPALIVE_INTERVAL, ResolvedServer, RpcSlot, SocialboxClient, is_restarted, not_connected,
    restarted,
};
use crate::crypto::KexKeyPair;
use crate::encoding::{Value, from_value};
use crate::error::{Error, Result, Retry, StandardError, VerificationReason};
use crate::files::IdentityFile;
use crate::locks::{Lock, Shared};
use crate::objects::{
    ClientFinish, ClientHello, DnsRecord, FinishFailure, ServerInfo, UpdatePage, Visit,
};
use crate::protocol::{EnvelopeType, TransportType, VERSION, constant, method, now_ms};
use crate::rpc::{Pending, RpcState};
use crate::session::Session;
use crate::transport::{HttpTransport, Inbound, Transport};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::sync::oneshot;

/// How often a renewal is tried.
const RENEW_INTERVAL_MS: i64 = 60_000;
/// How long a proof bound to the session holds a renewal back.
const PROOF_PAUSE_MS: i64 = 300_000;
/// How long reads are answered from what the device kept after a failed one.
const OFFLINE_RETRY_MS: i64 = 10_000;

/// The error of a refused finish: errors of the transport as they are, any other with its code in `data.reason`.
fn refused(failure: Option<FinishFailure>) -> Error {
    let Some(failure) = failure else {
        return Error::protocol(
            StandardError::RpcBadRequest,
            "the server answered the handshake with nothing",
        );
    };
    let error = StandardError::from_code(i64::from(failure.code));
    let reported = match error {
        e if e.is_transport() => e,
        StandardError::RateLimited => StandardError::TooManyRequests,
        StandardError::InternalServerError => StandardError::ServerError,
        _ => StandardError::HandshakeRefused,
    };
    let mut data = match failure.data {
        Some(Value::Map(entries)) => entries,
        _ => vec![],
    };
    if reported == StandardError::HandshakeRefused {
        data.push(("reason".into(), Value::from(failure.code)));
    }
    Error::Protocol {
        error: reported,
        code: reported.code(),
        message: failure.message.unwrap_or_default(),
        data: (!data.is_empty()).then_some(Value::Map(data)),
        authenticated: false,
    }
}

fn is_unreachable(e: &Error) -> bool {
    matches!(e, Error::Timeout) || e.standard() == Some(StandardError::ServerUnavailable)
}

impl SocialboxClient {
    pub(super) async fn open_transport(&self) -> Result<()> {
        let inner = &self.inner;
        let record = inner.resolver.resolve_record(&inner.domain).await?;
        record.crypto.require_supported()?;
        let (transports, timeout) = inner.route.locked().clone();
        let mut last = None;
        // through the home server's proxy, the session travels over HTTP, which carries everything
        let tunnel = inner.via.locked().clone().map(|home| {
            Arc::new(ProxyTunnel::new(
                home,
                inner.domain.clone(),
                inner.identity_key.is_none(),
            ))
        });
        *inner.tunnel.locked() = tunnel.clone();
        let kinds = if tunnel.is_some() {
            vec![TransportType::Http]
        } else {
            transports
        };
        let more = kinds.len() > 1;
        for kind in kinds {
            let (tx, rx) = mpsc::unbounded_channel();
            let candidate = match &tunnel {
                Some(t) => Transport::http(HttpTransport::with_factory(t.clone(), timeout)?, tx),
                None => {
                    match Transport::open(kind, &record.endpoint(kind), tx, timeout).await {
                        Ok(candidate) => candidate,
                        // a network may block one transport's port alone, so the next is tried
                        Err(e) if more && is_unreachable(&e) => {
                            last = Some(e);
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                }
            };
            let candidate = candidate.counted(inner.traffic.counter(&inner.domain, kind));
            let known = self.known_information(kind, &record, &candidate);
            let reused = known.is_some();
            let checked = async {
                let info = match known {
                    Some(info) => info,
                    None => candidate.info().await?,
                };
                inner.resolver.verify(&inner.domain, &record, &info)?;
                if !info.transports.is_empty() && !info.transports.iter().any(|t| t == kind.name())
                {
                    return Err(Error::protocol(
                        StandardError::TransportDisabled,
                        format!(
                            "{} does not offer the {} transport",
                            inner.domain,
                            kind.name()
                        ),
                    ));
                }
                Ok(info)
            }
            .await;
            match checked {
                Ok(info) => {
                    let carrier = Arc::new(candidate);
                    let mut connection = inner.connection.writing();
                    connection.transport = Some(carrier.clone());
                    connection.kind = kind;
                    connection.server = Some(ResolvedServer {
                        domain: inner.domain.clone(),
                        record: record.clone(),
                        info,
                    });
                    drop(connection);
                    self.spawn_reader(rx);
                    if reused {
                        self.refresh_information(carrier, record);
                    } else {
                        inner.information_at.store(now_ms(), Ordering::SeqCst);
                    }
                    return Ok(());
                }
                Err(e) => {
                    candidate.close();
                    // a network that blocks UDP fails HTTP/3 alone, so the next transport is tried then too
                    if e.standard() != Some(StandardError::TransportDisabled)
                        && !(kind == TransportType::Http3 && is_unreachable(&e))
                    {
                        inner.information_at.store(0, Ordering::SeqCst);
                        return Err(e);
                    }
                    last = Some(e);
                }
            }
        }
        Err(last.unwrap_or_else(|| {
            Error::protocol(StandardError::ServerUnavailable, "no transport to try")
        }))
    }

    /// The server's information from the last connection, when it was the same server over the same transport, a short
    /// while ago, and it worked. Reconnecting then saves a round trip.
    fn known_information(
        &self,
        kind: TransportType,
        record: &DnsRecord,
        candidate: &Transport,
    ) -> Option<ServerInfo> {
        candidate.silence()?;
        let c = self.inner.connection.reading();
        let server = c.server.as_ref()?;
        let fresh =
            now_ms() - self.inner.information_at.load(Ordering::SeqCst) < INFORMATION_FRESHNESS_MS;
        let worked = c.transport.as_ref().is_some_and(|t| t.is_answered());
        (fresh && worked && c.kind == kind && server.record == *record).then(|| server.info.clone())
    }

    /// Reads the information a connection was opened without, dropping the connection when it does not verify.
    fn refresh_information(&self, carrier: Arc<Transport>, record: DnsRecord) {
        let weak = Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            // when the connection fails, its calls find out themselves
            let Ok(info) = carrier.info().await else {
                return;
            };
            let Some(inner) = weak.upgrade() else { return };
            if inner
                .resolver
                .verify(&inner.domain, &record, &info)
                .is_err()
            {
                inner.information_at.store(0, Ordering::SeqCst);
                return carrier.close();
            }
            let mut c = inner.connection.writing();
            if c.transport
                .as_ref()
                .is_some_and(|t| Arc::ptr_eq(t, &carrier))
            {
                c.server = Some(ResolvedServer {
                    domain: inner.domain.clone(),
                    record,
                    info,
                });
                inner.information_at.store(now_ms(), Ordering::SeqCst);
            }
        });
    }

    fn spawn_reader(&self, mut rx: mpsc::UnboundedReceiver<Inbound>) {
        let weak: Weak<Inner> = Arc::downgrade(&self.inner);
        let task = tokio::spawn(async move {
            while let Some(inbound) = rx.recv().await {
                let Some(inner) = weak.upgrade() else { return };
                SocialboxClient { inner }.on_inbound(inbound);
            }
        });
        self.inner.tasks.locked().push(task);
    }

    /// What a transport received: the handshake's answer, an envelope of RPC messages, or a failure that loses what
    /// was in flight.
    fn on_inbound(&self, inbound: Inbound) {
        // the old session's messages still arrive while a renewal waits for its answer
        let answers = match &inbound {
            Inbound::Envelope(sealed) => sealed.header.kind == EnvelopeType::Finish,
            Inbound::Error(_) => true,
        };
        if answers && let Some(finishing) = self.inner.finishing.locked().take() {
            let _ = finishing.send(inbound);
            return;
        }
        let sealed = match inbound {
            Inbound::Envelope(sealed) => sealed,
            // Whether the calls it carried ran is unknown, so they fail and the RPC starts over
            Inbound::Error(e) => return self.reset_rpc(&e, None),
        };
        let Some(session) = self.inner.connection.reading().session.clone() else {
            return;
        };
        // Forged, replayed or malformed envelopes are dropped; calls they would have answered time out
        let Ok(envelope) = session.open(&sealed) else {
            return;
        };
        let state = self.rpc();
        match state.receive(&envelope.body, constant::MAX_FRAME_SIZE) {
            Ok(received) => {
                let pages = received.pages.len();
                for page in received.pages {
                    // a malformed page is dropped; update streams catch up by polling
                    if let Ok(page) = from_value::<UpdatePage>(page) {
                        let _ = self.inner.events.send(page);
                    }
                }
                if received.queued {
                    self.flush_later(|inner| &inner.flush_scheduled, ACK_DELAY);
                }
                if pages > 0
                    && self.inner.pages_done.fetch_add(pages, Ordering::SeqCst) + pages >= ACK_PAGES
                {
                    let now = now_ms();
                    let wait = (self.inner.last_ack.load(Ordering::SeqCst) + ACK_PAUSE_MS - now)
                        .clamp(0, ACK_PAUSE_MS);
                    if self.flush_later(
                        |inner| &inner.ack_scheduled,
                        Duration::from_millis(wait as u64),
                    ) {
                        self.inner.last_ack.store(now + wait, Ordering::SeqCst);
                    }
                }
            }
            Err(e) => self.reset_rpc(
                &Error::protocol(
                    StandardError::RpcBadRequest,
                    format!("the server broke the RPC protocol: {e}"),
                ),
                Some(&state),
            ),
        }
    }

    /// The session's RPC state, a new one when there is none or it failed.
    fn rpc(&self) -> Arc<RpcState> {
        let mut slot = self.inner.rpc.locked();
        match &slot.state {
            Some(state) if !state.is_aborted() => state.clone(),
            _ => {
                let state = Arc::new(RpcState::client());
                *slot = RpcSlot {
                    state: Some(state.clone()),
                    listening: false,
                };
                state
            }
        }
    }

    /// Fails what the RPC state had in flight and drops it, so the next call starts over with a Bootstrap. With
    /// `expected`, only when that state is still the current one.
    fn reset_rpc(&self, cause: &Error, expected: Option<&Arc<RpcState>>) {
        if cause.is(StandardError::SessionExpired) && !is_restarted(cause) {
            self.inner.link.locked().keys_refused = true;
        }
        let old = {
            let mut slot = self.inner.rpc.locked();
            if expected.is_some_and(|e| !slot.state.as_ref().is_some_and(|s| Arc::ptr_eq(s, e))) {
                return;
            }
            std::mem::take(&mut *slot).state
        };
        if let Some(old) = old {
            old.fail(cause);
            self.inner
                .connection_generation
                .fetch_add(1, Ordering::SeqCst);
        }
    }

    pub(super) fn restart_rpc(&self, refusal: &Error, sent_on: &Arc<RpcState>) {
        self.reset_rpc(&restarted(refusal), Some(sent_on));
    }

    /// Sends queued acknowledgements after a delay when no call carries them first; `false` when that is scheduled already.
    fn flush_later(&self, scheduled: fn(&Inner) -> &AtomicBool, delay: Duration) -> bool {
        if self.inner.closed.load(Ordering::SeqCst)
            || scheduled(&self.inner).swap(true, Ordering::SeqCst)
        {
            return false;
        }
        let weak = Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let Some(inner) = weak.upgrade() else { return };
            scheduled(&inner).store(false, Ordering::SeqCst);
            // a failure started the RPC over; the next call sends again
            let _ = SocialboxClient { inner }.flush_rpc(Duration::ZERO).await;
        });
        true
    }

    /// Sends what the RPC state has queued, in as many envelopes as it takes. Calls pipelined on a question still in
    /// flight wait for its Return first. With a `wait` (HTTP), sends at least one envelope and lets the server hold
    /// it that long for pushes.
    pub(crate) async fn flush_rpc(&self, wait: Duration) -> Result<()> {
        let (session, carrier) = {
            let c = self.inner.connection.reading();
            (c.session.clone(), c.transport.clone())
        };
        let state = self.inner.rpc.locked().state.clone();
        let (Some(state), Some(session), Some(carrier)) = (state, session, carrier) else {
            return Ok(());
        };
        loop {
            let (envelope, blocker) = {
                let _guard = self.inner.send_lock.lock().await;
                self.inner.pages_done.store(0, Ordering::SeqCst);
                match state.flush() {
                    Some(body) => (Some(session.seal_messages(&body)?), None),
                    None if !wait.is_zero() => (
                        Some(session.seal_messages(&crate::rpc::empty_messages())?),
                        None,
                    ),
                    None => match state.blocker() {
                        Some(blocker) => (None, Some(blocker)),
                        // the answer the calls waited for came in between
                        None if state.has_queued() => continue,
                        None => return Ok(()),
                    },
                }
            };
            if let Some(mut blocker) = blocker {
                if tokio::time::timeout(self.timeout(), blocker.wait_for(|done| *done))
                    .await
                    .is_err()
                {
                    return Ok(());
                }
                continue;
            }
            let (envelope, sent_by, sent_on) = (envelope.unwrap(), carrier.clone(), state.clone());
            let weak = Arc::downgrade(&self.inner);
            let sending = async move {
                let sent = sent_by.send(&envelope, wait).await;
                if let (Err(e), Some(inner)) = (&sent, weak.upgrade()) {
                    SocialboxClient { inner }.reset_rpc(e, Some(&sent_on));
                }
                sent
            };
            if carrier.kind().is_streaming() {
                sending.await?;
            } else {
                // The envelope holds messages that are queued nowhere else, so the request goes on when its caller
                // stops waiting. A newer held request ends this one
                tokio::spawn(sending).await.unwrap_or(Err(Error::Closed))?;
            }
            if !wait.is_zero() {
                return Ok(());
            }
        }
    }

    /// Waits up to `wait` for the server to push updates: over HTTP by holding a request open, while streaming
    /// transports deliver pushes as they come.
    ///
    /// # Errors
    ///
    /// Fails when the client is not connected, or the held request fails.
    pub async fn await_pushes(&self, wait: Duration) -> Result<()> {
        self.require_connected().await?;
        self.rpc();
        let streaming = self.transport_type().is_streaming();
        self.flush_rpc(if streaming { Duration::ZERO } else { wait })
            .await
    }

    fn is_ready(&self) -> bool {
        let c = self.inner.connection.reading();
        c.session.is_some() && c.transport.as_ref().is_some_and(|t| t.is_connected())
    }

    async fn require_connected(&self) -> Result<()> {
        if !self.is_ready() && !Box::pin(self.reconnect()).await {
            let link = self.inner.link.locked();
            return Err(match &link.refusal {
                Some(refusal) => refusal.clone_error(),
                None => not_connected(((link.not_before - now_ms() + 999) / 1000).max(1)),
            });
        }
        let refused = || {
            let link = self.inner.link.locked();
            link.keys_refused && now_ms() >= link.renew_not_before
        };
        if refused() {
            let _guard = self.inner.reconnect.lock().await;
            if refused() {
                Box::pin(self.renew()).await?;
            }
        }
        Ok(())
    }

    /// Queues a call on the current RPC state, registering the update listener first on a new one.
    pub(super) async fn start(
        &self,
        method: &str,
        params: Value,
    ) -> Result<(Arc<RpcState>, Pending)> {
        self.require_connected().await?;
        self.start_connected(method, params)
    }

    /// Starts a call on the connection as it is.
    fn start_connected(&self, method: &str, params: Value) -> Result<(Arc<RpcState>, Pending)> {
        let method = crate::encoding::schema::method(method)?;
        let set = method.function_set();
        if set != "management" && self.server().is_some_and(|s| !s.info.supports(set)) {
            return Err(Error::protocol(
                StandardError::RpcMethodNotFound,
                format!("{} does not run the {set} function set", self.inner.domain),
            ));
        }
        let state = self.rpc();
        let mut slot = self.inner.rpc.locked();
        if !slot.listening && slot.state.as_ref().is_some_and(|s| Arc::ptr_eq(s, &state)) {
            slot.listening = true;
            let subscribe = crate::encoding::schema::method(method::UPDATES_SUBSCRIBE)?;
            let params = crate::encoding::map([
                ("listener", crate::rpc::listener()),
                ("streams", Value::Array(vec![])),
            ]);
            let registration = state.call(subscribe, params)?;
            let weak = Arc::downgrade(&self.inner);
            let registered_on = state.clone();
            tokio::spawn(async move {
                if registration.result().await.is_err()
                    && let Some(inner) = weak.upgrade()
                {
                    let mut slot = inner.rpc.locked();
                    if slot
                        .state
                        .as_ref()
                        .is_some_and(|s| Arc::ptr_eq(s, &registered_on))
                    {
                        slot.listening = false;
                    }
                }
            });
        }
        drop(slot);
        let pending = state.call(method, params)?;
        Ok((state, pending))
    }

    /// Runs a handshake for a new session, or for one that takes the place of `renews`.
    pub(super) async fn handshake(&self, renews: Option<uuid::Uuid>) -> Result<()> {
        let inner = &self.inner;
        let (transport, record) = {
            let c = inner.connection.reading();
            (
                c.transport.clone().ok_or_else(|| not_connected(1))?,
                c.server.as_ref().unwrap().record.clone(),
            )
        };
        let ephemeral = KexKeyPair::generate();
        let hello = ClientHello {
            version: VERSION.into(),
            crypto: record.crypto.clone(),
            ephemeral_key: ephemeral.public_key().clone(),
            server_domain: inner.domain.clone(),
        };
        let server_hello = transport.hello(&hello).await?;
        if record
            .active_key(&server_hello.host_key, now_ms())
            .is_none()
            || !inner
                .resolver
                .is_trusted(&inner.domain, &record, &server_hello.host_key, &[])?
        {
            inner.resolver.invalidate(&inner.domain);
            return Err(Error::verification(
                VerificationReason::DnsMismatch,
                format!(
                    "the handshake of {} is signed by a host key that is not published in DNS or not pinned",
                    inner.domain
                ),
            ));
        }
        let (session, transcript) = Session::establish(&hello, &server_hello, &ephemeral)?;
        let shown = inner
            .identity
            .reading()
            .clone()
            .filter(|_| renews.is_none());
        let visit = match (&inner.address, &inner.identity_key) {
            (Some(a), Some(key)) if !a.is_host() && a.domain() != inner.domain => {
                Some(Visit::create(a, &inner.domain, key))
            }
            _ => None,
        };
        let finish = ClientFinish {
            identify_as: inner.address.clone(),
            identity_key: inner.identity_key.as_ref().map(|k| k.public_key().clone()),
            genesis: shown.as_ref().map(IdentityFile::genesis),
            renews,
            visit,
            client_name: inner.client_name.clone(),
            client_version: inner.client_version.clone(),
            ..Default::default()
        };
        let finish = session.seal_finish(
            &transcript,
            finish,
            inner.identity_key.as_ref(),
            shown.as_ref().map(|i| &i.account_key),
        )?;
        let (tx, rx) = oneshot::channel();
        *inner.finishing.locked() = Some(tx);
        let answered = async {
            transport.send(&finish, Duration::ZERO).await?;
            let patience = self.timeout();
            match tokio::time::timeout(patience, rx).await {
                Ok(Ok(Inbound::Envelope(answer))) => Ok(answer),
                Ok(Ok(Inbound::Error(e))) => Err(e),
                Ok(Err(_)) => Err(Error::encoding("the server did not answer the handshake")),
                Err(_) => Err(Error::Timeout),
            }
        }
        .await;
        inner.finishing.locked().take();
        let result = session.open_finish(&answered?)?;
        let Some(info) = result.session.filter(|_| result.error.is_none()) else {
            return Err(refused(result.error));
        };
        self.replace_session(session);
        *inner.session_info.writing() = Some(info);
        Ok(())
    }

    fn replace_session(&self, session: Session) {
        let old = {
            let mut slot = self.inner.rpc.locked();
            self.inner.connection.writing().session = Some(Arc::new(session));
            self.inner.link.locked().keys_refused = false;
            std::mem::take(&mut *slot).state
        };
        self.inner
            .connection_generation
            .fetch_add(1, Ordering::SeqCst);
        if let Some(old) = old {
            // whether these calls ran is unknown, so none is sent again
            old.fail(&Error::protocol(
                StandardError::ServerUnavailable,
                "the session was renewed",
            ));
        }
    }

    /// Renews the session's keys with a new handshake; the caller holds the reconnect lock.
    pub(super) async fn renew(&self) -> Result<()> {
        self.inner.link.locked().renew_not_before = now_ms() + RENEW_INTERVAL_MS;
        let renews = self
            .session_uuid()
            .filter(|_| self.address().is_some_and(|a| !a.is_host()));
        self.handshake(renews).await?;
        // asked for on this very connection: reconnecting here would wait for the lock the caller holds
        let (state, pending) = self.start_connected(method::SESSIONS_GET_STATE, Value::Nil)?;
        let question = pending.question();
        let _ = self.flush_rpc(Duration::ZERO).await;
        let answer = self.await_return(pending, self.timeout()).await;
        if answer.is_err() {
            state.cancel(question);
        }
        *self.inner.session_info.writing() = Some(from_value(answer??)?);
        Ok(())
    }

    fn is_renewal_due(&self, session: &Session) -> bool {
        let idle = {
            let link = self.inner.link.locked();
            link.holds == 0 && now_ms() >= link.proven_until
        };
        let rpc = self.inner.rpc.locked().state.clone();
        idle && session.age().as_millis() as i64 >= constant::SESSION_RENEWAL_MS
            && !self.inner.closed.load(Ordering::SeqCst)
            && self.is_connected()
            && rpc.is_none_or(|r| r.pending_calls() == 0)
    }

    /// Renews the session in the background once it is a day old and nothing depends on it.
    pub(super) fn renew_soon(&self) {
        let Some(current) = self.inner.connection.reading().session.clone() else {
            return;
        };
        if !self.is_renewal_due(&current) {
            return;
        }
        {
            let mut link = self.inner.link.locked();
            if now_ms() < link.renew_not_before {
                return;
            }
            link.renew_not_before = now_ms() + RENEW_INTERVAL_MS;
        }
        let client = self.clone();
        tokio::spawn(async move {
            let _guard = client.inner.reconnect.lock().await;
            let same = client
                .inner
                .connection
                .reading()
                .session
                .as_ref()
                .is_some_and(|s| Arc::ptr_eq(s, &current));
            if same && client.is_renewal_due(&current) {
                // the session goes on with its keys and is renewed later
                let _ = client.renew().await;
            }
        });
    }

    /// The session's UUID, for a proof bound to it; the session is not renewed for the next five minutes.
    pub(crate) async fn proving_session(&self) -> Result<uuid::Uuid> {
        let _guard = self.inner.reconnect.lock().await;
        self.inner.link.locked().proven_until = now_ms() + PROOF_PAUSE_MS;
        self.session_uuid().ok_or_else(|| not_connected(1))
    }

    /// Keeps the session from being renewed until the hold is dropped, for work bound to it (a transfer, a call).
    #[must_use]
    pub fn hold(&self) -> Hold {
        self.inner.link.locked().holds += 1;
        Hold(Arc::downgrade(&self.inner))
    }

    /// The session's UUID, also while it waits to be renewed.
    #[must_use]
    pub fn session_uuid(&self) -> Option<uuid::Uuid> {
        let current = self.inner.connection.reading().session.clone();
        current.map_or_else(|| self.inner.link.locked().resumes, |s| Some(s.uuid()))
    }

    /// Whether what is read now comes from what the device kept, because the server cannot be reached.
    #[must_use]
    pub fn is_offline(&self) -> bool {
        let link = self.inner.link.locked();
        let c = self.inner.connection.reading();
        now_ms() < link.offline_until
            || (!c.transport.as_ref().is_some_and(|t| t.is_connected())
                && (c.session.is_none() || c.server.is_none() || link.failures > 0))
    }

    /// Why the last reconnect failed, `None` once connected: an ended session or changed host keys need the user, and
    /// everything else is tried again.
    #[must_use]
    pub fn connection_error(&self) -> Option<Error> {
        self.inner
            .link
            .locked()
            .trouble
            .as_ref()
            .map(Error::clone_error)
    }

    /// Fetches a value, or takes the one the device holds while the server cannot be reached.
    pub(crate) async fn read_or<T>(
        &self,
        fetch: impl Future<Output = Result<T>>,
        held: impl Fn() -> Option<T>,
    ) -> Result<T> {
        if self.is_offline()
            && let Some(kept) = held()
        {
            self.reconnect_soon();
            return Ok(kept);
        }
        // boxed: held inline, every read would carry its fetch twice
        match Box::pin(fetch).await {
            Err(e) if e.is_transport_failure() => {
                self.set_offline(true);
                held().ok_or(e)
            }
            Ok(fetched) => {
                self.set_offline(false);
                Ok(fetched)
            }
            other => other,
        }
    }

    /// Notes that a read failed for the connection, or that one was answered.
    pub(crate) fn set_offline(&self, offline: bool) {
        let until = if offline {
            now_ms() + OFFLINE_RETRY_MS
        } else {
            0
        };
        self.inner.link.locked().offline_until = until;
    }

    pub(super) fn reconnect_soon(&self) {
        if self.session_uuid().is_none()
            || self.is_connected()
            || now_ms() < self.inner.link.locked().not_before
        {
            return;
        }
        let client = self.clone();
        tokio::spawn(async move {
            client.reconnect().await;
        });
    }

    /// Reopens the connection and checks that the server still knows the session.
    pub async fn resume_connection(&self) -> bool {
        self.reconnect().await && self.get_session_state().await.is_ok()
    }

    pub(super) fn start_keepalive(&self) {
        let weak = Arc::downgrade(&self.inner);
        let task = tokio::spawn(async move {
            loop {
                let (ping_now, silence) = {
                    let Some(inner) = weak.upgrade() else { return };
                    (
                        inner.ping_now.clone(),
                        SocialboxClient { inner }.silence().unwrap_or_default(),
                    )
                };
                let wait = KEEPALIVE_INTERVAL
                    .saturating_sub(silence)
                    .max(Duration::from_secs(1));
                let asked = tokio::time::timeout(wait, ping_now.notified())
                    .await
                    .is_ok();
                let Some(inner) = weak.upgrade() else { return };
                if inner.closed.load(Ordering::SeqCst) {
                    return;
                }
                let client = SocialboxClient { inner };
                // HTTP holds no connection to keep, but the client may move to a transport that does
                if !client.transport_type().is_streaming() {
                    continue;
                }
                client.renew_soon();
                if !asked && client.silence().is_some_and(|s| s < KEEPALIVE_INTERVAL) {
                    continue;
                }
                let carrier = client.inner.connection.reading().transport.clone();
                let alive = match &carrier {
                    Some(t) => t.is_connected() && t.ping().await.is_ok(),
                    None => false,
                };
                if !alive {
                    if let Some(t) = carrier {
                        t.close();
                    }
                    client.reconnect().await;
                }
            }
        });
        self.inner.tasks.locked().push(task);
    }

    /// How long an open streaming connection has been silent.
    fn silence(&self) -> Option<Duration> {
        self.inner
            .connection
            .reading()
            .transport
            .as_ref()
            .filter(|t| t.is_connected())
            .and_then(|t| t.silence())
    }

    /// Waits for a call's answer, having the connection checked when it goes silent, so a dead one is replaced long
    /// before the call times out.
    pub(super) async fn await_return(
        &self,
        pending: Pending,
        timeout: Duration,
    ) -> Result<Result<Value>> {
        let result = pending.result();
        tokio::pin!(result);
        let mut left = timeout;
        if left > CALL_PATIENCE {
            if let Ok(answer) = tokio::time::timeout(CALL_PATIENCE, &mut result).await {
                return Ok(answer);
            }
            left -= CALL_PATIENCE;
            if self.silence().is_some_and(|s| s >= CALL_PATIENCE) {
                self.inner.ping_now.notify_one();
            }
        }
        tokio::time::timeout(left, result)
            .await
            .map_err(|_| Error::Timeout)
    }

    /// Changes how servers are reached: the transports tried, in order, how long anything waits for them, and whether
    /// other servers are reached through this one's proxy. An open connection that no longer fits is reopened with its
    /// session, here and at the other servers, and calls under way are sent again. An empty list keeps the transports.
    pub async fn reroute(
        &self,
        transports: Vec<TransportType>,
        timeout: Duration,
        proxy_remote: bool,
    ) {
        self.set_proxy_remote(proxy_remote);
        let transports = if transports.is_empty() {
            self.inner.route.locked().0.clone()
        } else {
            transports
        };
        let first = transports[0];
        self.follow_route(transports, timeout, None).await;
        let slots: Vec<_> = self
            .inner
            .remote_clients
            .locked()
            .values()
            .cloned()
            .collect();
        for slot in slots {
            let remote = slot.lock().await.clone();
            if let Some(remote) = remote {
                let via = self
                    .proxies(remote.domain())
                    .then(|| Arc::downgrade(&self.inner));
                remote
                    .follow_route(Self::preference_starting_with(first), timeout, Some(via))
                    .await;
            }
        }
    }

    /// Takes a new route, and the proxy to travel through when it is given, reopening the connection if it changed.
    async fn follow_route(
        &self,
        transports: Vec<TransportType>,
        timeout: Duration,
        via: Option<Option<std::sync::Weak<super::Inner>>>,
    ) {
        let first = transports[0];
        *self.inner.route.locked() = (transports, timeout.max(Duration::from_secs(1)));
        let mut proxied = self.inner.via.locked().is_some();
        let mut moved = false;
        if let Some(via) = via {
            moved = via.is_some() != proxied;
            proxied = via.is_some();
            *self.inner.via.locked() = via;
        }
        if !moved && (proxied || self.transport_type() == first) {
            return;
        }
        let open = self.inner.connection.reading().transport.clone();
        if let Some(open) = open {
            open.close();
            self.inner.link.locked().not_before = 0;
            self.reconnect().await;
        }
    }

    /// Counts what a file transfer connection moves as this client's.
    pub(crate) fn counted(&self, http: HttpTransport) -> HttpTransport {
        let counter = self.inner.traffic.counter(&self.inner.domain, http.kind());
        http.counted(counter)
    }

    /// Reconnects a dropped connection (keeping the session), backing off after failures.
    pub async fn reconnect(&self) -> bool {
        let inner = &self.inner;
        if inner.closed.load(Ordering::SeqCst) || self.session_uuid().is_none() {
            return false;
        }
        let _guard = inner.reconnect.lock().await;
        if self.is_ready() {
            return true;
        }
        if now_ms() < inner.link.locked().not_before {
            return false;
        }
        if let Some(old) = inner.connection.reading().transport.clone() {
            old.close();
        }
        let reopened = async {
            self.open_transport().await?;
            let kept = inner.connection.reading().session.clone();
            let lifetime = constant::TRANSPORT_KEY_LIFETIME_MS;
            if kept.is_none_or(|s| s.age().as_millis() as i64 >= lifetime) {
                let resumes = self.session_uuid();
                inner.link.locked().resumes = resumes;
                inner.connection.writing().session = None;
                self.renew().await?;
            }
            Ok::<_, Error>(())
        }
        .await;
        let mut link = inner.link.locked();
        match reopened {
            Ok(()) => {
                link.refusal = None;
                link.trouble = None;
                link.failures = 0;
                link.not_before = 0;
                link.offline_until = 0;
                drop(link);
                inner.connection_generation.fetch_add(1, Ordering::SeqCst);
                self.resend_outbox_later();
                true
            }
            Err(e) => {
                link.failures += 1;
                link.trouble = Some(e.clone_error());
                let wait = 60_000i64.min(1_000 << (link.failures - 1).min(6));
                let jitter = 0.8 + 0.4 * (crate::crypto::random_bytes(1)[0] as f64 / 255.0);
                link.not_before = now_ms() + (wait as f64 * jitter) as i64;
                let mut c = inner.connection.writing();
                if c.session.is_none() {
                    link.refusal = e
                        .standard()
                        .filter(|s| {
                            *s == StandardError::SessionExpired || s.retry() == Retry::Never
                        })
                        .map(|_| e);
                    if let Some(t) = c.transport.take() {
                        t.close();
                    }
                }
                false
            }
        }
    }

    /// Counts successful reconnections (streams resubscribe when it changes).
    #[must_use]
    pub fn connection_generation(&self) -> u64 {
        self.inner.connection_generation.load(Ordering::SeqCst)
    }

    /// Whether the transport is connected.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.inner
            .connection
            .reading()
            .transport
            .as_ref()
            .is_some_and(|t| t.is_connected())
    }

    /// Closes the connection (the session stays open on the server until it expires; see [`Self::close_session`]).
    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::SeqCst);
        for task in self.inner.tasks.locked().drain(..) {
            task.abort();
        }
        self.reset_rpc(&Error::Closed, None);
        if let Some(t) = self.inner.connection.reading().transport.clone() {
            t.close();
        }
        for (_, slot) in self.inner.remote_clients.locked().drain() {
            if let Ok(slot) = slot.try_lock()
                && let Some(c) = slot.as_ref()
            {
                c.close();
            }
        }
    }

    /// The transport preference order starting with one.
    #[must_use]
    pub fn preference_starting_with(preferred: TransportType) -> Vec<TransportType> {
        let mut order = vec![preferred];
        order.extend(
            [
                TransportType::Tcp,
                TransportType::Http3,
                TransportType::WebSocket,
                TransportType::Http,
            ]
            .into_iter()
            .filter(|t| *t != preferred),
        );
        order
    }
}
