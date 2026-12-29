//! An established session: envelopes in, answers and pushes out.

use super::handshake::open;
use super::{refuse, with_data};
use crate::crypto::TypedKey;
use crate::encoding::{Bytes, Value, map, to_value};
use crate::error::{Error, Result, StandardError, VerificationReason};
use crate::locks::Lock;
use crate::objects::UpdatePage;
use crate::protocol::{EnvelopeType, constant, interface, now_ms};
use crate::rpc::{self, Call, CallId, RpcState};
use crate::session::{
    EnvelopeHeader, ReplayWindow, SEAL_OVERHEAD, SealedEnvelope, TransportKey, seal_envelope,
};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::Notify;
use uuid::Uuid;

/// What a server stores of a session to take it up again after a restart. It holds the session's keys: keep it secret.
/// Write it with [`crate::encoding::encode_typed`], which knows how JSON holds bytes.
///
/// The counters may be stored ahead of their real values, so they need storing only once in a while. A client whose
/// envelopes fall below a restored `client_seq` is told so and sends them again above it.
#[derive(Clone, Serialize, Deserialize)]
pub struct SessionState {
    /// The session's UUID.
    pub session_uuid: Uuid,
    /// The older client to server key still kept.
    pub client_to_server_key: Bytes,
    /// The epoch of that key.
    pub client_to_server_epoch: i64,
    /// The older server to client key still kept.
    pub server_to_client_key: Bytes,
    /// The epoch of that key.
    pub server_to_client_epoch: i64,
    /// When the handshake made the keys (ms).
    pub keys_created: i64,
    /// The key that signed the handshake, none for anonymous sessions.
    pub identity_key: Option<TypedKey>,
    /// The highest seq received. It must never be below the real one, or an envelope could run twice.
    pub client_seq: i64,
    /// The last seq sent. It must never be below the real one, or the client drops what is sent.
    pub server_seq: i64,
}

impl std::fmt::Debug for SessionState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionState")
            .field("session_uuid", &self.session_uuid)
            .field("identity_key", &self.identity_key)
            .field("client_seq", &self.client_seq)
            .field("server_seq", &self.server_seq)
            .finish_non_exhaustive()
    }
}

/// A client's session on the server: it opens the client's envelopes into calls, takes their answers and pushes, and
/// seals what is queued. It belongs to no connection; a client may use several at once.
///
/// Every method may be called from any thread. After calls are answered or updates pushed, [`Self::queued`] tells
/// that there is something to [`flush`](Self::flush).
pub struct ServerSession {
    pub(super) uuid: Uuid,
    client_key: Mutex<TransportKey>,
    server_key: Mutex<TransportKey>,
    pub(super) keys_created: i64,
    pub(super) identity_key: Option<TypedKey>,
    window: Mutex<ReplayWindow>,
    pub(super) seq: AtomicI64,
    pub(super) rpc: RpcState,
    /// Bodies that refuse replayed envelopes.
    refusals: Mutex<VecDeque<Vec<u8>>>,
    signal: Notify,
    waiters: AtomicU64,
}

impl std::fmt::Debug for ServerSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerSession")
            .field("uuid", &self.uuid)
            .field("seq", &self.seq)
            .finish()
    }
}

impl ServerSession {
    pub(super) fn new(
        uuid: Uuid,
        client_key: TransportKey,
        server_key: TransportKey,
        identity_key: Option<TypedKey>,
        client_seq: i64,
        server_seq: i64,
        keys_created: i64,
    ) -> Self {
        // Room is left for packing, padding, the seal and the header, so no envelope passes the frame limit
        let rpc = RpcState::server(
            constant::MAX_FRAME_SIZE - constant::MAX_FRAME_SIZE / 8 - SEAL_OVERHEAD,
        );
        let session = Self {
            uuid,
            client_key: Mutex::new(client_key),
            server_key: Mutex::new(server_key),
            keys_created,
            identity_key,
            window: Mutex::new(ReplayWindow::new(client_seq, constant::REPLAY_WINDOW)),
            seq: AtomicI64::new(server_seq),
            rpc,
            refusals: Mutex::default(),
            signal: Notify::new(),
            waiters: AtomicU64::new(0),
        };
        session.offer(
            interface::FUNCTION_SETS
                .iter()
                .map(|(_, i)| *i)
                .filter(|i| *i != interface::MANAGEMENT),
        );
        session
    }

    /// A stored session. Its client starts its RPC over by itself.
    ///
    /// # Errors
    ///
    /// Fails when a stored key is not 32 bytes.
    pub fn restore(state: SessionState) -> Result<Self> {
        let key = |bytes: &Bytes| {
            <[u8; 32]>::try_from(bytes.as_slice())
                .map_err(|_| Error::invalid("a session key is 32 bytes"))
        };
        Ok(Self::new(
            state.session_uuid,
            TransportKey::new(
                state.client_to_server_epoch,
                key(&state.client_to_server_key)?,
            ),
            TransportKey::new(
                state.server_to_client_epoch,
                key(&state.server_to_client_key)?,
            ),
            state.identity_key,
            state.client_seq,
            state.server_seq,
            state.keys_created,
        ))
    }

    /// What to store of the session as it is now.
    pub fn state(&self) -> SessionState {
        let (client_epoch, client_key) = self.client_key.locked().oldest();
        let (server_epoch, server_key) = self.server_key.locked().oldest();
        SessionState {
            session_uuid: self.uuid,
            client_to_server_key: Bytes(client_key.to_vec()),
            client_to_server_epoch: client_epoch,
            server_to_client_key: Bytes(server_key.to_vec()),
            server_to_client_epoch: server_epoch,
            keys_created: self.keys_created,
            identity_key: self.identity_key.clone(),
            client_seq: self.window.locked().highest(),
            server_seq: self.seq.load(Ordering::SeqCst),
        }
    }

    /// The session's UUID.
    pub fn uuid(&self) -> Uuid {
        self.uuid
    }

    /// The key that signed the handshake, none for anonymous sessions.
    pub fn identity_key(&self) -> Option<&TypedKey> {
        self.identity_key.as_ref()
    }

    /// Sets the function sets ([`interface`]) the session may use; any other looks absent. At first these are all but
    /// `management`, which is for administrators.
    pub fn offer(&self, function_sets: impl IntoIterator<Item = u64>) {
        self.rpc.offer(function_sets.into_iter().collect());
    }

    /// Opens an envelope of the client and returns the method calls in it, each of which must be answered
    /// ([`Self::answer`], or [`Methods::dispatch`](crate::server::Methods::dispatch)). Anything else it holds is dealt with, so flush afterwards even
    /// without calls. An error refuses the envelope as a whole; send it as a transport error.
    ///
    /// Store the new `client_seq` before any call runs ([`SessionState`]).
    ///
    /// # Errors
    ///
    /// Fails with the refusal to send back when the envelope is not of this session, does not open, is stale or
    /// replayed, or holds malformed messages.
    pub fn receive(&self, sealed: &SealedEnvelope) -> Result<Vec<Call>> {
        if sealed.header.kind != EnvelopeType::Messages || sealed.header.session != self.uuid {
            return refuse(
                StandardError::SessionNotFound,
                "the envelope is not of this session",
            );
        }
        let seq = sealed.header.seq;
        let key = {
            let keys = self.client_key.locked();
            if self.is_expired() || keys.is_deleted(seq) {
                return refuse(
                    StandardError::SessionExpired,
                    "the keys of this envelope were deleted; renew the session",
                );
            }
            keys.at(seq)
        };
        let Ok(key) = key else {
            return refuse(
                StandardError::RpcBadRequest,
                "the envelope does not authenticate",
            );
        };
        let envelope = open(sealed, &key)?;
        let refused = {
            let mut window = self.window.locked();
            let seen = window.was_seen(envelope.header.seq);
            (!window.accept(envelope.header.seq)).then(|| (seen, window.highest()))
        };
        if let Some((seen, highest)) = refused {
            let (reason, message) = match seen {
                true => ("seen", "the envelope was already received"),
                false => (
                    "stale",
                    "the request is older than the replay window and did not run",
                ),
            };
            let error = with_data(
                StandardError::ReplayDetected,
                message,
                map([("reason", reason.into()), ("highest", highest.into())]),
            );
            let Some(body) = rpc::refuse_all(&envelope.body, constant::MAX_FRAME_SIZE, &error)
                .or_else(malformed)?
            else {
                return refuse(StandardError::ReplayDetected, message);
            };
            self.refusals.locked().push_back(body);
            self.signal.notify_waiters();
            return Ok(vec![]);
        }
        self.client_key.locked().advance(seq)?;
        let received = self
            .rpc
            .receive(&envelope.body, constant::MAX_FRAME_SIZE)
            .or_else(malformed)?;
        if received.queued {
            self.signal.notify_waiters();
        }
        Ok(received.calls)
    }

    /// Answers a call, with the method's result or the error it failed with. Errors that are not the protocol's become
    /// the ones that fit, and never carry the text of this server's own failures. A call of an RPC state the client
    /// has started over since is dropped.
    pub fn answer(&self, call: CallId, result: Result<Value>) {
        self.rpc.answer(call, result.map_err(rpc_error));
        self.signal.notify_waiters();
    }

    /// Makes the listener that an `updatesSubscribe` call passed the one [`Self::push`] goes to. Call it before the
    /// call is answered. `false` when the call passed none.
    pub fn listen(&self, call: CallId) -> bool {
        let listening = self.rpc.listen(call);
        self.signal.notify_waiters();
        listening
    }

    /// Stops passing the session's pushes to its listener.
    pub fn stop_listening(&self) {
        self.rpc.stop_listening();
        self.signal.notify_waiters();
    }

    /// Whether the client listens for updates. It stops when its listener fails or its RPC starts over.
    pub fn is_listening(&self) -> bool {
        self.rpc.is_listening()
    }

    /// Whether [`Self::push`] would take a page now. A client gets no more while it leaves several unanswered.
    pub fn can_push(&self) -> bool {
        self.rpc.can_push()
    }

    /// Pushes a page of updates to the client's listener; `false` when it cannot take one now. The client reads what it
    /// was not pushed by itself, so nothing is lost.
    ///
    /// # Errors
    ///
    /// Fails when the page cannot be encoded.
    pub fn push(&self, page: &UpdatePage) -> Result<bool> {
        let pushed = self.rpc.push(to_value(page)?)?;
        if pushed {
            self.signal.notify_waiters();
        }
        Ok(pushed)
    }

    /// The next envelope to send, `None` when nothing is queued. Call it until then.
    ///
    /// # Errors
    ///
    /// Fails when the session's sequence numbers are spent or the envelope cannot be sealed.
    pub fn flush(&self) -> Result<Option<SealedEnvelope>> {
        let refusal = self.refusals.locked().pop_front();
        refusal
            .or_else(|| self.rpc.flush())
            .map(|body| self.seal(EnvelopeType::Messages, &body))
            .transpose()
    }

    /// Resolves once there is something to flush.
    pub async fn queued(&self) {
        self.until(|| self.has_queued()).await
    }

    /// Waits up to `timeout` for something to send, for an HTTP request that allows it
    /// ([`wait_of`](crate::transport::wait_of)). A newer wait of the session ends this one with `None`.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::flush`] does.
    pub async fn wait(&self, timeout: Duration) -> Result<Option<SealedEnvelope>> {
        let turn = self.waiters.fetch_add(1, Ordering::SeqCst) + 1;
        self.signal.notify_waiters();
        let replaced = || self.waiters.load(Ordering::SeqCst) != turn;
        let _ = tokio::time::timeout(timeout, self.until(|| self.has_queued() || replaced())).await;
        if replaced() { Ok(None) } else { self.flush() }
    }

    /// Whether the session's keys are past their lifetime: the server drops them, and the client renews.
    pub fn is_expired(&self) -> bool {
        now_ms() - self.keys_created > constant::TRANSPORT_KEY_LIFETIME_MS
    }

    fn has_queued(&self) -> bool {
        !self.refusals.locked().is_empty() || self.rpc.has_queued()
    }

    async fn until(&self, done: impl Fn() -> bool) {
        loop {
            let mut signal = std::pin::pin!(self.signal.notified());
            // Registered before looking, so nothing queued in between is missed
            signal.as_mut().enable();
            if done() {
                return;
            }
            signal.await;
        }
    }

    pub(super) fn seal(&self, kind: EnvelopeType, body: &[u8]) -> Result<SealedEnvelope> {
        // the number and its key are taken together, so no number falls behind the epochs kept
        let mut key = self.server_key.locked();
        let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        key.advance(seq)?;
        let sealing = key.at(seq)?;
        drop(key);
        seal_envelope(EnvelopeHeader::now(kind, self.uuid, seq), &sealing, body)
    }
}

/// RPC messages that do not decode refuse their envelope.
pub(super) fn malformed<T>(error: Error) -> Result<T> {
    match error {
        Error::Protocol { message, .. } => {
            Err(Error::protocol(StandardError::RpcBadRequest, message))
        }
        _ => refuse(StandardError::RpcBadRequest, "malformed RPC messages"),
    }
}

/// The error a call gets for a failure inside its method.
pub(super) fn rpc_error(error: Error) -> Error {
    let fitting = match &error {
        Error::Protocol { error: kind, .. } => match kind {
            kind if !kind.is_transport() => return error,
            StandardError::ServerUnavailable => StandardError::ResolutionFailed,
            StandardError::RequestTooLarge => StandardError::LimitExceeded,
            StandardError::TooManyRequests => StandardError::RateLimited,
            StandardError::ServerError => StandardError::InternalServerError,
            _ => StandardError::BadRequest,
        },
        Error::Verification { reason, .. } => match reason {
            VerificationReason::LogInvalid | VerificationReason::LogForked => {
                StandardError::AccountLogInvalid
            }
            VerificationReason::SpaceLogInvalid => StandardError::SpaceLogInvalid,
            VerificationReason::BadSignature | VerificationReason::NotGenuine => {
                StandardError::InvalidSignature
            }
            VerificationReason::StandingInvalid => StandardError::StandingInvalid,
            _ => StandardError::BadRequest,
        },
        Error::Cryptography(_) => StandardError::CryptographicError,
        Error::InvalidArgument(_) | Error::Encoding(_) => StandardError::BadRequest,
        Error::Io(_) | Error::Timeout | Error::Closed => {
            return Error::protocol(StandardError::InternalServerError, "Internal server error");
        }
    };
    match error {
        Error::Protocol { message, data, .. } => Error::Protocol {
            error: fitting,
            code: fitting.code(),
            message,
            data,
            authenticated: false,
        },
        Error::Verification { message, .. }
        | Error::Cryptography(message)
        | Error::InvalidArgument(message)
        | Error::Encoding(message) => Error::protocol(fitting, message),
        _ => unreachable!("answered above"),
    }
}
