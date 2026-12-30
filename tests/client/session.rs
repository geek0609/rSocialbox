//! The server's end of a session, with only the checks the tests need.

use rsocialbox::crypto::{KexKeyPair, SEAL_OVERHEAD, SigningKeyPair, TypedKey, uuid_v7};
use rsocialbox::encoding::schema::{decode_typed, encode_typed};
use rsocialbox::encoding::{Bytes, LpWriter, Value, map, to_value};
use rsocialbox::objects::{
    ClientFinish, ClientHello, FinishResult, ServerHello, UpdatePage, transcript,
};
use rsocialbox::protocol::{EnvelopeType, VERSION, constant, interface, label, now_ms};
use rsocialbox::rpc::{self, Call, CallId, RpcState};
use rsocialbox::session::{
    EnvelopeHeader, ReplayWindow, SealedEnvelope, SessionKeys, TransportKey,
};
use rsocialbox::{Error, Result, StandardError};
use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::Notify;
use uuid::Uuid;

/// A handshake waiting for its FINISH.
pub struct Handshake {
    uuid: Uuid,
    transcript: [u8; 32],
    keys: SessionKeys,
}

impl Handshake {
    /// Answers a HELLO.
    pub fn answer(hello: &ClientHello, host_key: &SigningKeyPair) -> Result<(ServerHello, Self)> {
        let (encapsulation, secret) = KexKeyPair::encapsulate(&hello.ephemeral_key)?;
        let mut answer = ServerHello {
            version: VERSION.into(),
            session_uuid: uuid_v7(),
            encapsulation: Bytes(encapsulation),
            host_key: host_key.public_key().clone(),
            signature: Bytes::default(),
        };
        let transcript = transcript(hello, &answer);
        let signed = LpWriter::label(label::SERVER_HELLO).lp(&transcript);
        answer.signature = Bytes(host_key.sign(&signed.finish()));
        let handshake = Self {
            uuid: answer.session_uuid,
            transcript,
            keys: SessionKeys::derive(&transcript, &secret),
        };
        Ok((answer, handshake))
    }

    /// Opens the FINISH and checks its signature; returns it and the session.
    pub fn finish(&self, sealed: &SealedEnvelope) -> Result<(ClientFinish, ServerSession)> {
        let body = sealed.open(&self.keys.c2s)?.body;
        let finish: ClientFinish = decode_typed(
            "objects/protocol.capnp:ClientFinish",
            &body,
            constant::MAX_FRAME_SIZE,
        )?;
        if let Some(key) = &finish.identity_key {
            let input = finish.signature_input(&self.transcript);
            let signature = finish.signature.as_ref();
            assert!(signature.is_some_and(|s| key.verify(&input, s)));
        }
        let session = ServerSession::new(SessionState {
            uuid: self.uuid,
            client_key: (0, self.keys.c2s),
            server_key: (0, self.keys.s2c),
            keys_created: now_ms(),
            identity_key: finish.identity_key.clone(),
            client_seq: sealed.header.seq,
            server_seq: 0,
        });
        Ok((finish, session))
    }
}

/// What a server stores of a session to take it up again.
pub struct SessionState {
    pub uuid: Uuid,
    /// The oldest key kept of each direction, with its epoch.
    pub client_key: (i64, [u8; 32]),
    pub server_key: (i64, [u8; 32]),
    pub keys_created: i64,
    pub identity_key: Option<TypedKey>,
    /// The highest number received and the last one sent, or any above them.
    pub client_seq: i64,
    pub server_seq: i64,
}

/// A session: envelopes in, calls out, and what is queued for the client.
pub struct ServerSession {
    pub uuid: Uuid,
    pub identity_key: Option<TypedKey>,
    pub rpc: RpcState,
    client_key: Mutex<TransportKey>,
    server_key: Mutex<TransportKey>,
    keys_created: i64,
    window: Mutex<ReplayWindow>,
    seq: AtomicI64,
    /// Bodies that refuse repeated envelopes.
    refusals: Mutex<VecDeque<Vec<u8>>>,
    signal: Notify,
    waiters: AtomicU64,
}

impl ServerSession {
    pub fn new(state: SessionState) -> Self {
        let key = |(epoch, key)| Mutex::new(TransportKey::new(epoch, key));
        // leaves room for the packing, the padding, the seal and the header
        let rpc = RpcState::server(
            constant::MAX_FRAME_SIZE - constant::MAX_FRAME_SIZE / 8 - SEAL_OVERHEAD,
        );
        rpc.offer(vec![interface::CORE]);
        Self {
            uuid: state.uuid,
            identity_key: state.identity_key,
            rpc,
            client_key: key(state.client_key),
            server_key: key(state.server_key),
            keys_created: state.keys_created,
            window: Mutex::new(ReplayWindow::new(state.client_seq, constant::REPLAY_WINDOW)),
            seq: AtomicI64::new(state.server_seq),
            refusals: Mutex::default(),
            signal: Notify::new(),
            waiters: AtomicU64::new(0),
        }
    }

    pub fn state(&self) -> SessionState {
        SessionState {
            uuid: self.uuid,
            client_key: self.client_key.lock().unwrap().oldest(),
            server_key: self.server_key.lock().unwrap().oldest(),
            keys_created: self.keys_created,
            identity_key: self.identity_key.clone(),
            client_seq: self.window.lock().unwrap().highest(),
            server_seq: self.seq.load(Ordering::SeqCst),
        }
    }

    /// Opens an envelope and returns the calls in it. Calls of a repeated envelope are refused, not run.
    pub fn receive(&self, sealed: &SealedEnvelope) -> Result<Vec<Call>> {
        let seq = sealed.header.seq;
        if now_ms() - self.keys_created > constant::TRANSPORT_KEY_LIFETIME_MS {
            return Err(Error::protocol(
                StandardError::SessionExpired,
                "the session's keys expired",
            ));
        }
        let key = self.client_key.lock().unwrap().at(seq)?;
        let body = sealed.open(&key)?.body;
        let refused = {
            let mut window = self.window.lock().unwrap();
            let reason = if window.was_seen(seq) {
                "seen"
            } else {
                "stale"
            };
            (!window.accept(seq)).then(|| (reason, window.highest()))
        };
        if let Some((reason, highest)) = refused {
            let error = Error::Protocol {
                error: StandardError::ReplayDetected,
                code: StandardError::ReplayDetected.code(),
                message: "the envelope was refused".into(),
                data: Some(map([
                    ("reason", reason.into()),
                    ("highest", highest.into()),
                ])),
                authenticated: false,
            };
            let refusal = rpc::refuse_all(&body, constant::MAX_FRAME_SIZE, &error)?;
            self.refusals.lock().unwrap().extend(refusal);
            self.signal.notify_waiters();
            return Ok(vec![]);
        }
        self.client_key.lock().unwrap().advance(seq)?;
        let received = self.rpc.receive(&body, constant::MAX_FRAME_SIZE)?;
        self.signal.notify_waiters();
        Ok(received.calls)
    }

    pub fn answer(&self, call: CallId, result: Result<Value>) {
        self.rpc.answer(call, result);
        self.signal.notify_waiters();
    }

    /// Pushes a page to the client's listener; `false` when it cannot take one now.
    pub fn push(&self, page: &UpdatePage) -> Result<bool> {
        let pushed = self.rpc.push(to_value(page)?)?;
        self.signal.notify_waiters();
        Ok(pushed)
    }

    /// The next envelope to send.
    pub fn flush(&self) -> Result<Option<SealedEnvelope>> {
        let refusal = self.refusals.lock().unwrap().pop_front();
        refusal
            .or_else(|| self.rpc.flush())
            .map(|body| self.seal(EnvelopeType::Messages, &body))
            .transpose()
    }

    /// Resolves once there is something to flush.
    pub async fn queued(&self) {
        self.until(|| self.has_queued()).await;
    }

    /// Waits for something to send. A newer wait ends this one with `None`.
    pub async fn wait(&self, timeout: Duration) -> Result<Option<SealedEnvelope>> {
        let turn = self.waiters.fetch_add(1, Ordering::SeqCst) + 1;
        self.signal.notify_waiters();
        let replaced = || self.waiters.load(Ordering::SeqCst) != turn;
        let _ = tokio::time::timeout(timeout, self.until(|| self.has_queued() || replaced())).await;
        if replaced() { Ok(None) } else { self.flush() }
    }

    /// Seals the answer to the FINISH.
    pub fn seal_finish(&self, result: &FinishResult) -> Result<SealedEnvelope> {
        let body = encode_typed("objects/protocol.capnp:FinishResult", result)?;
        self.seal(EnvelopeType::Finish, &body)
    }

    fn has_queued(&self) -> bool {
        !self.refusals.lock().unwrap().is_empty() || self.rpc.has_queued()
    }

    async fn until(&self, done: impl Fn() -> bool) {
        loop {
            let mut signal = std::pin::pin!(self.signal.notified());
            // registered before looking, so nothing queued in between is missed
            signal.as_mut().enable();
            if done() {
                return;
            }
            signal.await;
        }
    }

    fn seal(&self, kind: EnvelopeType, body: &[u8]) -> Result<SealedEnvelope> {
        let mut key = self.server_key.lock().unwrap();
        let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        key.advance(seq)?;
        SealedEnvelope::seal(
            EnvelopeHeader::now(kind, self.uuid, seq),
            &key.at(seq)?,
            body,
        )
    }
}
