//! The server's side of the handshake.

use super::session::{ServerSession, rpc_error};
use super::{refuse, with_data};
use crate::crypto::{Algorithm, CryptoParams, KexKeyPair, SigningKeyPair, TypedKey, uuid_v7};
use crate::encoding::schema::{decode_typed, encode_typed};
use crate::encoding::{Bytes, LpWriter, Value, map, to_value};
use crate::error::{Error, Result, StandardError};
use crate::objects::{
    ClientFinish, ClientHello, FinishFailure, FinishResult, ServerHello, SessionInfo, transcript,
};
use crate::protocol::{EnvelopeType, VERSION, constant, is_compatible, label, now_ms};
use crate::session::{
    Envelope, FINISH_RESULT_STRUCT, FINISH_STRUCT, SealedEnvelope, SessionKeys, TransportKey,
    open_envelope,
};
use std::sync::atomic::{AtomicBool, Ordering};
use uuid::Uuid;

const MAX_CLIENT_NAME: usize = 64;
const MAX_CLIENT_VERSION: usize = 32;

/// Who a server is: the domain it serves and the host key it signs handshakes with.
#[derive(Debug, Clone)]
pub struct ServerIdentity {
    domain: String,
    host_key: SigningKeyPair,
    pub(super) crypto: CryptoParams,
}

impl ServerIdentity {
    /// The server of a domain.
    #[must_use]
    pub fn new(domain: &str, host_key: SigningKeyPair) -> Self {
        Self {
            domain: domain.to_lowercase(),
            host_key,
            crypto: CryptoParams::default(),
        }
    }

    /// The server's domain.
    #[must_use]
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// The key pair the server signs with.
    #[must_use]
    pub fn host_key(&self) -> &SigningKeyPair {
        &self.host_key
    }

    /// Answers a `ClientHello`. Keep the pending handshake until its FINISH arrives or it expires. Whether the hello's
    /// account may sign in is the caller's to decide, as are limits on how many handshakes a network gets.
    ///
    /// # Errors
    ///
    /// Fails with the refusal to send back when the hello's version or crypto parameters are not supported, its key
    /// exchange share is malformed, or its signature does not verify.
    pub fn hello(&self, hello: ClientHello) -> Result<(ServerHello, PendingHandshake)> {
        if !is_compatible(&hello.version) {
            return Err(with_data(
                StandardError::UnsupportedVersion,
                "unsupported protocol version",
                map([("versions", Value::Array(vec![VERSION.into()]))]),
            ));
        }
        if hello.crypto != self.crypto {
            let required = map([("required", to_value(&self.crypto)?)]);
            return Err(with_data(
                StandardError::UnsupportedAlgorithm,
                "the algorithms differ from what this server requires",
                required,
            ));
        }
        if hello.server_domain != self.domain {
            return Err(Error::protocol(
                StandardError::WrongDomain,
                format!("this server serves {}", self.domain),
            ));
        }
        if hello.ephemeral_key.algorithm() != Algorithm::X25519MlKem768 {
            return refuse(
                StandardError::HandshakeFailed,
                "the ephemeral key has the wrong type",
            );
        }
        let Ok((encapsulation, secret)) = KexKeyPair::encapsulate(&hello.ephemeral_key) else {
            return refuse(
                StandardError::HandshakeFailed,
                "the ephemeral key is invalid",
            );
        };
        let mut answer = ServerHello {
            version: VERSION.into(),
            session_uuid: uuid_v7(),
            encapsulation: Bytes(encapsulation),
            host_key: self.host_key.public_key().clone(),
            signature: Bytes::default(),
        };
        let transcript = transcript(&hello, &answer);
        answer.signature = Bytes(
            self.host_key.sign(
                &LpWriter::label(label::SERVER_HELLO)
                    .lp(&transcript)
                    .finish(),
            ),
        );
        let pending = PendingHandshake {
            session_uuid: answer.session_uuid,
            transcript,
            keys: SessionKeys::derive(&transcript, &secret),
            created: now_ms(),
            finished: AtomicBool::new(false),
        };
        Ok((answer, pending))
    }
}

/// A handshake waiting for its FINISH. Nothing about it needs storing.
pub struct PendingHandshake {
    pub(super) session_uuid: Uuid,
    pub(super) transcript: [u8; 32],
    pub(super) keys: SessionKeys,
    pub(super) created: i64,
    pub(super) finished: AtomicBool,
}

impl std::fmt::Debug for PendingHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingHandshake")
            .field("session_uuid", &self.session_uuid)
            .field("created", &self.created)
            .finish_non_exhaustive()
    }
}

impl PendingHandshake {
    /// The session it will be, which its FINISH names.
    pub fn session_uuid(&self) -> Uuid {
        self.session_uuid
    }

    /// Whether it waited too long and is to be dropped.
    pub fn is_expired(&self) -> bool {
        now_ms() - self.created > constant::HANDSHAKE_TIMEOUT_MS
    }

    /// Opens the client's FINISH, once, and checks its signature. A forged FINISH leaves the handshake as it is. The
    /// inner error is the sealed refusal to send back when the finish opened but does not hold.
    ///
    /// # Errors
    ///
    /// Fails with the transport error to send back when the envelope is not this handshake's FINISH, does not open, or
    /// the handshake expired or was finished before.
    pub fn finish(
        &self,
        sealed: &SealedEnvelope,
    ) -> Result<std::result::Result<FinishedHandshake, SealedEnvelope>> {
        if sealed.header.session != self.session_uuid || self.is_expired() {
            return refuse(
                StandardError::SessionNotFound,
                "unknown or expired handshake",
            );
        }
        if sealed.header.kind != EnvelopeType::Finish {
            return refuse(
                StandardError::RpcBadRequest,
                "the handshake is not finished",
            );
        }
        let envelope = open(sealed, &self.keys.c2s)?;
        if sealed.header.seq != 1 {
            return refuse(
                StandardError::HandshakeFailed,
                "the finish must be the first envelope",
            );
        }
        if self.finished.swap(true, Ordering::SeqCst) {
            return refuse(
                StandardError::RpcBadRequest,
                "the handshake was already finished",
            );
        }
        let (finish, refusal) = match self.check(&envelope.body) {
            Ok(finish) => (finish, None),
            Err(e) => (ClientFinish::default(), Some(e)),
        };
        let finished = FinishedHandshake {
            session: ServerSession::new(
                self.session_uuid,
                TransportKey::new(0, self.keys.c2s),
                TransportKey::new(0, self.keys.s2c),
                finish.identity_key.clone(),
                1,
                0,
                self.created,
            ),
            transcript: self.transcript,
            finish,
        };
        Ok(match refusal {
            Some(e) => Err(finished.refuse(e)?),
            None => Ok(finished),
        })
    }

    pub(super) fn check(&self, body: &[u8]) -> Result<ClientFinish> {
        let finish: ClientFinish = decode_typed(FINISH_STRUCT, body, constant::MAX_FRAME_SIZE)?;
        if crate::objects::utf16_len(&finish.client_name) > MAX_CLIENT_NAME
            || crate::objects::utf16_len(&finish.client_version) > MAX_CLIENT_VERSION
        {
            return refuse(
                StandardError::HandshakeFailed,
                "invalid client name or version",
            );
        }
        let key = match (&finish.identify_as, &finish.identity_key) {
            (None, None) if finish.renews.is_some() => {
                return refuse(
                    StandardError::HandshakeFailed,
                    "an anonymous session is opened anew, never renewed",
                );
            }
            (None, None) => return Ok(finish),
            (Some(_), Some(key)) if key.algorithm() == Algorithm::MlDsa65 => key,
            _ => {
                return refuse(
                    StandardError::HandshakeFailed,
                    "identified sessions require an ml-dsa-65 identity key",
                );
            }
        };
        let input = finish.signature_input(&self.transcript);
        if !finish
            .signature
            .as_ref()
            .is_some_and(|s| key.verify(&input, s))
        {
            return refuse(
                StandardError::InvalidSignature,
                "the finish is not signed by the identity key",
            );
        }
        Ok(finish)
    }
}

/// A handshake whose finish is signed by the key it names.
///
/// Whether that key may sign in, what session it [renews](ClientFinish::renews) and whether its
/// [visit](ClientFinish::visit) holds is the server's to decide; it then [accepts](Self::accept) or
/// [refuses](Self::refuse), and sends what they return.
#[derive(Debug)]
pub struct FinishedHandshake {
    pub(super) finish: ClientFinish,
    pub(super) transcript: [u8; 32],
    pub(super) session: ServerSession,
}

impl FinishedHandshake {
    /// Who the client says it is.
    pub fn finish(&self) -> &ClientFinish {
        &self.finish
    }

    /// The session it will be.
    pub fn session_uuid(&self) -> Uuid {
        self.session.uuid
    }

    /// Whether the finish carries the proof of an account key, which a session key the account log does not list needs.
    pub fn proves_account(&self, account_key: &TypedKey) -> bool {
        let input = self.finish.account_proof_input(&self.transcript);
        self.finish
            .account_proof
            .as_ref()
            .is_some_and(|p| account_key.verify(&input, p))
    }

    /// Takes the client in; returns its session and the answer to send. A renewed session ends when the first envelope
    /// of the new one arrives, not now.
    ///
    /// # Errors
    ///
    /// Fails when the answer cannot be sealed.
    pub fn accept(self, info: &SessionInfo) -> Result<(ServerSession, SealedEnvelope)> {
        let answer = self.answer(&FinishResult {
            session: Some(info.clone()),
            error: None,
        })?;
        Ok((self.session, answer))
    }

    /// The answer that refuses the client, sealed so nobody on the path learns why.
    ///
    /// # Errors
    ///
    /// Fails when the answer cannot be sealed.
    pub fn refuse(self, error: Error) -> Result<SealedEnvelope> {
        // every code is kept, also those that otherwise travel as transport errors only
        let kept = match error {
            Error::Protocol { error, .. } => error != StandardError::InternalServerError,
            _ => false,
        };
        let failure = match if kept { error } else { rpc_error(error) } {
            Error::Protocol {
                code,
                message,
                data,
                ..
            } => FinishFailure {
                code: code as i32,
                message: Some(message),
                data,
            },
            other => FinishFailure {
                code: StandardError::InternalServerError.code() as i32,
                message: Some(other.to_string()),
                data: None,
            },
        };
        self.answer(&FinishResult {
            session: None,
            error: Some(failure),
        })
    }

    pub(super) fn answer(&self, result: &FinishResult) -> Result<SealedEnvelope> {
        self.session.seal(
            EnvelopeType::Finish,
            &encode_typed(FINISH_RESULT_STRUCT, result)?,
        )
    }
}

/// Opens a client's envelope and checks its size, version and time.
pub(super) fn open(sealed: &SealedEnvelope, key: &[u8; 32]) -> Result<Envelope> {
    if sealed.payload.len() > constant::MAX_FRAME_SIZE {
        return refuse(StandardError::RequestTooLarge, "the envelope is too large");
    }
    if !is_compatible(&sealed.header.version()) {
        return refuse(
            StandardError::UnsupportedVersion,
            "unsupported envelope version",
        );
    }
    let Ok(envelope) = open_envelope(sealed, key) else {
        return refuse(
            StandardError::RpcBadRequest,
            "the envelope does not authenticate",
        );
    };
    if !sealed.header.is_fresh(now_ms()) {
        return refuse(
            StandardError::ClockSkew,
            "the envelope time is outside the allowed clock skew",
        );
    }
    Ok(envelope)
}
