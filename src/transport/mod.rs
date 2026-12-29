//! Transports: HTTP, raw TCP and WebSocket carry the same sealed envelopes. Whatever the server sends (answers to an
//! envelope, or pushes) reaches the transport's listener.

mod frame;
mod h3;
mod http;
mod stream;
mod traffic;

pub use frame::{Frame, read_preamble};
pub(crate) use http::require_success;
pub use http::{
    HttpRequest, HttpResponse, HttpTransport, MAX_BODY, MAX_ERROR_BODY, Method, RequestFactory,
    Target, wait_of,
};
pub use stream::StreamTransport;
pub(crate) use traffic::Counter;
pub use traffic::{Traffic, TrafficPart};

use crate::encoding::Value;
use crate::error::{Error, Result, StandardError};
use crate::objects::{ClientHello, ServerHello, ServerInfo};
use crate::protocol::TransportType;
use crate::session::SealedEnvelope;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::sync::mpsc;

/// An unauthenticated transport error `{code, message, ref, data?}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransportError {
    /// The protocol error code.
    pub code: i64,
    /// What went wrong, for people to read.
    #[serde(default)]
    pub message: String,
    /// The request seq it answers (0 if none).
    #[serde(default, rename = "ref")]
    pub reference: i64,
    /// Details the error code defines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl TransportError {
    /// The transport error a server answers a failure of a whole request with. `reference` is the seq of the envelope it
    /// refuses, 0 for none. What stops a session from being made is `HANDSHAKE_REFUSED`, naming the error as its reason.
    #[must_use]
    pub fn new(error: &Error, reference: i64) -> Self {
        use StandardError::*;
        let (kind, message, data) = match error {
            Error::Protocol {
                error,
                message,
                data,
                ..
            } => (*error, message.clone(), data.clone()),
            Error::Io(_) | Error::Timeout | Error::Closed => {
                (InternalServerError, String::new(), None)
            }
            other => (RpcBadRequest, other.to_string(), None),
        };
        let code = match kind {
            kind if kind.is_transport() => kind,
            LimitExceeded | QuotaExceeded => RequestTooLarge,
            RateLimited => TooManyRequests,
            NotFound | RpcMethodNotFound | MethodNotSupportedOnTransport => TransportDisabled,
            Expired => ClockSkew,
            BadRequest | RpcInvalidArguments | CryptographicError | InvalidSignature => {
                RpcBadRequest
            }
            InternalServerError | Unknown => {
                return Self {
                    code: ServerError.code(),
                    message: "Internal server error".into(),
                    reference,
                    data: None,
                };
            }
            refusal => {
                let mut entries = match data {
                    Some(Value::Map(entries)) => entries,
                    _ => vec![],
                };
                entries.push((Value::from("reason"), Value::from(refusal.code())));
                return Self {
                    code: HandshakeRefused.code(),
                    message,
                    reference,
                    data: Some(Value::Map(entries)),
                };
            }
        };
        Self {
            code: code.code(),
            message,
            reference,
            data,
        }
    }

    pub(crate) fn into_error(self) -> Error {
        Error::Protocol {
            error: StandardError::from_code(self.code),
            code: self.code,
            message: self.message,
            data: self.data,
            authenticated: false,
        }
    }
}

/// What a transport hands its listener.
#[derive(Debug)]
pub enum Inbound {
    /// A sealed envelope from the server.
    Envelope(SealedEnvelope),
    /// A refused envelope or a lost connection; whether what was in flight ran is unknown.
    Error(Error),
}

/// Where a transport delivers what the server sends.
pub type Listener = mpsc::UnboundedSender<Inbound>;

/// An open connection of one of the three transports.
#[derive(Debug)]
pub enum Transport {
    /// One request per call.
    Http(HttpTransport),
    /// A raw TCP or WebSocket connection.
    Stream(StreamTransport),
}

impl Transport {
    /// Opens a transport to an endpoint; what the server sends goes to `listener`.
    ///
    /// # Errors
    ///
    /// Fails when the endpoint does not suit the transport, or the connection cannot be made within `timeout`.
    pub async fn open(
        kind: TransportType,
        endpoint: &str,
        listener: Listener,
        timeout: Duration,
    ) -> Result<Self> {
        // An app whose other crates bring a second provider has to be told which one to use, and keeps the one it chose itself
        let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
        Ok(match kind {
            TransportType::Http => {
                Transport::Http(HttpTransport::new(endpoint, timeout)?.with_listener(listener))
            }
            TransportType::Http3 => Transport::Http(
                HttpTransport::new_http3(endpoint, timeout)?.with_listener(listener),
            ),
            TransportType::Tcp => {
                Transport::Stream(StreamTransport::connect_tcp(endpoint, listener, timeout).await?)
            }
            TransportType::WebSocket => {
                Transport::Stream(StreamTransport::connect_ws(endpoint, listener, timeout).await?)
            }
        })
    }

    /// Wraps a HTTP transport (used by the proxy tunnel).
    #[must_use]
    pub fn http(transport: HttpTransport, listener: Listener) -> Self {
        Transport::Http(transport.with_listener(listener))
    }

    /// Counts what the connection moves from now on.
    pub(crate) fn counted(self, counter: std::sync::Arc<Counter>) -> Self {
        match self {
            Transport::Http(t) => Transport::Http(t.counted(counter)),
            Transport::Stream(t) => {
                t.count(counter);
                Transport::Stream(t)
            }
        }
    }

    /// Which transport the connection uses.
    #[must_use]
    pub fn kind(&self) -> TransportType {
        match self {
            Transport::Http(t) => t.kind(),
            Transport::Stream(s) => s.kind(),
        }
    }

    /// The server's information (`INFO` / `GET /info`).
    ///
    /// # Errors
    ///
    /// Fails with [`Error::Closed`] once closed, [`Error::Timeout`] when the server does not answer in time, or when
    /// the connection fails or the answer is not server information.
    pub async fn info(&self) -> Result<ServerInfo> {
        match self {
            Transport::Http(t) => t.info().await,
            Transport::Stream(t) => t.info().await,
        }
    }

    /// The handshake.
    ///
    /// # Errors
    ///
    /// Fails with the server's refusal, [`Error::Closed`] once closed, [`Error::Timeout`] when the server does not
    /// answer in time, or when the connection fails.
    pub async fn hello(&self, hello: &ClientHello) -> Result<ServerHello> {
        match self {
            Transport::Http(t) => t.hello(hello).await,
            Transport::Stream(t) => t.hello(hello).await,
        }
    }

    /// Sends a sealed envelope. Over HTTP the server may hold the request up to `wait` for something to send back.
    ///
    /// # Errors
    ///
    /// Fails with [`Error::Closed`] once closed, or when the connection fails; over HTTP also with the server's refusal
    /// of the request as a whole.
    pub async fn send(&self, envelope: &SealedEnvelope, wait: Duration) -> Result<()> {
        match self {
            Transport::Http(t) => t.send(envelope, wait).await,
            Transport::Stream(t) => t.send(envelope),
        }
    }

    /// Pings the server.
    ///
    /// # Errors
    ///
    /// Fails with [`Error::Closed`] once closed, [`Error::Timeout`] when the server does not answer in time, or when
    /// the connection fails.
    pub async fn ping(&self) -> Result<()> {
        match self {
            Transport::Http(t) => t.ping().await,
            Transport::Stream(t) => t.ping().await,
        }
    }

    /// How long a streaming server has been silent, `None` over HTTP.
    #[must_use]
    pub fn silence(&self) -> Option<Duration> {
        match self {
            Transport::Http(_) => None,
            Transport::Stream(t) => Some(t.silence()),
        }
    }

    /// Whether a streaming server sent anything on this connection.
    #[must_use]
    pub fn is_answered(&self) -> bool {
        matches!(self, Transport::Stream(t) if t.is_answered())
    }

    /// Whether the connection is usable.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        match self {
            Transport::Http(t) => t.is_connected(),
            Transport::Stream(t) => t.is_connected(),
        }
    }

    /// Closes the connection.
    pub fn close(&self) {
        match self {
            Transport::Http(t) => t.close(),
            Transport::Stream(t) => t.close(),
        }
    }
}
