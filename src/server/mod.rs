//! What a server needs of the protocol, without any I/O or policy: the handshake, sessions, the calls they receive and
//! the updates they push.
//!
//! Bytes go in, calls come out; a server project brings the listeners, the storage and one handler per method
//! ([`Methods`]), and decides who may do what.
//!
//! The carriers are in [`crate::transport`]: [`Frame`](crate::transport::Frame) for TCP and WebSocket, and
//! [`HttpResponse`](crate::transport::HttpResponse) with [`SealedEnvelope::from_http`](crate::session::SealedEnvelope::from_http) for HTTP.

mod handshake;
mod methods;
mod session;
mod tickets;

pub use crate::rpc::{Call, CallId};
pub use handshake::{FinishedHandshake, PendingHandshake, ServerIdentity};
pub use methods::{Methods, Request};
pub use session::{ServerSession, SessionState};
pub use tickets::TicketedRequest;

use crate::encoding::Value;
use crate::error::{Error, Result, StandardError};

fn refuse<T>(error: StandardError, message: &str) -> Result<T> {
    Err(Error::protocol(error, message))
}

fn with_data(error: StandardError, message: &str, data: Value) -> Error {
    Error::Protocol {
        error,
        code: error.code(),
        message: message.into(),
        data: Some(data),
        authenticated: false,
    }
}

#[cfg(test)]
mod tests;
