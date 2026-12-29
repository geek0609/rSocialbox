//! Why calls fail, and which failures are met by sending again.

use crate::encoding::Value;
use crate::error::{Error, StandardError};
use crate::objects::Generation;
use std::time::Duration;

/// Names who started a generation whose key box does not open, so the account holder knows which session to revoke
/// (revoking steps over it).
pub(super) fn does_not_open(generation: &Generation, e: Error) -> Error {
    Error::crypto(format!(
        "generation {} (started by {}) does not open: {e}",
        generation.number, generation.signer
    ))
}

pub(super) fn not_connected(retry_after: i64) -> Error {
    Error::Protocol {
        error: StandardError::ServerUnavailable,
        code: StandardError::ServerUnavailable.code(),
        message: "the client is not connected".into(),
        data: Some(crate::encoding::map([(
            "retry_after",
            Value::from(retry_after),
        )])),
        authenticated: false,
    }
}

/// The server refused the sequence number, authenticated, and said where its window stands: whether the call
/// never ran (`stale`) and the highest seq the server received.
pub(super) fn replay_refusal(error: &Error) -> Option<(bool, i64)> {
    if !error.is(StandardError::ReplayDetected)
        || !matches!(
            error,
            Error::Protocol {
                authenticated: true,
                ..
            }
        )
    {
        return None;
    }
    let highest = error.data("highest").and_then(Value::as_i64)?;
    match error.data("reason").and_then(Value::as_str)? {
        "stale" => Some((true, highest)),
        "seen" => Some((false, highest)),
        _ => None,
    }
}

/// The error calls of a restarted RPC fail with: another call's refusal replaced their state, so they are sent again.
pub(super) fn restarted(cause: &Error) -> Error {
    Error::Protocol {
        error: cause.standard().unwrap_or(StandardError::RpcBadRequest),
        code: cause
            .standard()
            .unwrap_or(StandardError::RpcBadRequest)
            .code(),
        message: format!("the RPC started over: {cause}"),
        data: Some(crate::encoding::map([("restarted", Value::from(true))])),
        authenticated: false,
    }
}

pub(super) fn is_restarted(error: &Error) -> bool {
    error.data("restarted").and_then(Value::as_bool) == Some(true)
}

/// Whether another device appended to the account's log first.
pub(super) fn is_stale_head(e: &Error) -> bool {
    matches!(
        e.standard(),
        Some(StandardError::AccountLogInvalid | StandardError::Conflict)
    )
}

pub(super) async fn back_off(attempt: u64) {
    tokio::time::sleep(Duration::from_millis(
        (10 + u64::from(crate::crypto::random_bytes(1)[0]) % 91) * attempt,
    ))
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_refusals() {
        let refusal = |reason: &str, highest: i64, authenticated: bool| Error::Protocol {
            error: StandardError::ReplayDetected,
            code: StandardError::ReplayDetected.code(),
            message: String::new(),
            data: Some(crate::encoding::map([
                ("reason", Value::from(reason)),
                ("highest", Value::from(highest)),
            ])),
            authenticated,
        };
        assert_eq!(replay_refusal(&refusal("stale", 9, true)), Some((true, 9)));
        assert_eq!(replay_refusal(&refusal("seen", 9, true)), Some((false, 9)));
        assert_eq!(replay_refusal(&refusal("other", 9, true)), None);
        // anyone on the path could send an unauthenticated one
        assert_eq!(replay_refusal(&refusal("stale", 9, false)), None);
        assert!(is_restarted(&restarted(&refusal("stale", 9, true))));
    }
}
