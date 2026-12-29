//! Resending idempotent calls the server refused for a while (rate limits, unavailability).

use crate::error::{Error, Result, Retry, StandardError};
use crate::protocol::now_ms;
use std::future::Future;
use std::time::Duration;

/// How long resending is kept up at most (ms).
pub const DEFAULT_BUDGET: i64 = 60_000;
/// The longest single wait sat out automatically (ms); a server asking for longer is answered to the caller.
pub const MAX_WAIT: i64 = 10_000;

/// Runs an idempotent request, resending it after retryable refusals within `budget_ms`.
///
/// # Errors
///
/// Fails with the last refusal once the budget is spent, or at once with a refusal that is not retryable.
pub async fn idempotent<T, F, Fut>(budget_ms: i64, mut request: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let deadline = now_ms() + budget_ms;
    for attempt in 1.. {
        match request().await {
            Ok(v) => return Ok(v),
            Err(e) => match delay(&e, attempt) {
                Some(wait) if now_ms() + wait <= deadline => {
                    tokio::time::sleep(Duration::from_millis(wait as u64)).await
                }
                _ => return Err(e),
            },
        }
    }
    unreachable!()
}

/// How long to wait before resending after `e` (`None`: do not resend).
#[must_use]
pub fn delay(e: &Error, attempt: u32) -> Option<i64> {
    let error = match e {
        // no answer came, which counts as an unavailable server
        Error::Timeout | Error::Io(_) => StandardError::ServerUnavailable,
        _ => e.standard()?,
    };
    if error.retry() == Retry::Never
        || matches!(
            error,
            StandardError::ReplayDetected
                | StandardError::SessionNotFound
                | StandardError::SessionExpired
        )
    {
        return None;
    }
    let retry_after = e.retry_after().map(|s| s as i64 * 1000);
    if retry_after.is_some_and(|r| r > MAX_WAIT) {
        return None;
    }
    let backoff = MAX_WAIT.min(250 << (attempt.saturating_sub(1)).min(6));
    let r = crate::crypto::random_bytes(2);
    let jittered =
        (backoff as f64 * (0.5 + u16::from_be_bytes([r[0], r[1]]) as f64 / 65_536.0)) as i64;
    Some(retry_after.map_or(jittered, |r| r.max(jittered)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits_only_for_retryable_errors() {
        assert_eq!(
            delay(&Error::protocol(StandardError::ReplayDetected, "x"), 1),
            None
        );
        assert!(delay(&Error::Timeout, 1).is_some());
        assert_eq!(delay(&Error::Closed, 1), None);
        assert_eq!(delay(&Error::crypto("x"), 1), None);
        let limited = Error::protocol(StandardError::RateLimited, "x");
        let wait = delay(&limited, 3).unwrap();
        assert!((500..1500).contains(&wait), "{wait}");
    }
}
