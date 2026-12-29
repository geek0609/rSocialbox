//! Calling methods: answers, retries after refusals and rate-limit refills.

use super::{MAX_RESTARTS, MAX_SENDS, SocialboxClient, is_restarted, replay_refusal};
use crate::encoding::{Value, from_value};
use crate::error::{Error, Result, StandardError};
use crate::locks::{Lock, Shared};
use crate::params;
use crate::protocol::{constant, method};
use serde::de::DeserializeOwned;
use std::time::Duration;

impl SocialboxClient {
    /// Calls a method with raw parameters (`params!{…}` or `Value::Nil`). A call the server never ran (a stale
    /// replay refusal, or a target it forgot) is sent again on a new RPC state.
    ///
    /// # Errors
    ///
    /// Fails with the server's refusal (a [`StandardError`] code), [`Error::Timeout`]
    /// when no answer arrives within the timeout, or when the client is closed or cannot reconnect.
    pub async fn call_value(
        &self,
        method: &str,
        params: Value,
        timeout: Option<Duration>,
    ) -> Result<Value> {
        let timeout = timeout.unwrap_or(self.timeout());
        let mut restarts = 0;
        let mut attempt = 1;
        let mut refilled = false;
        loop {
            let (state, pending) = self.start(method, params.clone()).await?;
            let question = pending.question();
            // A failed send resets the state, which fails this call too
            let _ = self.flush_rpc(Duration::ZERO).await;
            let error = match self.await_return(pending, timeout).await {
                Ok(Ok(value)) => {
                    self.renew_soon();
                    return Ok(value);
                }
                Ok(Err(e)) => e,
                Err(_) => {
                    state.cancel(question);
                    return Err(Error::Timeout);
                }
            };
            if is_restarted(&error) {
                // another call's refusal replaced the state before this one was answered
                restarts += 1;
                if restarts > MAX_RESTARTS {
                    return Err(error);
                }
                continue;
            }
            if !refilled && self.refill(method, &error).await {
                // a spent budget the call never ran against; sent once more after the refill
                refilled = true;
                continue;
            }
            if !matches!(
                error,
                Error::Protocol {
                    authenticated: true,
                    ..
                }
            ) {
                return Err(error);
            }
            if error.is(StandardError::RpcBadRequest) && attempt == 1 {
                // the server no longer knows the call's target (it dropped the RPC state), so the call never ran
                self.restart_rpc(&error, &state);
                attempt += 1;
                continue;
            }
            let session = self.inner.connection.reading().session.clone();
            let Some((stale, highest)) = replay_refusal(&error) else {
                return Err(error);
            };
            if !session.is_some_and(|s| s.advance_past(highest)) {
                return Err(error);
            }
            self.restart_rpc(&error, &state);
            // only a "stale" refusal (the call never ran) is sent again; a "seen" one may have run
            if !stale || attempt >= MAX_SENDS {
                return Err(error);
            }
            attempt += 1;
        }
    }

    /// Answers a `RATE_LIMITED` refusal that offers a refill by solving its proof of work and calling `sessionsRefill`.
    /// Class budgets are charged before a method runs, so the refused call never ran and may be sent again. Returns
    /// whether the budgets were refilled.
    async fn refill(&self, method: &str, error: &Error) -> bool {
        if !error.is(StandardError::RateLimited) || method == method::SESSIONS_REFILL {
            return false;
        }
        let Some(offer) = error.data("refill") else {
            return false;
        };
        let challenge = crate::encoding::map_get(offer, "challenge")
            .and_then(Value::as_str)
            .and_then(|c| crate::encoding::unb64(c).ok());
        let bits = crate::encoding::map_get(offer, "bits")
            .and_then(Value::as_u64)
            .filter(|b| (1..=u64::from(constant::MAX_PROOF_OF_WORK_BITS)).contains(b));
        let used = crate::encoding::map_get(offer, "n").and_then(Value::as_i64);
        let (Some(challenge), Some(bits), Some(used)) = (challenge, bits, used) else {
            return false;
        };
        // Only the challenge derived for this server, session and count, each count once, and at most MAX_REFILLS in 12
        // hours, whatever the server asks
        let Ok(session) = self.proving_session().await else {
            return false;
        };
        if challenge.as_slice()
            != crate::crypto::refill_challenge(&self.inner.domain, &session, used)
        {
            return false;
        }
        {
            let now = crate::protocol::now_ms();
            let mut work = self.inner.work.locked();
            if work.refill_session == Some(session) && used <= work.refill_used {
                return false;
            }
            work.refills.retain(|t| now - t <= REFILL_WINDOW_MS);
            if work.refills.len() >= constant::MAX_REFILLS {
                return false;
            }
            work.refills.push(now);
            work.refill_session = Some(session);
            work.refill_used = used;
        }
        let solved = tokio::task::spawn_blocking(move || {
            crate::crypto::proof_of_work_solve(&challenge, bits as u32)
        })
        .await;
        let Ok(Ok(solution)) = solved else {
            return false;
        };
        let params = crate::encoding::map([("solution", Value::from(solution))]);
        Box::pin(self.call_value(method::SESSIONS_REFILL, params, None))
            .await
            .is_ok()
    }

    /// `sessionsSetPush`: the push endpoint (a Web Push or `UnifiedPush` URL) that wakes this session while it does not
    /// listen, `None` to stop wake-ups. A wake carries nothing; the device then polls its streams.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn set_push(&self, endpoint: Option<&str>) -> Result<bool> {
        self.call_bool(method::SESSIONS_SET_PUSH, params! {"endpoint" => endpoint})
            .await
    }

    /// Calls a method and decodes its result.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does, or when the answer does not have the shape of `T`.
    pub async fn call<T: DeserializeOwned>(&self, method: &str, params: Value) -> Result<T> {
        from_value(self.call_value(method, params, None).await?)
    }

    /// Calls a method that answers a boolean.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does, or when the answer is not a boolean.
    pub async fn call_bool(&self, method: &str, params: Value) -> Result<bool> {
        Ok(self.call_value(method, params, None).await?.as_bool() == Some(true))
    }

    /// Calls a method answering a challenge: an incorrect answer is `false`.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does for any refusal but an incorrect answer.
    pub async fn call_answer(&self, method: &str, params: Value) -> Result<bool> {
        match self.call_bool(method, params).await {
            Err(e) if e.standard() == Some(StandardError::IncorrectAnswer) => Ok(false),
            other => other,
        }
    }
}

/// Refills keep their times for 12 hours.
const REFILL_WINDOW_MS: i64 = 12 * 60 * 60 * 1000;
