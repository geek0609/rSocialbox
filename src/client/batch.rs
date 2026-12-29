//! Several calls sent together: [`Batch`].

use super::SocialboxClient;
use crate::encoding::{Value, from_value};
use crate::error::{Error, Result};
use crate::protocol::constant;
use serde::de::DeserializeOwned;
use std::time::Duration;

/// One call of a [`Batch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchCall(usize);

/// Up to 64 calls sent in one envelope.
#[derive(Debug)]
pub struct Batch {
    client: SocialboxClient,
    calls: Vec<(String, Value)>,
    results: Vec<Option<Result<Value>>>,
}

impl Batch {
    /// Adds a call.
    ///
    /// # Errors
    ///
    /// Fails when the protocol has no method of that name, or the parameters do not encode.
    pub fn add(&mut self, method: &str, params: Value) -> Result<BatchCall> {
        if self.calls.len() >= constant::MAX_BATCH_SIZE {
            return Err(Error::invalid(format!(
                "a batch holds at most {} calls",
                constant::MAX_BATCH_SIZE
            )));
        }
        crate::encoding::schema::method(method)?;
        self.calls.push((method.to_owned(), params));
        Ok(BatchCall(self.calls.len() - 1))
    }

    /// Sends every call in one envelope and waits for their results.
    ///
    /// # Errors
    ///
    /// Fails when the envelope cannot be sent or the connection ends before the results arrive. A call the server
    /// refused fails on its own, when its result is taken.
    ///
    /// # Limitations
    ///
    /// A batch is not sent again after a replay refusal or an RPC restart: its calls fail with that error. A caller
    /// that needs calls resent makes them one at a time.
    pub async fn send(&mut self) -> Result<()> {
        if self.calls.is_empty() {
            return Ok(());
        }
        let mut pending = Vec::with_capacity(self.calls.len());
        for (method, params) in &self.calls {
            pending.push(self.client.start(method, params.clone()).await?);
        }
        self.client.flush_rpc(Duration::ZERO).await?;
        let timeout = self.client.timeout();
        let mut results = Vec::with_capacity(pending.len());
        for (state, call) in pending {
            let question = call.question();
            results.push(Some(
                match tokio::time::timeout(timeout, call.result()).await {
                    Ok(result) => result,
                    Err(_) => {
                        state.cancel(question);
                        Err(Error::Timeout)
                    }
                },
            ));
        }
        self.results = results;
        self.client.renew_soon();
        Ok(())
    }

    /// A call's result.
    ///
    /// # Errors
    ///
    /// Fails with the call's refusal, when the batch was not sent, or when the result does not have the shape of `T`.
    pub fn take<T: DeserializeOwned>(&mut self, call: BatchCall) -> Result<T> {
        let result = self
            .results
            .get_mut(call.0)
            .and_then(Option::take)
            .ok_or_else(|| Error::invalid("the batch was not sent, or the result was taken"))?;
        from_value(result?)
    }
}

impl SocialboxClient {
    /// A new, empty batch of calls to this client's server.
    #[must_use]
    pub fn batch(&self) -> Batch {
        Batch {
            client: self.clone(),
            calls: vec![],
            results: vec![],
        }
    }
}
