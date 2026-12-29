//! One handler per method, and running them for the calls a session receives.

use super::{Call, ServerSession};
use crate::BoxFuture;
use crate::encoding::{Value, from_value, to_value};
use crate::error::{Error, Result, StandardError};
use futures_util::stream::FuturesUnordered;
use futures_util::{FutureExt, StreamExt};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;

/// A call for a handler.
#[derive(Debug)]
pub struct Request<C> {
    /// What the server attached to the envelope, such as the account and the client's network address.
    pub context: C,
    /// The session that calls.
    pub session: Arc<ServerSession>,
    /// The decoded call: its method and parameters.
    pub call: Call,
}

impl<C> Request<C> {
    /// The parameters as a type.
    ///
    /// # Errors
    ///
    /// Fails with [`StandardError::RpcInvalidArguments`] when the parameters do not have the shape of `T`.
    pub fn params<T: DeserializeOwned>(&self) -> Result<T> {
        from_value(self.call.params.clone())
            .map_err(|e| Error::protocol(StandardError::RpcInvalidArguments, e.to_string()))
    }
}

type Handler<C> = Box<dyn Fn(Request<C>) -> BoxFuture<'static, Result<Value>> + Send + Sync>;

/// The methods a server runs. Access rules and rate limits are the handlers' own.
pub struct Methods<C> {
    handlers: HashMap<&'static str, Handler<C>>,
}

impl<C> std::fmt::Debug for Methods<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set().entries(self.handlers.keys()).finish()
    }
}

impl<C> Default for Methods<C> {
    fn default() -> Self {
        Self {
            handlers: HashMap::new(),
        }
    }
}

impl<C: Clone + Send + 'static> Methods<C> {
    /// A dispatcher with no methods registered.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds (or replaces) the handler of a method. Fails when the protocol has no such method.
    ///
    /// # Errors
    ///
    /// Fails when the protocol has no method of that name.
    pub fn on<T, F, Fut>(mut self, method: &str, handler: F) -> Result<Self>
    where
        T: Serialize,
        F: Fn(Request<C>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<T>> + Send + 'static,
    {
        let name = crate::encoding::schema::method(method)?.name.as_str();
        let handler: Handler<C> = Box::new(move |request| {
            let run = handler(request);
            Box::pin(async move { to_value(&run.await?) })
        });
        self.handlers.insert(name, handler);
        Ok(self)
    }

    /// The interfaces of the function sets with a handler, for [`ServerSession::offer`].
    #[must_use]
    pub fn function_sets(&self) -> BTreeSet<u64> {
        self.handlers
            .keys()
            .filter_map(|name| crate::encoding::schema::method(name).ok())
            .map(|m| m.interface)
            .collect()
    }

    /// Runs calls at once and answers each as its handler is done. Methods without a handler are answered as unknown,
    /// and a handler that panics fails its own call.
    pub async fn dispatch(&self, session: &Arc<ServerSession>, context: &C, calls: Vec<Call>) {
        let mut running: FuturesUnordered<_> = calls
            .into_iter()
            .map(|call| async move {
                let id = call.id;
                let run = async {
                    let handler =
                        self.handlers
                            .get(call.method.name.as_str())
                            .ok_or_else(|| {
                                Error::protocol(
                                    StandardError::RpcMethodNotFound,
                                    "this server does not run that method",
                                )
                            })?;
                    handler(Request {
                        context: context.clone(),
                        session: session.clone(),
                        call,
                    })
                    .await
                };
                let result = AssertUnwindSafe(run).catch_unwind().await;
                session.answer(
                    id,
                    result.unwrap_or_else(|_| {
                        Err(Error::protocol(
                            StandardError::InternalServerError,
                            "Internal server error",
                        ))
                    }),
                );
            })
            .collect();
        while running.next().await.is_some() {}
    }
}
