//! The outbox: calls that send something, kept in the local history until their server answered.
//!
//! What a user sent (a direct chat event, a public chat message, mail) so survives the app quitting or the network
//! dropping.
//!
//! Each call's parameters already carry their final identifiers and signatures, and servers keep each one once, so
//! sending one again is harmless.

use crate::client::{SocialboxClient, retries};
use crate::crypto::uuid_v7;
use crate::encoding::Value;
use crate::error::{Error, Result};
use crate::locks::Lock;
use crate::protocol::now_ms;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::Mutex;
use uuid::Uuid;

const OUTBOX: &str = "outbox";

/// # Limitations
///
/// One lock covers every account's outbox in the process, which is enough while each section reads and writes one file.
static LOCK: Mutex<()> = Mutex::new(());

/// A call waiting for its server's answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboxEntry {
    /// Local id of the entry.
    pub id: Uuid,
    /// The server the call goes to.
    pub domain: String,
    /// The method called.
    pub method: String,
    /// Its parameters, with their final identifiers.
    #[serde(rename = "parameters", with = "packed")]
    pub params: Value,
    /// When it was first sent.
    pub created: i64,
}

/// Parameters as the `MessagePack` bytes the outbox holds them in.
mod packed {
    use crate::encoding::{Bytes, Encoding, Value, decode, encode};
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser};

    pub(super) fn serialize<S: Serializer>(
        params: &Value,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        Bytes(encode(Encoding::Msgpack, params).map_err(ser::Error::custom)?).serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Value, D::Error> {
        let packed = Bytes::deserialize(deserializer)?;
        decode(Encoding::Msgpack, &packed.0).map_err(de::Error::custom)
    }
}

impl SocialboxClient {
    /// Calls an idempotent method on `target` (this client or one of [`Self::for_domain`]), keeping it in the outbox
    /// of this client's local history until the server answers. Without an unlocked history it is a plain call with
    /// retries.
    pub(crate) async fn call_kept<T: DeserializeOwned>(
        &self,
        target: &SocialboxClient,
        method: &str,
        params: Value,
    ) -> Result<T> {
        let entry = OutboxEntry {
            id: uuid_v7(),
            domain: target.domain().to_owned(),
            method: method.to_owned(),
            params,
            created: now_ms(),
        };
        let kept = self.outbox_update(|entries| entries.push(entry.clone()));
        let result = retries::idempotent(retries::DEFAULT_BUDGET, || {
            target.call::<T>(method, entry.params.clone())
        })
        .await;
        // only a call whose outcome is unknown stays, every answer (refusals included) ends it
        if kept && !result.as_ref().is_err_and(Error::is_transport_failure) {
            self.outbox_update(|entries| entries.retain(|e| e.id != entry.id));
        }
        result
    }

    /// The calls still waiting for an answer, oldest first, for showing them as sending.
    pub fn outbox(&self) -> Vec<OutboxEntry> {
        let Some(history) = self.history().filter(|h| h.is_unlocked()) else {
            return Vec::new();
        };
        let _guard = LOCK.locked();
        history
            .load_state(OUTBOX)
            .ok()
            .flatten()
            .unwrap_or_default()
    }

    /// Sends the waiting calls again, oldest first; returns how many were answered. The calls to a server that is still
    /// out of reach stay, so they keep their order.
    ///
    /// # Errors
    ///
    /// Fails with the first server's error that is still out of reach, once the calls to the others were sent.
    pub async fn resend_outbox(&self) -> Result<usize> {
        let mut answered = 0;
        let mut unreachable = HashSet::new();
        let mut failure = None;
        for entry in self.outbox() {
            if unreachable.contains(&entry.domain) {
                continue;
            }
            let failed = match self.for_domain(&entry.domain).await {
                Ok(target) => target
                    .call::<Value>(&entry.method, entry.params.clone())
                    .await
                    .err()
                    .filter(Error::is_transport_failure),
                Err(e) => Some(e),
            };
            if let Some(e) = failed {
                unreachable.insert(entry.domain);
                failure.get_or_insert(e);
            } else {
                self.outbox_update(|entries| entries.retain(|e| e.id != entry.id));
                answered += 1;
            }
        }
        failure.map_or(Ok(answered), Err)
    }

    /// Changes the outbox; false when there is no unlocked history to keep it in, or it cannot be read.
    fn outbox_update(&self, change: impl FnOnce(&mut Vec<OutboxEntry>)) -> bool {
        let Some(history) = self.history().filter(|h| h.is_unlocked()) else {
            return false;
        };
        let _guard = LOCK.locked();
        // an outbox that cannot be read is left as it is, since saving would drop what waits in it
        let Ok(stored) = history.load_state(OUTBOX) else {
            return false;
        };
        let mut entries: Vec<OutboxEntry> = stored.unwrap_or_default();
        change(&mut entries);
        history.save_state(OUTBOX, &entries).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::{from_value, map, map_get, to_value};

    #[test]
    fn entries_hold_their_parameters_packed() {
        let entry = OutboxEntry {
            id: Uuid::nil(),
            domain: "coffee.com".into(),
            method: "inboxSend".into(),
            params: map([("deliveries", Value::Array(vec![1.into()]))]),
            created: 5,
        };
        let stored = to_value(&entry).unwrap();
        assert!(map_get(&stored, "parameters").unwrap().is_bin());
        let read: OutboxEntry = from_value(stored).unwrap();
        assert_eq!(read.params, entry.params);
    }
}
