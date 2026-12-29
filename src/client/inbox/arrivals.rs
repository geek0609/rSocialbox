//! The ledger of what arrived, which the account's devices compare to notice what a server hid from one of them, and
//! the deletion of old delivery keys.

use super::{ARRIVALS, Inbox, MailboxEntry, msgpack};
use crate::client::sync::KEYS;
use crate::encoding::{Encoding, decode_typed};
use crate::error::Result;
use crate::objects::InboxItem;
use crate::protocol::now_ms;
use std::collections::{BTreeMap, HashMap, HashSet};

const MAX_ARRIVALS_PER_DAY: usize = 100_000;
const DELIVERY_KEYS_KEPT: i64 = 30 * 86_400_000;

/// The day of a time (ms), in days since the Unix epoch.
#[must_use]
pub fn arrival_day(received: i64) -> i64 {
    received.div_euclid(86_400_000)
}

fn decode_arrivals(value: Option<&[u8]>) -> Vec<String> {
    let mut ids: Vec<String> = value
        .and_then(|v| decode_typed(Encoding::Msgpack, v).ok())
        .unwrap_or_default();
    ids.truncate(MAX_ARRIVALS_PER_DAY);
    ids
}

impl Inbox<'_> {
    pub(super) async fn record_arrivals(&self, items: &[InboxItem]) -> Result<()> {
        let mut days: BTreeMap<i64, Vec<String>> = BTreeMap::new();
        for item in items {
            days.entry(arrival_day(item.received))
                .or_default()
                .push(item.delivery_uuid.to_string());
        }
        for (day, ids) in days {
            self.add_arrivals(ARRIVALS, day, &ids, MAX_ARRIVALS_PER_DAY)
                .await?;
        }
        Ok(())
    }

    /// Adds ids to a day of a ledger, up to `max` of them.
    pub(crate) async fn add_arrivals(
        &self,
        collection: &str,
        day: i64,
        added: &[String],
        max: usize,
    ) -> Result<()> {
        let change = |current: Option<&[u8]>| {
            let mut ids = decode_arrivals(current);
            let mut held: HashSet<String> = ids.iter().cloned().collect();
            let before = ids.len();
            ids.extend(
                added
                    .iter()
                    .filter(|id| held.insert((*id).clone()))
                    .cloned(),
            );
            if ids.len() == before {
                return current.map(<[u8]>::to_vec);
            }
            ids.truncate(max);
            msgpack(&ids).ok()
        };
        self.client
            .sync()
            .update(collection, &day.to_string(), change)
            .await
            .map(drop)
    }

    /// Takes deleted messages out of the ledger, so no device asks for them.
    pub(super) async fn forget_arrivals(&self, entries: &[MailboxEntry]) -> Result<()> {
        let mut days: BTreeMap<i64, HashSet<String>> = BTreeMap::new();
        for entry in entries {
            days.entry(arrival_day(entry.item.received))
                .or_default()
                .insert(entry.item.delivery_uuid.to_string());
        }
        for (day, removed) in days {
            let change = |current: Option<&[u8]>| {
                let mut left = decode_arrivals(Some(current?));
                left.retain(|id| !removed.contains(id));
                if left.is_empty() {
                    None
                } else {
                    msgpack(&left).ok()
                }
            };
            self.client
                .sync()
                .update(ARRIVALS, &day.to_string(), change)
                .await?;
        }
        Ok(())
    }

    /// The deliveries this account's devices kept, by [day](arrival_day).
    ///
    /// # Errors
    ///
    /// Fails when the sync store cannot be read.
    pub async fn list_arrivals(&self) -> Result<HashMap<i64, Vec<String>>> {
        self.arrivals_of(ARRIVALS).await
    }

    pub(crate) async fn arrivals_of(&self, collection: &str) -> Result<HashMap<i64, Vec<String>>> {
        let days = self.client.sync().get_all(collection).await?;
        Ok(days
            .iter()
            .filter_map(|(day, value)| Some((day.parse().ok()?, decode_arrivals(Some(value)))))
            .collect())
    }

    /// Deletes the ledger of the days before a time (ms).
    ///
    /// # Errors
    ///
    /// Fails when the sync store cannot be written.
    pub async fn expire_arrivals(&self, before: i64) -> Result<()> {
        self.expire_arrivals_of(ARRIVALS, before).await
    }

    pub(crate) async fn expire_arrivals_of(&self, collection: &str, before: i64) -> Result<()> {
        let cutoff = arrival_day(before);
        for day in self.client.sync().list(collection).await? {
            if day.parse::<i64>().is_ok_and(|d| d >= cutoff) {
                continue;
            }
            self.client.sync().delete(collection, &day).await?;
        }
        Ok(())
    }

    /// Deletes the kept keys of generations that were replaced a month ago and that no message on the server needs.
    ///
    /// # Errors
    ///
    /// Fails when the mailbox cannot be listed or the sync store cannot be written.
    pub async fn expire_delivery_keys(&self) -> Result<()> {
        let state = self.client.resolve_own_state().await?;
        let now = now_ms();
        let names = self.client.sync().list(KEYS).await?;
        let mut unused: HashSet<i64> = names
            .iter()
            .filter(|n| n.len() <= 9 && n.bytes().all(|b| b.is_ascii_digit()))
            .filter_map(|n| n.parse().ok())
            .filter(|n| now - state.replaced(*n) > DELIVERY_KEYS_KEPT)
            .collect();
        let mut position = 0;
        while !unused.is_empty() {
            let page = self.list(position, None).await?;
            for item in &page.items {
                unused.remove(&item.generation);
            }
            if !page.more || page.cursor <= position {
                break;
            }
            position = page.cursor;
        }
        for generation in unused {
            self.client
                .sync()
                .delete(KEYS, &generation.to_string())
                .await?;
        }
        Ok(())
    }
}
