//! The account's encrypted sync store: a verified local copy, read and written by `(collection, name)`.

mod cache;
mod commit;
mod verify;

pub use cache::Replica;

use crate::crypto::sync::head_id;
use crate::encoding::Bytes;
use crate::error::{Error, Result};
use crate::locks::Lock;
use crate::objects::{CursorPage, SyncChange, SyncRecord, SyncWrite};
use crate::protocol::{method, now_ms};
use crate::{SocialboxClient, params};
use cache::{Cached, Head, new_record_id};
pub(crate) use cache::{SyncCache, SyncState};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use verify::open;

/// The collection of the account's session heartbeats.
pub const SESSIONS: &str = "core.sessions";

/// The collection of the account's own settings.
pub const SETTINGS: &str = "core.settings";

/// The collection of host keys the user accepted for domains that started over.
pub const HOST_KEYS: &str = "core.host_keys";

/// The collection of delivery keys kept after their vault was deleted.
pub const KEYS: &str = "core.keys";

/// Collections whose values are sealed once more under the vault, so a device revoked later cannot read them.
const KEPT: [&str; 6] = [
    KEYS,
    super::chats::DIRECT,
    super::chats::HANDOFF,
    super::chats::DRAFTS,
    super::history::HANDOFF,
    super::inbox::DRAFTS,
];

const REPLICA: &str = "sync-replica";
const FRESHNESS_MS: i64 = 2_000;
const RECORD_ID_LENGTH: usize = 32;

/// The account's sealed key-value store on its home server.
#[derive(Debug, Clone, Copy)]
pub struct SyncStore<'a> {
    pub(crate) client: &'a SocialboxClient,
}

fn require_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(Error::invalid("record names are not empty"));
    }
    Ok(())
}

impl SyncStore<'_> {
    /// Writes sealed records as they are.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`] does, with `SYNC_CONFLICT` when a record moved meanwhile.
    pub async fn put_records(&self, writes: &[SyncWrite]) -> Result<Vec<SyncChange>> {
        self.client
            .call(method::SYNC_PUT, params! {"writes" => writes})
            .await
    }

    /// Fetches sealed records by id.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`] does.
    pub async fn get_records(&self, record_ids: &[Bytes]) -> Result<Vec<SyncRecord>> {
        self.client
            .call(method::SYNC_GET, params! {"record_ids" => record_ids})
            .await
    }

    /// Lists sealed records changed after a cursor.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`] does.
    pub async fn list_records(
        &self,
        after: i64,
        limit: Option<i64>,
    ) -> Result<CursorPage<SyncRecord>> {
        self.client
            .call(
                method::SYNC_LIST,
                params! {"after" => after, "limit" => limit},
            )
            .await
    }

    /// Makes the next read ask the server.
    pub fn invalidate(&self) {
        self.client.inner.sync.stale.store(true, Ordering::SeqCst);
    }

    /// Reads and verifies what changed since the last pull.
    ///
    /// # Errors
    ///
    /// Fails when the server cannot be reached, or with a verification error when records were dropped, replayed,
    /// injected or rolled back.
    pub async fn pull(&self) -> Result<()> {
        let mut cache = self.client.inner.sync.cache.lock().await;
        self.pull_locked(&mut cache).await
    }

    /// Every record after a cursor, whether the server started over, and the new cursor.
    async fn changes_after(&self, mut after: i64) -> Result<(Vec<SyncRecord>, bool, i64)> {
        let mut changes = Vec::new();
        let mut reset = false;
        loop {
            let page = self.list_records(after, None).await?;
            if page.reset {
                changes.clear();
                reset = true;
                after = 0;
                continue;
            }
            changes.extend(page.items);
            after = page.cursor;
            if !page.more {
                return Ok((changes, reset, after));
            }
        }
    }

    async fn pull_locked(&self, cache: &mut SyncCache) -> Result<()> {
        let ring = self.client.require_key_ring().await?;
        let address = self.client.require_account_origin()?;
        let index_key = ring.index_key()?;
        let after = if cache.kept { 0 } else { cache.cursor };
        // every page is read before any is applied, so a pull that breaks off changes nothing
        let (changes, reset, cursor) = self.changes_after(after).await?;
        cache.trusted = false;
        if reset || std::mem::take(&mut cache.kept) {
            cache.reset();
        }
        for record in changes {
            let key = hex::encode(&record.record_id.0);
            if record.value.is_none() {
                cache.records.remove(&key);
                cache.tombstones.insert(key, record.revision);
            } else {
                cache.tombstones.remove(&key);
                let opened = open(record, &ring, &address, &index_key)?;
                cache.records.insert(key, opened);
            }
        }
        cache.cursor = cursor;
        self.verify(cache, &ring)?;
        if cache.pulled == 0 {
            let sessions = cache.values(SESSIONS).into_values().collect();
            self.client.check_first_pull(sessions).await?;
        }
        cache.pulled = now_ms();
        cache.updated = cache.pulled;
        cache.trusted = true;
        self.client.inner.sync.stale.store(false, Ordering::SeqCst);
        self.index_all(cache).await;
        let peek = |name: &str| {
            cache
                .find(super::contacts::RELATIONSHIPS, name)
                .map(|c| c.value.clone())
        };
        self.client.contacts().on_synced(
            peek(super::contacts::PIN_BLOCKS),
            peek(super::contacts::PIN_REVOCATIONS),
        );
        self.client
            .on_accepted_host_keys(cache.values(HOST_KEYS))
            .await;
        // the transparency heads the account's devices shared, read from the copy just verified
        let heads = cache.values(super::transparency::HEADS);
        self.client.transparency().on_synced(heads).await;
        let entries = self.client.inner.sync_heads.locked();
        let entries = entries.get(super::files::ENTRIES).copied();
        self.client.files().on_synced(entries);
        self.keep(cache);
        Ok(())
    }

    /// The store as this device last read it.
    pub async fn replica(&self) -> Replica {
        self.client.inner.sync.cache.lock().await.replica()
    }

    /// The copy of the store in the local history.
    #[must_use]
    pub fn load_replica(&self) -> Option<Replica> {
        self.client
            .history()
            .filter(|h| h.is_unlocked())
            .and_then(|h| h.load_state(REPLICA).ok().flatten())
    }

    /// Fills the cache from the device's copy, for reading only.
    async fn load(&self, cache: &mut SyncCache) -> Result<bool> {
        let Some(replica) = self.load_replica() else {
            return Ok(false);
        };
        let ring = self.client.reading_key_ring().await?;
        let index_key = ring.index_key()?;
        cache.reset();
        let mut hold = |id: Vec<u8>, collection: &str, name: &str, value: Vec<u8>| {
            let key = hex::encode(&id);
            let cached = Cached {
                record: SyncRecord {
                    record_id: Bytes(id),
                    revision: 0,
                    generation: ring.generation(),
                    value: None,
                    modseq: 0,
                },
                collection: collection.to_owned(),
                name: name.to_owned(),
                value,
            };
            cache.records.insert(key.clone(), cached);
            cache.index(&key);
        };
        for (collection, records) in replica.collections {
            for (name, value) in records {
                hold(new_record_id(), &collection, &name, value.0);
            }
        }
        for (collection, head) in replica.heads {
            let id = head_id(&index_key, &collection).to_vec();
            let value = Head {
                head,
                count: 0,
                digest: vec![0; 32],
            };
            hold(id, &collection, "", value.encode());
            let mut heads = self.client.inner.sync_heads.locked();
            let seen = heads.entry(collection).or_insert(head);
            *seen = head.max(*seen);
        }
        cache.updated = replica.updated;
        cache.kept = true;
        cache.trusted = true;
        Ok(true)
    }

    /// When what the store answers was last read from the server.
    pub async fn updated(&self) -> i64 {
        self.client.inner.sync.cache.lock().await.updated
    }

    /// Saves the store to the local history with what was written since the last pull.
    pub async fn keep_written(&self) {
        let cache = self.client.inner.sync.cache.lock().await;
        if cache.trusted && !cache.kept {
            self.keep(&cache);
        }
    }

    fn keep(&self, cache: &SyncCache) {
        if let Some(history) = self.client.history().filter(|h| h.is_unlocked()) {
            // kept again with the next pull
            let _ = history.save_state(REPLICA, &cache.replica());
        }
    }

    async fn refresh(&self, cache: &mut SyncCache) -> Result<()> {
        let stale = self.client.inner.sync.stale.load(Ordering::SeqCst);
        if cache.trusted && !stale && now_ms() - cache.pulled <= FRESHNESS_MS {
            return Ok(());
        }
        if self.client.is_offline() && (cache.trusted || self.load(cache).await?) {
            self.client.reconnect_soon();
            return Ok(());
        }
        match Box::pin(self.pull_locked(cache)).await {
            Err(e) if e.is_transport_failure() => {
                self.client.set_offline(true);
                if cache.trusted || self.load(cache).await? {
                    Ok(())
                } else {
                    Err(e)
                }
            }
            other => {
                self.client.set_offline(false);
                other
            }
        }
    }

    /// A record's value.
    ///
    /// # Errors
    ///
    /// Fails for an empty name, and as [`pull`](Self::pull) does when the device holds no copy.
    pub async fn get(&self, collection: &str, name: &str) -> Result<Option<Vec<u8>>> {
        require_name(name)?;
        let mut cache = self.client.inner.sync.cache.lock().await;
        self.refresh(&mut cache).await?;
        let Some(cached) = cache.find(collection, name) else {
            return Ok(None);
        };
        let ring = self.client.reading_key_ring().await?;
        Ok(self.opened(&ring, cached)?.map(|(value, _)| value))
    }

    /// Every value of a collection by name.
    ///
    /// # Errors
    ///
    /// Fails as [`pull`](Self::pull) does when the device holds no copy.
    pub async fn get_all(&self, collection: &str) -> Result<BTreeMap<String, Vec<u8>>> {
        let mut cache = self.client.inner.sync.cache.lock().await;
        self.refresh(&mut cache).await?;
        let ring = self.client.reading_key_ring().await?;
        let mut values = BTreeMap::new();
        for (name, key) in cache.names.get(collection).into_iter().flatten() {
            if let Some((value, _)) = self.opened(&ring, &cache.records[key])? {
                values.insert(name.clone(), value);
            }
        }
        Ok(values)
    }

    /// A collection's head counter, which every change moves, or -1 when it has none.
    ///
    /// # Errors
    ///
    /// Fails as [`pull`](Self::pull) does when the device holds no copy.
    pub async fn head(&self, collection: &str) -> Result<i64> {
        let mut cache = self.client.inner.sync.cache.lock().await;
        self.refresh(&mut cache).await?;
        let heads = self.client.inner.sync_heads.locked();
        Ok(heads.get(collection).copied().unwrap_or(-1))
    }

    /// The names in a collection.
    ///
    /// # Errors
    ///
    /// Fails as [`get_all`](Self::get_all) does.
    pub async fn list(&self, collection: &str) -> Result<Vec<String>> {
        Ok(self.get_all(collection).await?.into_keys().collect())
    }

    /// Writes a value.
    ///
    /// # Errors
    ///
    /// Fails for an empty name, when the server cannot be reached, or when other devices keep writing the collection.
    pub async fn put(&self, collection: &str, name: &str, value: Vec<u8>) -> Result<()> {
        self.write(collection, name, |_| Some(value.clone()))
            .await
            .map(|_| ())
    }

    /// Changes a value from its current one (`None` when absent, or to delete it), again when another device wrote it
    /// meanwhile. Returns what was written.
    ///
    /// # Errors
    ///
    /// Fails as [`put`](Self::put) does.
    pub async fn update(
        &self,
        collection: &str,
        name: &str,
        mut change: impl FnMut(Option<&[u8]>) -> Option<Vec<u8>>,
    ) -> Result<Option<Vec<u8>>> {
        let mut written = None;
        self.write(collection, name, |current| {
            written = change(current);
            written.clone()
        })
        .await?;
        Ok(written)
    }

    /// Deletes a value; `false` when there was none.
    ///
    /// # Errors
    ///
    /// Fails as [`put`](Self::put) does.
    pub async fn delete(&self, collection: &str, name: &str) -> Result<bool> {
        self.write(collection, name, |_| None).await
    }
}
