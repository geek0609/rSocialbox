//! Checking that the server returned every record, and repairing the store from this device's copy.

use super::cache::{Cached, Head, Replica, SyncCache, digest_of, new_record_id};
use super::commit::{MAX_ATTEMPTS, Sealer};
use super::{KEPT, SESSIONS, SyncStore};
use crate::crypto::sync::{
    KeptSeal, KeyRing, RecordSlot, digest_add, digest_term, head_id, open_record,
};
use crate::encoding::Bytes;
use crate::error::{Error, Result, StandardError};
use crate::locks::Lock;
use crate::objects::{CollectionHead, PeerAddress, SyncRecord};
use std::collections::{BTreeMap, HashMap, HashSet};

pub(super) const RESTORE_BATCH: usize = 64;

impl SyncStore<'_> {
    /// Makes the store check again after a recovery or a move: records that still open stay, missing ones come from
    /// `held`, and everything that does not open is deleted.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses the writes, or the store does not verify afterwards.
    pub async fn repair(&self, held: Option<&Replica>) -> Result<()> {
        let empty = Replica::default();
        let held = held.unwrap_or(&empty);
        let mut cache = self.client.inner.sync.cache.lock().await;
        for attempt in 1.. {
            match self.rewrite(held).await {
                Err(e) if e.is(StandardError::SyncConflict) && attempt < MAX_ATTEMPTS => {}
                other => {
                    other?;
                    break;
                }
            }
        }
        cache.reset();
        cache.kept = false;
        cache.trusted = false;
        self.pull_locked(&mut cache).await
    }

    async fn rewrite(&self, held: &Replica) -> Result<()> {
        let ring = self.client.require_key_ring().await?;
        let sealer = Sealer::new(&ring, self.client.require_account_origin()?)?;
        let stored: HashMap<String, SyncRecord> = self
            .changes_after(0)
            .await?
            .0
            .into_iter()
            .map(|r| (hex::encode(&r.record_id.0), r))
            .collect();
        let mut counters = self.client.inner.sync_heads.locked().clone();
        let mut raise = |collection: &str, head: i64| {
            let counter = counters.entry(collection.to_owned()).or_insert(head);
            *counter = head.max(*counter);
        };
        for (collection, head) in &held.heads {
            raise(collection, *head);
        }
        let mut members: HashMap<String, Vec<(Vec<u8>, i64)>> = HashMap::new();
        let mut names: HashSet<(String, String)> = HashSet::new();
        let mut kept: HashSet<String> = HashSet::new();
        for (key, record) in stored.iter().filter(|(_, r)| r.value.is_some()) {
            let Ok(entry) = open(record.clone(), &ring, &sealer.origin, &sealer.index_key) else {
                continue;
            };
            if entry.is_head() {
                if let Ok(head) = Head::decode(&entry.value) {
                    raise(&entry.collection, head.head);
                }
            } else {
                members
                    .entry(entry.collection.clone())
                    .or_default()
                    .push((record.record_id.0.clone(), record.revision));
                names.insert((entry.collection, entry.name));
            }
            kept.insert(key.clone());
        }
        let mut writes = Vec::new();
        for (collection, records) in &held.collections {
            for (name, value) in records {
                if names.insert((collection.clone(), name.clone())) {
                    let id = new_record_id();
                    writes.push(sealer.write(&id, 0, Some((collection, name, value)))?);
                    members.entry(collection.clone()).or_default().push((id, 1));
                }
            }
        }
        let mut head_writes = Vec::new();
        let collections: HashSet<String> = members.keys().chain(counters.keys()).cloned().collect();
        for collection in &collections {
            let records = members.get(collection).map_or(&[][..], Vec::as_slice);
            let digest = records.iter().fold([0; 32], |digest, (id, revision)| {
                digest_add(&digest, &digest_term(&sealer.digest_key, id, *revision))
            });
            let id = head_id(&sealer.index_key, collection);
            let key = hex::encode(id);
            let expected = stored.get(&key).map_or(0, |r| r.revision);
            kept.insert(key);
            let head = Head {
                head: counters.get(collection).copied().unwrap_or(0).max(expected) + 1,
                count: records.len() as i64,
                digest: digest.to_vec(),
            };
            head_writes.push(sealer.write(
                &id,
                expected,
                Some((collection, "", &head.encode())),
            )?);
        }
        for (key, record) in &stored {
            if record.value.is_some() && !kept.contains(key) {
                writes.push(sealer.write(&record.record_id, record.revision, None)?);
            }
        }
        // the heads go last, so a collection checks only once all of it is in
        writes.extend(head_writes);
        for batch in writes.chunks(RESTORE_BATCH) {
            self.put_records(batch).await?;
        }
        Ok(())
    }

    /// A record's value and the generation it is sealed under, `None` when this device cannot open a kept value.
    pub(super) fn opened(&self, ring: &KeyRing, cached: &Cached) -> Result<Option<(Vec<u8>, i64)>> {
        if !KEPT.contains(&cached.collection.as_str()) {
            return Ok(Some((cached.value.clone(), ring.generation())));
        }
        let origin = self.client.require_account_origin()?;
        let mut newest: Option<(Vec<u8>, i64)> = None;
        for seal in KeptSeal::decode(&cached.value) {
            if newest.as_ref().is_some_and(|(_, g)| seal.generation <= *g) {
                continue;
            }
            if let Ok(key) = ring.keep_key(seal.generation)
                && let Ok(value) = seal.open(&key, &origin, &cached.collection, &cached.name)
            {
                newest = Some((value, seal.generation));
            }
        }
        Ok(newest)
    }

    pub(super) fn verify(&self, cache: &SyncCache, ring: &KeyRing) -> Result<()> {
        let mut heads: HashMap<&str, (Head, i64)> = HashMap::new();
        let mut members: HashMap<&str, Vec<&Cached>> = HashMap::new();
        for cached in cache.records.values() {
            if cached.is_head() {
                let head = (Head::decode(&cached.value)?, cached.record.generation);
                heads.insert(&cached.collection, head);
            } else {
                members.entry(&cached.collection).or_default().push(cached);
            }
        }
        if let Some(c) = members.keys().find(|c| !heads.contains_key(*c)) {
            return Err(Error::integrity(format!(
                "the collection {c} has records but no head"
            )));
        }
        for (collection, (head, generation)) in &heads {
            let records = members.get(collection).map_or(&[][..], Vec::as_slice);
            let digest = digest_of(&ring.digest_key(*generation)?, records.iter().copied());
            if records.len() as i64 != head.count || digest != head.digest {
                return Err(Error::integrity(format!(
                    "the collection {collection} does not match its head: records were dropped, replayed or injected"
                )));
            }
        }
        let expected = self.client.inner.sync.expected.locked().clone();
        let mut seen = self.client.inner.sync_heads.locked();
        for (collection, pinned) in seen.iter().chain(&expected) {
            if heads
                .get(collection.as_str())
                .is_none_or(|(h, _)| h.head < *pinned)
            {
                return Err(Error::integrity(format!(
                    "the collection {collection} was rolled back"
                )));
            }
        }
        let verified = heads
            .iter()
            .filter(|(c, _)| **c != SESSIONS)
            .map(|(c, (h, _))| CollectionHead {
                collection: (*c).to_owned(),
                head: h.head,
                digest: Bytes(h.digest.clone()),
            })
            .collect();
        for (collection, (head, _)) in heads {
            seen.insert(collection.to_owned(), head.head);
        }
        *self.client.inner.sync.verified.locked() = verified;
        Ok(())
    }

    /// The heads of the last verified pull, without the session heartbeats' own.
    #[must_use]
    pub fn verified_heads(&self) -> Vec<CollectionHead> {
        self.client.inner.sync.verified.locked().clone()
    }

    /// Sets the heads the store must have reached.
    pub(crate) fn expect(&self, heads: BTreeMap<String, i64>) {
        *self.client.inner.sync.expected.locked() = heads;
    }
}

pub(super) fn open(
    record: SyncRecord,
    ring: &KeyRing,
    address: &PeerAddress,
    index_key: &[u8],
) -> Result<Cached> {
    let slot = RecordSlot {
        address,
        record_id: &record.record_id,
        revision: record.revision,
        generation: record.generation,
    };
    let sealed = record.value.as_ref().map_or(&[][..], |v| v.as_slice());
    let (collection, name, value) = ring
        .sync_key(record.generation)
        .and_then(|k| open_record(&k, &slot, sealed))
        .map_err(|e| Error::integrity(format!("a sync record does not open: {e}")))?;
    if name.is_empty() && record.record_id.as_slice() != head_id(index_key, &collection) {
        return Err(Error::integrity(
            "a collection head is stored under another record's identifier",
        ));
    }
    Ok(Cached {
        record,
        collection,
        name,
        value,
    })
}
