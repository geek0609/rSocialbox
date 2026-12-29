//! Writing records: sealing them, replacing heads and settling conflicts with other devices.

use super::cache::{Cached, Change, Head, SyncCache, digest_of, new_record_id};
use super::verify::RESTORE_BATCH;
use super::{KEPT, KEYS, SyncStore, require_name};
use crate::crypto::sync::{
    GenerationDraft, KeptSeal, KeyRing, RecordSlot, digest_add, digest_subtract, digest_term,
    head_id, keep_key, seal_record,
};
use crate::encoding::{Bytes, Value};
use crate::error::{Error, Result, StandardError};
use crate::locks::Lock;
use crate::objects::{PeerAddress, SyncRecord, SyncWrite};
use crate::protocol::now_ms;
use std::collections::HashMap;
use std::time::Duration;

const KEEP_REPLACED_MS: i64 = 30 * 86_400_000;
const KEEP_VAULTS_MS: i64 = 86_400_000;
const MAX_DRAFT_SEALS: usize = 3;
pub(super) const MAX_ATTEMPTS: u32 = 24;

/// Seals records of one account at one generation.
pub(super) struct Sealer {
    pub(super) origin: PeerAddress,
    pub(super) generation: i64,
    pub(super) sync_key: [u8; 32],
    pub(super) digest_key: [u8; 32],
    pub(super) index_key: [u8; 32],
}

impl Sealer {
    pub(super) fn new(ring: &KeyRing, origin: PeerAddress) -> Result<Self> {
        let generation = ring.generation();
        Ok(Self {
            origin,
            generation,
            sync_key: ring.sync_key(generation)?,
            digest_key: ring.digest_key(generation)?,
            index_key: ring.index_key()?,
        })
    }

    pub(super) fn write(
        &self,
        id: &[u8],
        expected: i64,
        entry: Option<(&str, &str, &[u8])>,
    ) -> Result<SyncWrite> {
        let slot = RecordSlot {
            address: &self.origin,
            record_id: id,
            revision: expected + 1,
            generation: self.generation,
        };
        let value = entry
            .map(|(collection, name, v)| seal_record(&self.sync_key, &slot, collection, name, v))
            .transpose()?;
        Ok(SyncWrite {
            record_id: Bytes(id.to_vec()),
            expected_revision: expected,
            generation: self.generation,
            value: value.map(Bytes),
        })
    }
}

impl SyncStore<'_> {
    pub(super) async fn write(
        &self,
        collection: &str,
        name: &str,
        mut next: impl FnMut(Option<&[u8]>) -> Option<Vec<u8>>,
    ) -> Result<bool> {
        require_name(name)?;
        let mut cache = self.client.inner.sync.cache.lock().await;
        let mut behind = false;
        for attempt in 1.. {
            if attempt == 1 {
                self.refresh(&mut cache).await?;
                behind = cache.kept;
            }
            if behind {
                self.pull_locked(&mut cache).await?;
            }
            let ring = self.client.require_key_ring().await?;
            let existing = cache.find(collection, name);
            let opened = existing
                .map(|c| self.opened(&ring, c))
                .transpose()?
                .flatten();
            let value = next(opened.as_ref().map(|(v, _)| v.as_slice()));
            if value.is_none() && existing.is_none() {
                return Ok(false);
            }
            if let (Some(value), Some((held, generation))) = (&value, &opened)
                && value == held
                && *generation == ring.generation()
            {
                return Ok(true);
            }
            let change = Change {
                record_id: existing.map_or_else(new_record_id, |c| c.record.record_id.0.clone()),
                entry: value
                    .map(|v| {
                        Ok::<_, Error>((name.to_owned(), self.sealed(&ring, collection, name, v)?))
                    })
                    .transpose()?,
            };
            match self
                .commit(&mut cache, &ring, collection, vec![change])
                .await
            {
                Ok(()) => return Ok(true),
                Err(e) if e.is(StandardError::SyncConflict) && attempt < MAX_ATTEMPTS => {
                    behind = rebase(&mut cache, e.data("current"));
                    if attempt > 1 || behind {
                        // many devices writing one collection all move its head, so spread the retries out
                        let cap = 2_000u64.min(20 << (attempt - 1).min(7));
                        let jitter = crate::crypto::random_bytes(2);
                        let wait =
                            cap * u64::from(u16::from_be_bytes([jitter[0], jitter[1]])) / 65_535;
                        tokio::time::sleep(Duration::from_millis(wait)).await;
                    }
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!()
    }

    /// Writes changes of one collection together with its new head.
    async fn commit(
        &self,
        cache: &mut SyncCache,
        ring: &KeyRing,
        collection: &str,
        changes: Vec<Change>,
    ) -> Result<()> {
        let sealer = Sealer::new(ring, self.client.require_account_origin()?)?;
        let id = head_id(&sealer.index_key, collection).to_vec();
        let head_key = hex::encode(&id);
        let head_record = cache.records.get(&head_key);
        let head_expected = head_record.map_or_else(
            || cache.tombstones.get(&head_key).copied().unwrap_or(0),
            |h| h.record.revision,
        );
        let mut head = match head_record {
            Some(h) => Head::decode(&h.value)?,
            None => Head {
                head: head_expected,
                count: 0,
                digest: vec![0; 32],
            },
        };
        if head_record.is_some_and(|h| h.record.generation != sealer.generation) {
            head.digest = digest_of(&sealer.digest_key, cache.members(collection));
        }
        let mut writes = Vec::with_capacity(changes.len() + 1);
        for change in &changes {
            let existing = cache.records.get(&hex::encode(&change.record_id));
            let expected = existing.map_or(0, |c| c.record.revision);
            let term = |revision| digest_term(&sealer.digest_key, &change.record_id, revision);
            if existing.is_some() {
                head.digest = digest_subtract(&head.digest, &term(expected)).to_vec();
                head.count -= 1;
            }
            if change.entry.is_some() {
                head.digest = digest_add(&head.digest, &term(expected + 1)).to_vec();
                head.count += 1;
            }
            let entry = change.entry.as_ref();
            let entry = entry.map(|(name, value)| (collection, name.as_str(), value.as_slice()));
            writes.push(sealer.write(&change.record_id, expected, entry)?);
        }
        head.head += 1;
        let head_value = head.encode();
        writes.push(sealer.write(&id, head_expected, Some((collection, "", &head_value)))?);
        let written = self.put_records(&writes).await?;
        let entries = changes.into_iter().map(|c| c.entry);
        let entries = entries.chain([Some((String::new(), head_value))]);
        for (i, (write, entry)) in writes.into_iter().zip(entries).enumerate() {
            let key = hex::encode(&write.record_id.0);
            let revision = write.expected_revision + 1;
            let Some((name, value)) = entry else {
                if let Some(before) = cache.records.remove(&key)
                    && let Some(names) = cache.names.get_mut(collection)
                    && names.get(&before.name) == Some(&key)
                {
                    names.remove(&before.name);
                }
                cache.tombstones.insert(key, revision);
                continue;
            };
            cache.tombstones.remove(&key);
            let cached = Cached {
                record: SyncRecord {
                    record_id: write.record_id,
                    revision,
                    generation: sealer.generation,
                    value: write.value,
                    modseq: written.get(i).map_or(0, |c| c.modseq),
                },
                collection: collection.to_owned(),
                name,
                value,
            };
            cache.records.insert(key.clone(), cached);
            cache.index(&key);
        }
        let mut heads = self.client.inner.sync_heads.locked();
        heads.insert(collection.to_owned(), head.head);
        Ok(())
    }

    /// Indexes every record by name and deletes the losers of names two devices wrote at once.
    pub(super) async fn index_all(&self, cache: &mut SyncCache) {
        cache.names.clear();
        let mut losers: HashMap<String, Vec<Change>> = HashMap::new();
        for key in cache.records.keys().cloned().collect::<Vec<_>>() {
            if let Some(loser) = cache.index(&key) {
                let loser = &cache.records[&loser];
                losers
                    .entry(loser.collection.clone())
                    .or_default()
                    .push(Change {
                        record_id: loser.record.record_id.0.clone(),
                        entry: None,
                    });
            }
        }
        for (collection, mut changes) in losers {
            changes.truncate(RESTORE_BATCH);
            if let Ok(ring) = self.client.require_key_ring().await {
                // left for the next pull when it fails
                let _ = self.commit(cache, &ring, &collection, changes).await;
            }
        }
    }

    pub(super) fn sealed(
        &self,
        ring: &KeyRing,
        collection: &str,
        name: &str,
        value: Vec<u8>,
    ) -> Result<Vec<u8>> {
        if !KEPT.contains(&collection) {
            return Ok(value);
        }
        let generation = ring.generation();
        if !ring.has_vault(generation) {
            return Err(Error::crypto(format!(
                "this session does not hold the vault secret of generation {generation}"
            )));
        }
        let origin = self.client.require_account_origin()?;
        let key = ring.keep_key(generation)?;
        let seal = KeptSeal::seal(&key, &origin, generation, collection, name, &value)?;
        Ok(KeptSeal::encode(&[seal]))
    }

    /// Seals kept values to a generation about to be started too, so they are readable whether or not it is appended.
    pub(crate) async fn stage(&self, draft: &GenerationDraft) -> Result<()> {
        let ring = self.client.require_key_ring().await?;
        let current = ring.generation();
        if !ring.has_vault(current) {
            return Ok(());
        }
        let secret = ring.delivery_secret(current)?.to_vec();
        self.put(KEYS, &current.to_string(), secret).await?;
        let origin = self.client.require_account_origin()?;
        let next_key = keep_key(&origin, draft.number, &draft.secrets.vault);
        for collection in KEPT {
            self.replace(collection, |ring, cached| {
                let Some((value, _)) = self.opened(ring, cached)? else {
                    return Ok(None);
                };
                let seal = |key: &[u8], generation| {
                    KeptSeal::seal(key, &origin, generation, collection, &cached.name, &value)
                };
                // seals of drafts whose append was refused or never answered stay, the newest of them
                let mut seals = KeptSeal::decode(&cached.value);
                seals.retain(|s| s.generation > current);
                let extra = (seals.len() + 1).saturating_sub(MAX_DRAFT_SEALS);
                seals.drain(..extra);
                seals.insert(0, seal(&ring.keep_key(current)?, current)?);
                seals.push(seal(&next_key, draft.number)?);
                Ok(Some(KeptSeal::encode(&seals)))
            })
            .await?;
        }
        Ok(())
    }

    /// Seals kept values under the current vault alone, then deletes the vaults of replaced generations.
    pub(crate) async fn reseal(&self) -> Result<()> {
        let ring = self.client.require_key_ring().await?;
        let current = ring.generation();
        if !ring.has_vault(current) {
            return Ok(());
        }
        let state = self.client.resolve_own_state().await?;
        let now = now_ms();
        for older in ring.vaults().keys().copied().filter(|g| *g < current) {
            if now - state.replaced(older) < KEEP_REPLACED_MS {
                let secret = ring.delivery_secret(older)?.to_vec();
                self.put(KEYS, &older.to_string(), secret).await?;
            }
        }
        for collection in KEPT {
            let dead = std::sync::Mutex::new(Vec::new());
            self.replace(collection, |ring, cached| {
                let Some((value, generation)) = self.opened(ring, cached)? else {
                    let seals = KeptSeal::decode(&cached.value);
                    let sealed = seals.iter().map(|s| s.generation).filter(|g| *g < current);
                    if sealed
                        .max()
                        .is_none_or(|newest| now - state.replaced(newest) > KEEP_REPLACED_MS)
                    {
                        dead.locked().push(cached.name.clone());
                    }
                    return Ok(None);
                };
                if generation == ring.generation() {
                    return Ok(None);
                }
                self.sealed(ring, collection, &cached.name, value).map(Some)
            })
            .await?;
            for name in dead.into_inner().unwrap_or_default() {
                self.delete(collection, &name).await?;
            }
        }
        if now - state.replaced(current - 1) > KEEP_VAULTS_MS {
            self.client.inner.key_ring.locked().forget_older_vaults();
        }
        Ok(())
    }

    /// Replaces the stored values of a collection, in batches; `None` keeps one as it is.
    async fn replace(
        &self,
        collection: &str,
        next: impl Fn(&KeyRing, &Cached) -> Result<Option<Vec<u8>>>,
    ) -> Result<()> {
        let mut cache = self.client.inner.sync.cache.lock().await;
        self.refresh(&mut cache).await?;
        if cache.kept {
            self.pull_locked(&mut cache).await?;
        }
        let ids: Vec<Vec<u8>> = cache
            .members(collection)
            .map(|c| c.record.record_id.0.clone())
            .collect();
        for batch in ids.chunks(RESTORE_BATCH) {
            for attempt in 1.. {
                let ring = self.client.require_key_ring().await?;
                let mut changes = Vec::new();
                for id in batch {
                    let Some(cached) = cache.records.get(&hex::encode(id)) else {
                        continue;
                    };
                    if let Some(stored) = next(&ring, cached)? {
                        changes.push(Change {
                            record_id: id.clone(),
                            entry: Some((cached.name.clone(), stored)),
                        });
                    }
                }
                if changes.is_empty() {
                    break;
                }
                match self.commit(&mut cache, &ring, collection, changes).await {
                    Ok(()) => break,
                    Err(e) if e.is(StandardError::SyncConflict) && attempt < MAX_ATTEMPTS => {
                        self.pull_locked(&mut cache).await?;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(())
    }
}

/// Takes in the revisions a conflict named; whether records must be read again before the next attempt.
pub(super) fn rebase(cache: &mut SyncCache, current: Option<&Value>) -> bool {
    let Some(revisions) = current.and_then(Value::as_map).filter(|m| !m.is_empty()) else {
        return true;
    };
    let mut behind = false;
    for (k, v) in revisions {
        let key = k.as_str().unwrap_or_default().to_lowercase();
        let revision = v.as_i64().unwrap_or(-1);
        match cache.records.get(&key) {
            Some(cached) => behind |= revision != cached.record.revision,
            None if revision == 0 => {
                cache.tombstones.remove(&key);
            }
            None => behind |= revision != cache.tombstones.get(&key).copied().unwrap_or(0),
        }
    }
    behind
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held(cache: &mut SyncCache, id: &str, name: &str) -> Option<String> {
        let record = SyncRecord {
            record_id: Bytes(hex::decode(id).unwrap()),
            revision: 1,
            generation: 1,
            value: None,
            modseq: 0,
        };
        let cached = Cached {
            record,
            collection: "c".into(),
            name: name.into(),
            value: id.into(),
        };
        cache.records.insert(id.into(), cached);
        cache.index(id)
    }

    #[test]
    fn the_smaller_id_keeps_a_name_written_twice() {
        let mut cache = SyncCache::default();
        assert_eq!(held(&mut cache, "bb", "x"), None);
        assert_eq!(held(&mut cache, "cc", "x").as_deref(), Some("cc"));
        assert_eq!(held(&mut cache, "aa", "x").as_deref(), Some("bb"));
        assert_eq!(held(&mut cache, "dd", "y"), None);
        assert_eq!(cache.find("c", "x").unwrap().value, b"aa");
    }

    #[test]
    fn a_conflict_says_whether_to_read_again() {
        let mut cache = SyncCache::default();
        held(&mut cache, "aa", "x");
        cache.tombstones.insert("bb".into(), 4);
        let map = |k: &str, v: i64| Value::Map(vec![(k.into(), v.into())]);
        assert!(!rebase(&mut cache, Some(&map("AA", 1))));
        assert!(rebase(&mut cache, Some(&map("aa", 2))));
        assert!(!rebase(&mut cache, Some(&map("bb", 0))));
        assert!(rebase(&mut cache, Some(&map("bb", 4))));
        assert!(rebase(&mut cache, None));
    }
}
