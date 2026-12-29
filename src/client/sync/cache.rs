//! The decrypted records this device holds in memory, and their digest.

use super::RECORD_ID_LENGTH;
use crate::crypto::sync::{digest_add, digest_term};
use crate::encoding::{Bytes, LpReader, LpWriter};
use crate::error::{Error, Result};
use crate::objects::{CollectionHead, SyncRecord};
use std::collections::{BTreeMap, HashMap};

/// The account's synced collections as this device verified them last.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct Replica {
    /// Values by collection and name.
    pub collections: BTreeMap<String, BTreeMap<String, Bytes>>,
    /// Each collection's head counter.
    pub heads: BTreeMap<String, i64>,
    /// When it was last read from the server.
    #[serde(default)]
    pub updated: i64,
}

#[derive(Debug, Clone)]
pub(super) struct Cached {
    pub(super) record: SyncRecord,
    pub(super) collection: String,
    pub(super) name: String,
    pub(super) value: Vec<u8>,
}

impl Cached {
    pub(super) fn is_head(&self) -> bool {
        self.name.is_empty()
    }
}

pub(super) struct Change {
    pub(super) record_id: Vec<u8>,
    /// The record's name and stored value, `None` to delete it.
    pub(super) entry: Option<(String, Vec<u8>)>,
}

#[derive(Debug, Default)]
pub(crate) struct SyncCache {
    /// Records by the hex of their random ids.
    pub(super) records: HashMap<String, Cached>,
    /// Record keys by collection and name.
    pub(super) names: HashMap<String, BTreeMap<String, String>>,
    pub(super) tombstones: HashMap<String, i64>,
    pub(super) cursor: i64,
    pub(super) pulled: i64,
    pub(super) updated: i64,
    /// The records answer reads.
    pub(super) trusted: bool,
    /// The records come from the device's copy, so nothing may be written on top of them.
    pub(super) kept: bool,
}

impl SyncCache {
    pub(super) fn find(&self, collection: &str, name: &str) -> Option<&Cached> {
        self.records.get(self.names.get(collection)?.get(name)?)
    }

    pub(super) fn members<'a>(&'a self, collection: &'a str) -> impl Iterator<Item = &'a Cached> {
        self.records
            .values()
            .filter(move |c| c.collection == collection && !c.is_head())
    }

    pub(super) fn values(&self, collection: &str) -> BTreeMap<String, Vec<u8>> {
        self.members(collection)
            .map(|c| (c.name.clone(), c.value.clone()))
            .collect()
    }

    /// Indexes a record by name. Of two records with one name the smaller id counts; the other's key is returned.
    pub(super) fn index(&mut self, key: &str) -> Option<String> {
        let cached = self.records.get(key).filter(|c| !c.is_head())?;
        let names = self.names.entry(cached.collection.clone()).or_default();
        match names.get(&cached.name) {
            Some(other) if other == key => None,
            Some(other) if other.as_str() < key => Some(key.to_owned()),
            _ => names.insert(cached.name.clone(), key.to_owned()),
        }
    }

    pub(super) fn reset(&mut self) {
        self.records.clear();
        self.names.clear();
        self.tombstones.clear();
        self.cursor = 0;
    }

    pub(super) fn replica(&self) -> Replica {
        let mut replica = Replica {
            updated: self.updated,
            ..Default::default()
        };
        for cached in self.records.values() {
            if !cached.is_head() {
                replica
                    .collections
                    .entry(cached.collection.clone())
                    .or_default()
                    .insert(cached.name.clone(), Bytes(cached.value.clone()));
            } else if let Ok(head) = Head::decode(&cached.value) {
                replica.heads.insert(cached.collection.clone(), head.head);
            }
        }
        replica
    }
}

#[derive(Debug, Default)]
pub(crate) struct SyncState {
    pub(crate) cache: tokio::sync::Mutex<SyncCache>,
    pub(crate) stale: std::sync::atomic::AtomicBool,
    pub(super) verified: std::sync::Mutex<Vec<CollectionHead>>,
    /// Heads the newest generation started from, which the store must have reached.
    pub(super) expected: std::sync::Mutex<BTreeMap<String, i64>>,
}

#[derive(Debug, Clone)]
pub(super) struct Head {
    pub(super) head: i64,
    pub(super) count: i64,
    pub(super) digest: Vec<u8>,
}

impl Head {
    pub(super) fn encode(&self) -> Vec<u8> {
        LpWriter::new()
            .int(self.head)
            .int(self.count)
            .lp(&self.digest)
            .finish()
    }

    pub(super) fn decode(value: &[u8]) -> Result<Self> {
        let malformed = || Error::integrity("malformed collection head");
        let mut r = LpReader::new(value);
        let head = Head {
            head: r.int().map_err(|_| malformed())?,
            count: r.int().map_err(|_| malformed())?,
            digest: r.lp().map_err(|_| malformed())?.to_vec(),
        };
        if r.has_remaining() || head.digest.len() != 32 || head.count < 0 {
            return Err(malformed());
        }
        Ok(head)
    }
}

pub(crate) fn digest_of<'a>(
    digest_key: &[u8],
    members: impl Iterator<Item = &'a Cached>,
) -> Vec<u8> {
    members
        .fold([0; 32], |digest, c| {
            let term = digest_term(digest_key, &c.record.record_id, c.record.revision);
            digest_add(&digest, &term)
        })
        .to_vec()
}

pub(super) fn new_record_id() -> Vec<u8> {
    crate::crypto::random_bytes(RECORD_ID_LENGTH)
}
