//! Archive records: one keyed, timestamped object each.

use super::blobs::BlobReference;
use super::{malformed, map, number};
use crate::encoding::{Encoding, Value, map_get};
use crate::error::{Error, Result};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// One record of an archive: a keyed, typed, timed object (the newest record of a key wins), with blobs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveRecord {
    /// The key the record is kept under; the newest record of a key wins.
    pub key: String,
    /// Sequence number (given on append).
    pub seq: i64,
    /// What the object is, as its readers name it.
    pub kind: String,
    /// When it happened, in milliseconds since the Unix epoch.
    pub time: i64,
    /// Whether it deletes its key.
    pub deleted: bool,
    /// The msgpack-encoded object.
    pub object: Vec<u8>,
    /// The blobs stored with the record.
    pub blobs: Vec<BlobReference>,
}

impl ArchiveRecord {
    /// A record of an object.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::new`] does, or when the object does not encode.
    pub fn of<T: Serialize>(key: &str, kind: &str, time: i64, object: &T) -> Result<Self> {
        Self::new(
            key,
            kind,
            time,
            false,
            crate::encoding::encode_typed(Encoding::Msgpack, object)?,
        )
    }

    /// A record deleting a key.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::new`] does.
    pub fn deletion(key: &str, kind: &str, time: i64) -> Result<Self> {
        Self::new(key, kind, time, true, vec![])
    }

    /// A record of encoded bytes.
    ///
    /// # Errors
    ///
    /// Fails when the key is empty or longer than 1024 UTF-16 units.
    pub fn new(key: &str, kind: &str, time: i64, deleted: bool, object: Vec<u8>) -> Result<Self> {
        if key.is_empty() || key.encode_utf16().count() > 1024 {
            return Err(Error::invalid(
                "An archive record has a key of at most 1024 characters",
            ));
        }
        Ok(Self {
            key: key.into(),
            seq: 0,
            kind: kind.into(),
            time,
            deleted,
            object,
            blobs: vec![],
        })
    }

    /// The object (`None` for a deletion).
    ///
    /// # Errors
    ///
    /// Fails when the stored object does not have the shape of `T`.
    pub fn object<T: DeserializeOwned>(&self) -> Result<Option<T>> {
        if self.deleted {
            return Ok(None);
        }
        crate::encoding::decode_typed(Encoding::Msgpack, &self.object).map(Some)
    }

    pub(super) fn encode(&self) -> Value {
        let mut entries = vec![
            ("k", self.key.as_str().into()),
            ("s", Value::from(self.seq)),
            ("y", self.kind.as_str().into()),
            ("t", Value::from(self.time)),
        ];
        if self.deleted {
            entries.push(("d", Value::Boolean(true)));
        }
        entries.push(("o", Value::Binary(self.object.clone())));
        if !self.blobs.is_empty() {
            let blobs = self
                .blobs
                .iter()
                .map(|b| {
                    map(vec![
                        ("n", b.name.as_str().into()),
                        ("c", b.content_type.as_deref().unwrap_or("").into()),
                        ("z", Value::from(b.size as i64)),
                        ("p", Value::from(i64::from(b.part))),
                        ("f", Value::from(b.offset as i64)),
                    ])
                })
                .collect();
            entries.push(("b", Value::Array(blobs)));
        }
        map(entries)
    }

    pub(super) fn decode(value: &Value) -> Result<Self> {
        let mut blobs = Vec::new();
        if let Some(Value::Array(list)) = map_get(value, "b") {
            for blob in list {
                blobs.push(BlobReference {
                    name: map_get(blob, "n")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    content_type: map_get(blob, "c")
                        .and_then(Value::as_str)
                        .filter(|c| !c.is_empty())
                        .map(str::to_owned),
                    size: number(map_get(blob, "z"))? as u64,
                    part: number(map_get(blob, "p"))? as u32,
                    offset: number(map_get(blob, "f"))? as u64,
                });
            }
        }
        Ok(Self {
            key: map_get(value, "k")
                .and_then(Value::as_str)
                .ok_or_else(|| malformed("record"))?
                .to_owned(),
            seq: number(map_get(value, "s"))?,
            kind: map_get(value, "y")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            time: number(map_get(value, "t"))?,
            deleted: map_get(value, "d").and_then(Value::as_bool) == Some(true),
            object: map_get(value, "o")
                .and_then(Value::as_slice)
                .map(<[u8]>::to_vec)
                .unwrap_or_default(),
            blobs,
        })
    }
}
