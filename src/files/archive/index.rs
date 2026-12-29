//! The index of an archive's blocks: Bloom filters over their keys.

use super::record::ArchiveRecord;
use super::{BLOOM_BITS_PER_KEY, BLOOM_PROBES, Frame, map, number};
use crate::encoding::{Value, map_get};
use crate::error::Result;

pub(super) fn fnv(key: &str) -> u64 {
    key.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

pub(super) fn bloom_bits(key: &str, bits: i32) -> impl Iterator<Item = usize> {
    let h = fnv(key);
    let (a, b) = (h as i32, (h >> 32) as i32);
    (0..BLOOM_PROBES).map(move |i| a.wrapping_add(i.wrapping_mul(b)).rem_euclid(bits) as usize)
}

pub(super) fn bloom(keys: &[&str]) -> Vec<u8> {
    let bits = (keys.len() * BLOOM_BITS_PER_KEY).max(64);
    let mut filter = vec![0u8; bits.div_ceil(8)];
    let total = (filter.len() * 8) as i32;
    for key in keys {
        for bit in bloom_bits(key, total) {
            filter[bit >> 3] |= 1 << (bit & 7);
        }
    }
    filter
}

pub(super) fn bloom_may_contain(filter: &[u8], key: &str) -> bool {
    filter.is_empty()
        || bloom_bits(key, (filter.len() * 8) as i32)
            .all(|bit| filter[bit >> 3] & (1 << (bit & 7)) != 0)
}

/// An indexed block of records.
#[derive(Debug, Clone)]
pub(super) struct Block {
    pub(super) offset: u64,
    pub(super) length: u64,
    pub(super) count: i64,
    pub(super) min_seq: i64,
    pub(super) max_seq: i64,
    pub(super) min_time: i64,
    pub(super) max_time: i64,
    pub(super) min_key: String,
    pub(super) max_key: String,
    pub(super) bloom: Vec<u8>,
    /// The newest time of this and every earlier block.
    pub(super) prefix_max_time: i64,
}

impl Block {
    pub(super) fn of(frame: &Frame, records: &[ArchiveRecord]) -> Self {
        let keys: Vec<&str> = records.iter().map(|r| r.key.as_str()).collect();
        Self {
            offset: frame.offset,
            length: frame.length,
            count: records.len() as i64,
            min_seq: records.iter().map(|r| r.seq).min().unwrap_or(i64::MAX),
            max_seq: records.iter().map(|r| r.seq).max().unwrap_or(i64::MIN),
            min_time: records.iter().map(|r| r.time).min().unwrap_or(i64::MAX),
            max_time: records.iter().map(|r| r.time).max().unwrap_or(i64::MIN),
            min_key: keys.iter().min().map(|k| k.to_string()).unwrap_or_default(),
            max_key: keys.iter().max().map(|k| k.to_string()).unwrap_or_default(),
            bloom: bloom(&keys),
            prefix_max_time: i64::MIN,
        }
    }

    pub(super) fn may_contain(&self, key: &str) -> bool {
        // keys compare as UTF-16 units; the same as bytes for every key Socialbox writes (ASCII)
        key >= self.min_key.as_str()
            && key <= self.max_key.as_str()
            && bloom_may_contain(&self.bloom, key)
    }

    pub(super) fn encode(&self) -> Value {
        map(vec![
            ("o", Value::from(self.offset as i64)),
            ("l", Value::from(self.length as i64)),
            ("c", Value::from(self.count)),
            ("s0", Value::from(self.min_seq)),
            ("s1", Value::from(self.max_seq)),
            ("t0", Value::from(self.min_time)),
            ("t1", Value::from(self.max_time)),
            ("k0", self.min_key.as_str().into()),
            ("k1", self.max_key.as_str().into()),
            ("b", Value::Binary(self.bloom.clone())),
        ])
    }

    pub(super) fn decode(value: &Value) -> Result<Self> {
        let text = |k: &str| {
            map_get(value, k)
                .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_owned))
                .unwrap_or_default()
        };
        Ok(Self {
            offset: number(map_get(value, "o"))? as u64,
            length: number(map_get(value, "l"))? as u64,
            count: number(map_get(value, "c"))?,
            min_seq: number(map_get(value, "s0"))?,
            max_seq: number(map_get(value, "s1"))?,
            min_time: number(map_get(value, "t0"))?,
            max_time: number(map_get(value, "t1"))?,
            min_key: text("k0"),
            max_key: text("k1"),
            bloom: map_get(value, "b")
                .and_then(Value::as_slice)
                .map(<[u8]>::to_vec)
                .unwrap_or_default(),
            prefix_max_time: i64::MIN,
        })
    }
}
