//! How far a space's log vouches for times and accounts.

use super::SpaceEntry;
use crate::crypto::spaces::space_head;
use crate::objects::{AccountSession, PeerAddress, SpaceAddress};
use crate::protocol::constant as limits;
use std::collections::{HashMap, HashSet};

/// The entries of a space's log that a compromised session signed and its owner still vouches for: those up to a head
/// the revocation names.
#[derive(Debug, Default)]
pub struct SpaceVouchers {
    pub(super) covered: HashMap<(PeerAddress, Vec<u8>), HashSet<[u8; 32]>>,
}

impl SpaceVouchers {
    /// Whether the revocation of `session`, which signed the entry, covers the entry. `log` is the whole log.
    pub fn covers<'e, E: SpaceEntry + 'e>(
        &mut self,
        space: &SpaceAddress,
        entry: &E,
        session: &AccountSession,
        log: impl Iterator<Item = &'e E>,
    ) -> bool {
        if !session.compromised
            || session.space_heads.is_empty()
            || session.added > entry.time().saturating_add(limits::MAX_CLOCK_SKEW_MS)
        {
            return false;
        }
        let Some(signer) = entry.signer() else {
            return false;
        };
        let key = (entry.actor().clone(), signer.raw().to_vec());
        self.covered
            .entry(key)
            .or_insert_with(|| {
                let log: HashMap<[u8; 32], &E> = log.map(|e| (e.hash(), e)).collect();
                let mut vouched = HashSet::new();
                for (hash, entry) in &log {
                    let named = space_head(space, entry.seq(), hash);
                    if !session.space_heads.iter().any(|h| h.as_slice() == named) {
                        continue;
                    }
                    let mut at = *hash;
                    while let Some(entry) = log.get(&at) {
                        if !vouched.insert(at) {
                            break;
                        }
                        let Ok(previous) = entry.prev().try_into() else {
                            break;
                        };
                        at = previous;
                    }
                }
                vouched
            })
            .contains(&entry.hash())
    }
}

/// Per-account order of log entries and records, judging whether a record was written in time.
#[derive(Debug, Default)]
pub struct SpaceTimeline {
    pub(super) marks: Vec<(i64, i64, bool)>,
    pub(super) index: Option<(Vec<i64>, Vec<i64>, Vec<i64>)>,
}

impl SpaceTimeline {
    /// Adds an entry (`entry`) or a record at a modseq and time.
    pub fn add(&mut self, modseq: i64, time: i64, entry: bool) {
        self.marks.push((modseq, time, entry));
        self.index = None;
    }

    /// Whether a record at a modseq and time is timely: no earlier stored entry is newer, no later record older.
    pub fn is_timely(&mut self, modseq: i64, time: i64, now: i64, skew: i64) -> bool {
        if time > now + skew {
            return false;
        }
        let (modseqs, entry_max, later_min) = self.index(skew);
        let before = modseqs.partition_point(|m| *m < modseq) as isize - 1;
        if before >= 0 && entry_max[before as usize] > time + skew {
            return false;
        }
        let after = modseqs.partition_point(|m| *m < modseq + 1);
        after >= modseqs.len() || later_min[after] >= time - skew
    }

    pub(super) fn index(&mut self, skew: i64) -> &(Vec<i64>, Vec<i64>, Vec<i64>) {
        self.index.get_or_insert_with(|| {
            let mut sorted = self.marks.clone();
            sorted.sort_by_key(|m| m.0);
            let n = sorted.len();
            let (mut modseqs, mut entry_max, mut later_min, mut counted) =
                (vec![0; n], vec![0; n], vec![0; n], vec![false; n]);
            let mut max = i64::MIN;
            for (i, &(modseq, time, entry)) in sorted.iter().enumerate() {
                modseqs[i] = modseq;
                counted[i] = entry || max == i64::MIN || max <= time + skew;
                if entry {
                    max = max.max(time);
                }
                entry_max[i] = max;
            }
            let mut min = i64::MAX;
            for i in (0..n).rev() {
                if counted[i] {
                    min = min.min(sorted[i].1);
                }
                later_min[i] = min;
            }
            (modseqs, entry_max, later_min)
        })
    }
}
