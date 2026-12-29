//! The cache of recently resolved account states.

use crate::locks::Lock;
use crate::objects::{AccountState, PeerAddress};
use crate::protocol::now_ms;
use std::collections::HashMap;
use std::sync::Mutex;

/// A cached account state.
#[derive(Debug, Clone)]
pub struct PeerCacheEntry {
    /// The account's resolved state.
    pub state: AccountState,
    /// When it was resolved.
    pub resolved: i64,
    /// Whether the log stopped extending what was seen before.
    pub key_changed: bool,
    /// Whether another account (another account id) holds the address than the one seen before.
    pub replaced: bool,
}

/// Recently resolved account states, least recently used evicted.
#[derive(Debug)]
pub struct PeerCache {
    pub(super) capacity: usize,
    pub(super) ttl: i64,
    pub(super) entries: Mutex<CacheEntries>,
}

/// The entries of a [`PeerCache`], each with the tick it was last used at.
#[derive(Debug, Default)]
pub(super) struct CacheEntries {
    pub(super) map: HashMap<PeerAddress, (PeerCacheEntry, u64)>,
    pub(super) clock: u64,
}

impl PeerCache {
    /// A cache of `capacity` entries (at least 16), fresh for `ttl` ms.
    #[must_use]
    pub fn new(capacity: usize, ttl: i64) -> Self {
        Self {
            capacity: capacity.max(16),
            ttl: ttl.max(0),
            entries: Mutex::default(),
        }
    }

    fn touch(&self, address: &PeerAddress) -> Option<PeerCacheEntry> {
        let mut guard = self.entries.locked();
        let CacheEntries { map, clock } = &mut *guard;
        *clock += 1;
        let tick = *clock;
        map.get_mut(address).map(|(e, used)| {
            *used = tick;
            e.clone()
        })
    }

    /// An account's entry, `None` when it is missing or older than the cache's lifetime.
    pub fn fresh(&self, address: &PeerAddress) -> Option<PeerCacheEntry> {
        self.touch(address)
            .filter(|e| now_ms() - e.resolved < self.ttl)
    }

    /// An account's entry, however old.
    pub fn get(&self, address: &PeerAddress) -> Option<PeerCacheEntry> {
        self.touch(address)
    }

    /// Records a resolved state, noting when it no longer extends the one seen before.
    pub fn observe(&self, state: AccountState) -> PeerCacheEntry {
        let mut guard = self.entries.locked();
        let CacheEntries { map, clock } = &mut *guard;
        *clock += 1;
        let previous = map.get(state.address()).map(|(p, _)| p);
        // another account id is another account, never a key change of the one cached
        let replaced = previous.is_some_and(|p| {
            p.replaced
                || p.state.account_id().is_some()
                    && state.account_id().is_some()
                    && p.state.account_id() != state.account_id()
        });
        let changed = !replaced
            && previous.is_some_and(|p| {
                p.key_changed || !state.extends_head(p.state.seq(), p.state.hash())
            });
        let entry = PeerCacheEntry {
            state,
            resolved: now_ms(),
            key_changed: changed,
            replaced,
        };
        map.insert(entry.state.address().clone(), (entry.clone(), *clock));
        if map.len() > self.capacity
            && let Some(oldest) = map
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        }
        entry
    }

    /// Forgets an account.
    pub fn forget(&self, address: &PeerAddress) {
        self.entries.locked().map.remove(address);
    }

    /// Entries, most recently used first.
    pub fn entries(&self) -> Vec<PeerCacheEntry> {
        let guard = self.entries.locked();
        let mut list: Vec<_> = guard.map.values().cloned().collect();
        list.sort_by_key(|(_, used)| std::cmp::Reverse(*used));
        list.into_iter().map(|(e, _)| e).collect()
    }

    /// How many accounts are cached.
    pub fn len(&self) -> usize {
        self.entries.locked().map.len()
    }

    /// Whether no account is cached.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{KexKeyPair, SigningKeyPair};
    use crate::objects::AccountLogEntry;

    fn genesis(address: &PeerAddress) -> AccountState {
        let mut state = AccountState::empty(address.clone());
        state
            .apply(&AccountLogEntry::genesis(
                address,
                &SigningKeyPair::generate(),
                KexKeyPair::generate().public_key().clone(),
            ))
            .unwrap();
        state
    }

    #[test]
    fn another_account_is_not_a_key_change() {
        let address = PeerAddress::parse("alice@example.com").unwrap();
        let cache = PeerCache::new(16, 60_000);
        let first = genesis(&address);
        assert!(first.genesis_time() > 0);
        let seen = cache.observe(first);
        assert!(!seen.replaced && !seen.key_changed);
        // a deleted account's address registered again: another genesis, so another account id
        let entry = cache.observe(genesis(&address));
        assert!(entry.replaced);
        assert!(!entry.key_changed);
        // it stays flagged, so the next sighting does not pass it off as the account cached first
        assert!(cache.observe(entry.state).replaced);
    }
}
