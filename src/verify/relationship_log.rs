//! A replayed relationship list (block list or grant revocations) of one account.

use crate::crypto::hmac;
use crate::encoding::Bytes;
use crate::error::{Error, Result};
use crate::objects::{
    AccountSession, AccountState, PeerAddress, RelationshipEntry, RelationshipEntryType,
    RelationshipHead, Signed,
};
use std::collections::BTreeSet;
use uuid::Uuid;

/// A verified relationship list.
#[derive(Debug, Clone)]
pub struct RelationshipLog {
    address: PeerAddress,
    block_list: bool,
    hashes: Vec<[u8; 32]>,
    current: BTreeSet<String>,
    base: i64,
    time: i64,
}

fn key_of(entry: &RelationshipEntry) -> String {
    if entry.kind.is_block_list() {
        hex::encode(entry.tag.as_deref().map_or(&[][..], |t| t.as_slice()))
    } else {
        entry.grant_uuid.map(|u| u.to_string()).unwrap_or_default()
    }
}

impl RelationshipLog {
    fn new(address: PeerAddress, block_list: bool, base: i64) -> Self {
        Self {
            address,
            block_list,
            hashes: vec![],
            current: BTreeSet::new(),
            base,
            time: 0,
        }
    }

    fn name(&self) -> &'static str {
        if self.block_list {
            "block list"
        } else {
            "revocation list"
        }
    }

    /// An empty block list.
    #[must_use]
    pub fn blocks(address: PeerAddress) -> Self {
        Self::new(address, true, 0)
    }

    /// An empty revocation list.
    #[must_use]
    pub fn revocations(address: PeerAddress) -> Self {
        Self::new(address, false, 0)
    }

    /// Resumes a list at a pinned head, from the entry at that head.
    ///
    /// # Errors
    ///
    /// Fails with a verification error when the entry is not the one at the pinned head.
    pub fn resume(
        address: PeerAddress,
        block_list: bool,
        state: &AccountState,
        pin: &RelationshipHead,
        entry: Option<&RelationshipEntry>,
    ) -> Result<Self> {
        let list = if block_list {
            "block list"
        } else {
            "revocation list"
        };
        let entry = entry
            .filter(|e| {
                pin.seq >= 0 && e.seq == pin.seq && e.hash().as_slice() == pin.hash.as_slice()
            })
            .ok_or_else(|| {
                Error::integrity(format!(
                    "the {list} of {address} does not reach the head seen before"
                ))
            })?;
        if !entry.is_well_formed()
            || entry.address != address
            || entry.kind.is_block_list() != block_list
        {
            return Err(Error::integrity(format!(
                "the {list} of {address} is broken at entry {}",
                pin.seq
            )));
        }
        let mut log = Self::new(address, block_list, pin.seq);
        log.require_signed(state, entry)?;
        if entry.kind == RelationshipEntryType::Unblock {
            log.current.remove(&key_of(entry));
        } else {
            log.current.insert(key_of(entry));
        }
        log.hashes.push(entry.hash());
        log.time = entry.time;
        Ok(log)
    }

    /// Whether the list starts past entry 0.
    #[must_use]
    pub fn is_partial(&self) -> bool {
        self.base > 0
    }

    /// The tag a blocked address is listed under: `HMAC(salt, lower(address))`.
    #[must_use]
    pub fn tag(salt: &[u8], blocked: &PeerAddress) -> [u8; 32] {
        hmac(salt, blocked.to_string().to_lowercase().as_bytes())
    }

    /// Applies entries in order.
    ///
    /// # Errors
    ///
    /// Fails at the first entry [`Self::apply`] refuses; the entries before it stay applied.
    pub fn apply_all(&mut self, state: &AccountState, entries: &[RelationshipEntry]) -> Result<()> {
        entries.iter().try_for_each(|e| self.apply(state, e))
    }

    /// Applies one entry.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::require_follows`] does.
    pub fn apply(&mut self, state: &AccountState, entry: &RelationshipEntry) -> Result<()> {
        self.require_follows(state, entry)?;
        let key = key_of(entry);
        match entry.kind {
            RelationshipEntryType::Block | RelationshipEntryType::Revoke => {
                self.current.insert(key);
            }
            RelationshipEntryType::Unblock => {
                self.current.remove(&key);
            }
        }
        self.hashes.push(entry.hash());
        self.time = entry.time;
        Ok(())
    }

    /// Fails unless the entry is the next one, signed by a session allowed to sign it.
    ///
    /// # Errors
    ///
    /// Fails with a verification error when the entry is malformed, of another account or list, not the next in
    /// sequence, not chained to the previous one, or not signed by a session allowed to.
    pub fn require_follows(&self, state: &AccountState, entry: &RelationshipEntry) -> Result<()> {
        let prev: &[u8] = self.hashes.last().map_or(&[], |h| h.as_slice());
        if !entry.is_well_formed()
            || entry.address != self.address
            || entry.kind.is_block_list() != self.block_list
            || entry.seq != self.base + self.hashes.len() as i64
            || entry.prev.as_slice() != prev
            || entry.time < self.time
        {
            return Err(Error::integrity(format!(
                "the {} of {} is broken at entry {}",
                self.name(),
                self.address,
                self.base + self.hashes.len() as i64
            )));
        }
        self.require_signed(state, entry)?;
        if entry.kind == RelationshipEntryType::Revoke && self.current.contains(&key_of(entry)) {
            return Err(Error::integrity("a grant is revoked once"));
        }
        Ok(())
    }

    fn require_signed(&self, state: &AccountState, entry: &RelationshipEntry) -> Result<()> {
        let session = (state.origin() == &self.address)
            .then(|| state.session(&entry.signer))
            .flatten();
        let signed = session
            .is_some_and(|s| s.added <= entry.time && Self::is_within_revocation(s, entry))
            && entry.verify_signature();
        if !signed {
            return Err(Error::integrity(format!(
                "entry {} of the {} of {} is not signed by one of its sessions",
                entry.seq,
                self.name(),
                self.address
            )));
        }
        // each revocation fixed the list as it stood then: a list that differs at that position was rewritten
        for revoked in state.sessions() {
            let head = if self.block_list {
                &revoked.blocks_head
            } else {
                &revoked.revocations_head
            };
            if let Some(h) = head
                && h.seq == entry.seq
                && h.hash.as_slice() != entry.hash().as_slice()
            {
                return Err(Error::integrity(format!(
                    "the {} of {} differs at entry {} from the one a session revocation named",
                    self.name(),
                    self.address,
                    entry.seq
                )));
            }
        }
        Ok(())
    }

    /// Whether a (possibly revoked) session could still sign the entry.
    #[must_use]
    pub fn is_within_revocation(session: &AccountSession, entry: &RelationshipEntry) -> bool {
        if session.is_active() {
            return true;
        }
        let head = if entry.kind.is_block_list() {
            &session.blocks_head
        } else {
            &session.revocations_head
        };
        head.as_ref().is_some_and(|h| entry.seq <= h.seq)
    }

    /// Fails unless the list holds `pin`.
    ///
    /// # Errors
    ///
    /// Fails with a verification error when the list does not hold the pinned entry at its position.
    pub fn require_extends(&self, pin: Option<&RelationshipHead>) -> Result<()> {
        let Some(pin) = pin else { return Ok(()) };
        let index = pin.seq - self.base;
        if index < 0
            || index >= self.hashes.len() as i64
            || self.hashes[index as usize].as_slice() != pin.hash.as_slice()
        {
            return Err(Error::integrity(format!(
                "the {} of {} does not reach the head seen before",
                self.name(),
                self.address
            )));
        }
        Ok(())
    }

    /// The head of the replayed log, `None` while it is empty.
    #[must_use]
    pub fn head(&self) -> Option<RelationshipHead> {
        self.hashes.last().map(|h| RelationshipHead {
            seq: self.seq(),
            hash: Bytes(h.to_vec()),
            time: self.time,
        })
    }

    /// Seq of the last entry (base - 1 when empty).
    #[must_use]
    pub fn seq(&self) -> i64 {
        self.base + self.hashes.len() as i64 - 1
    }

    /// Whether a tag is blocked.
    #[must_use]
    pub fn is_blocked(&self, tag: &[u8]) -> bool {
        self.block_list && self.current.contains(&hex::encode(tag))
    }

    /// Whether a grant is revoked.
    #[must_use]
    pub fn is_revoked(&self, grant_uuid: &Uuid) -> bool {
        !self.block_list && self.current.contains(&grant_uuid.to_string())
    }

    /// The account whose log this is.
    #[must_use]
    pub fn address(&self) -> &PeerAddress {
        &self.address
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{KexKeyPair, SigningKeyPair};
    use crate::objects::{AccountLogEntry, AccountLogEntryType};

    #[test]
    fn replays_and_refuses_forgeries() {
        let address = PeerAddress::parse("alice@example.com").unwrap();
        let account = SigningKeyPair::generate();
        let session = SigningKeyPair::generate();
        let mut state = AccountState::empty(address.clone());
        state
            .apply(&AccountLogEntry::genesis(
                &address,
                &account,
                KexKeyPair::generate().public_key().clone(),
            ))
            .unwrap();
        let recovery = AccountLogEntry::create(
            Some(&state),
            &address,
            AccountLogEntryType::RecoveryKeySet,
            SigningKeyPair::generate().public_key().clone(),
            None,
            vec![],
            None,
            None,
            &account,
        );
        state.apply(&recovery).unwrap();
        let add = AccountLogEntry::create(
            Some(&state),
            &address,
            AccountLogEntryType::SessionAdd,
            session.public_key().clone(),
            Some(KexKeyPair::generate().public_key().clone()),
            vec![],
            None,
            None,
            &account,
        );
        state.apply(&add).unwrap();
        let bob = PeerAddress::parse("bob@example.com").unwrap();
        let tag = RelationshipLog::tag(&[3; 32], &bob);
        let mut log = RelationshipLog::blocks(address.clone());
        let block = RelationshipEntry::create(
            &address,
            None,
            RelationshipEntryType::Block,
            Some(tag.to_vec()),
            None,
            &session,
        );
        log.apply(&state, &block).unwrap();
        assert!(log.is_blocked(&tag));
        let unblock = RelationshipEntry::create(
            &address,
            log.head().as_ref(),
            RelationshipEntryType::Unblock,
            Some(tag.to_vec()),
            None,
            &session,
        );
        log.apply(&state, &unblock).unwrap();
        assert!(!log.is_blocked(&tag));
        log.require_extends(Some(&block.head())).unwrap();
        // a key that is no session of the account
        let forged = RelationshipEntry::create(
            &address,
            log.head().as_ref(),
            RelationshipEntryType::Block,
            Some(tag.to_vec()),
            None,
            &SigningKeyPair::generate(),
        );
        assert!(log.clone().apply(&state, &forged).is_err());
        let resumed =
            RelationshipLog::resume(address, true, &state, &unblock.head(), Some(&unblock))
                .unwrap();
        assert_eq!(resumed.seq(), 1);
    }
}
