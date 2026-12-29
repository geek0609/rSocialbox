//! An account's state, replayed from its log, and the forks a replay can find.

use super::log::{AccountLogEntry, AccountLogEntryType, AccountLogHead};
use super::pins::AccountPins;
use super::sessions::{AccountSession, SessionStatus};
use crate::crypto::TypedKey;
use crate::encoding::{Bytes, LpWriter};
use crate::error::{Error, Result, VerificationReason};
use crate::objects::{PeerAddress, Signed};
use crate::protocol::{constant, label, now_ms};
use std::collections::HashMap;

/// A root secret generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Generation {
    /// The generation number, starting at 1.
    pub number: i64,
    /// The generation's encryption key.
    pub encryption_key: TypedKey,
    /// What its root secret answers to.
    pub root_check: Bytes,
    /// Signing keys of the included sessions.
    pub members: Vec<TypedKey>,
    /// The key that started the generation: the account key or a session key.
    pub signer: TypedKey,
    /// When it happened, in milliseconds since the Unix epoch.
    pub time: i64,
    /// The generation whose root secret this one's link seals: the one before it, or an older one the account key chose
    /// to step over generations that do not open (those are void).
    pub chain_from: i64,
}

impl Generation {
    /// Whether a session is included.
    #[must_use]
    pub fn includes(&self, key: &TypedKey) -> bool {
        self.members.contains(key)
    }
}

/// The state replayed from an account log.
#[derive(Debug, Clone)]
pub struct AccountState {
    address: PeerAddress,
    addresses: Vec<(PeerAddress, i64)>,
    account_key: Option<TypedKey>,
    account_kex_key: Option<TypedKey>,
    recovery_key: Option<TypedKey>,
    sessions: Vec<AccountSession>,
    index: HashMap<TypedKey, usize>,
    generations: Vec<Generation>,
    pub(super) marks: Vec<Mark>,
    time: i64,
}

/// What a verifier keeps of each entry, which deciding an override needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mark {
    /// The entry's hash.
    pub hash: [u8; 32],
    /// When it happened, in milliseconds since the Unix epoch.
    pub time: i64,
    /// What the entry did.
    pub kind: AccountLogEntryType,
    /// The recovery key, when it signed the entry.
    pub recovery_key: Option<TypedKey>,
}

impl Mark {
    /// Whether the recovery key signed it.
    #[must_use]
    pub fn recovery(&self) -> bool {
        self.recovery_key.is_some()
    }
}

/// How a newly fetched log relates to the one a verifier held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fork {
    /// The same log, only grown.
    Extends,
    /// The recovery key replaced entries it did not sign.
    Recovered,
    /// Any other fork: the account is shown compromised.
    Equivocation,
}

pub(super) fn log_invalid(message: &str) -> Error {
    Error::verification(VerificationReason::LogInvalid, message)
}

impl AccountState {
    /// The state of an empty log.
    #[must_use]
    pub fn empty(address: PeerAddress) -> Self {
        Self {
            address,
            addresses: vec![],
            account_key: None,
            account_kex_key: None,
            recovery_key: None,
            sessions: vec![],
            index: HashMap::new(),
            generations: vec![],
            marks: vec![],
            time: 0,
        }
    }

    /// Replays a whole log.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::apply_all`] does.
    pub fn replay(address: PeerAddress, entries: &[AccountLogEntry]) -> Result<Self> {
        let mut state = Self::empty(address);
        state.apply_all(entries)?;
        Ok(state)
    }

    /// Applies entries in order.
    ///
    /// # Errors
    ///
    /// Fails at the first entry [`Self::apply`] refuses; the entries before it stay applied.
    pub fn apply_all(&mut self, entries: &[AccountLogEntry]) -> Result<()> {
        entries.iter().try_for_each(|e| self.apply(e))
    }

    /// Returns a copy with entries applied.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::apply_all`] does.
    pub fn with(&self, entries: &[AccountLogEntry]) -> Result<Self> {
        let mut next = self.clone();
        next.apply_all(entries)?;
        Ok(next)
    }

    /// Whether a generation still counts, which it does unless a newer generation's chain steps over it. Nothing seals
    /// under a void generation again, and its secret is never unwound.
    #[must_use]
    pub fn is_live(&self, number: i64) -> bool {
        let mut current = self.generations.len() as i64;
        while current > number {
            current = self.generations[(current - 1) as usize].chain_from;
        }
        current == number && number >= 1
    }

    /// Applies one entry, verifying it extends the log and is signed by an allowed key.
    ///
    /// # Errors
    ///
    /// Fails with a verification error when the entry is malformed, does not extend the log, or is not signed by a key
    /// allowed to sign it.
    pub fn apply(&mut self, entry: &AccountLogEntry) -> Result<()> {
        use AccountLogEntryType::*;
        let prev: &[u8] = self.marks.last().map_or(&[], |m| m.hash.as_slice());
        let moving = entry.kind == Move;
        if !entry.is_well_formed()
            || (!self.is_empty() && !moving && entry.address != self.address)
            || (moving && entry.address.domain() == self.address.domain())
            || entry.seq != self.marks.len() as i64
            || entry.seq >= constant::ACCOUNT_LOG_MAX_ENTRIES
            || entry.prev.as_slice() != prev
            || entry.time < self.time
            || entry.time > now_ms() + constant::MAX_CLOCK_SKEW_MS
        {
            return Err(log_invalid(
                "the entry is malformed or does not follow the log",
            ));
        }
        if entry.seq == 1 && entry.kind != RecoveryKeySet && !self.origin().is_bot() {
            return Err(log_invalid(
                "the second entry of an account log sets the recovery key",
            ));
        }
        if !self.is_allowed_signer(entry) || !entry.verify_signature() {
            return Err(log_invalid(
                "the entry is not signed by a key allowed to sign it",
            ));
        }
        let recovery_key = self.recovery_key.clone().filter(|key| key == &entry.signer);
        if let Move | RecoveryKeySet = entry.kind {
            if moving && self.addresses.iter().any(|(a, _)| a == &entry.address) {
                return Err(log_invalid("the account held that address before"));
            }
            if let Some(key) = entry.key.as_ref().filter(|_| !moving)
                && (self.account_key.as_ref() == Some(key) || self.index.contains_key(key))
            {
                return Err(log_invalid(
                    "the recovery key is never the account key or a session key",
                ));
            }
            if moving {
                self.address = entry.address.clone();
                self.addresses.push((entry.address.clone(), entry.seq));
            } else {
                self.recovery_key = entry.key.clone();
            }
            self.marks.push(Mark {
                hash: entry.hash(),
                time: entry.time,
                kind: entry.kind,
                recovery_key,
            });
            self.time = entry.time;
            return Ok(());
        }
        let Some(key) = entry.key.clone() else {
            return Err(log_invalid("the entry has no key"));
        };
        match entry.kind {
            Genesis => {
                self.address = entry.address.clone();
                self.addresses = vec![(entry.address.clone(), 0)];
                self.account_key = Some(key.clone());
                self.account_kex_key = entry.kex_key.clone();
            }
            SessionAdd => {
                if self.index.contains_key(&key)
                    || self.account_key.as_ref() == Some(&key)
                    || self.recovery_key.as_ref() == Some(&key)
                {
                    return Err(log_invalid("the key is in use already"));
                }
                self.index.insert(key.clone(), self.sessions.len());
                self.sessions.push(AccountSession {
                    signing_key: key.clone(),
                    kex_key: entry.kex_key.clone(),
                    added: entry.time,
                    revoked: 0,
                    status: SessionStatus::Active,
                    blocks_head: None,
                    revocations_head: None,
                    compromised: false,
                    space_heads: vec![],
                });
            }
            SessionRevoke => {
                let session = self
                    .index
                    .get(&key)
                    .map(|i| &mut self.sessions[*i])
                    .filter(|s| s.is_active());
                let Some(session) = session else {
                    return Err(log_invalid("only added sessions can be revoked, once"));
                };
                session.status = SessionStatus::Revoked;
                session.revoked = entry.time;
                session.blocks_head = entry.blocks_head.clone();
                session.revocations_head = entry.revocations_head.clone();
                session.compromised = entry.compromised;
                session.space_heads = entry.space_heads.clone();
            }
            RecoveryKeySet | Move => {}
            Generation => {
                if entry
                    .members
                    .iter()
                    .any(|m| !self.session(m).is_some_and(|s| s.is_active()))
                {
                    return Err(log_invalid("a generation can only include active sessions"));
                }
                if self.generations.iter().any(|g| g.encryption_key == key) {
                    return Err(log_invalid("every generation has a new encryption key"));
                }
                let number = self.generations.len() as i64 + 1;
                let chain_from = if entry.chain_from == 0 {
                    number - 1
                } else {
                    entry.chain_from
                };
                if chain_from != number - 1
                    && (self.account_key.as_ref() != Some(&entry.signer)
                        || chain_from < 1
                        || chain_from >= number - 1
                        || !self.is_live(chain_from))
                {
                    return Err(log_invalid(
                        "only the account key chains a generation from an older live one",
                    ));
                }
                self.generations.push(crate::objects::account::Generation {
                    number,
                    chain_from,
                    encryption_key: key.clone(),
                    root_check: entry.root_check.clone(),
                    members: entry.members.clone(),
                    signer: entry.signer.clone(),
                    time: entry.time,
                });
            }
            AccountKeyRotate => {
                if self.account_key.as_ref() == Some(&key)
                    || self.recovery_key.as_ref() == Some(&key)
                    || self.index.contains_key(&key)
                {
                    return Err(log_invalid("the new account key must be a new key"));
                }
                self.account_key = Some(key.clone());
                self.account_kex_key = entry.kex_key.clone();
            }
        }
        self.marks.push(Mark {
            hash: entry.hash(),
            time: entry.time,
            kind: entry.kind,
            recovery_key,
        });
        self.time = entry.time;
        Ok(())
    }

    fn is_allowed_signer(&self, entry: &AccountLogEntry) -> bool {
        if self.is_empty() {
            return entry.kind == AccountLogEntryType::Genesis;
        }
        if self.account_key.as_ref() == Some(&entry.signer) {
            return true;
        }
        if self.recovery_key.as_ref() == Some(&entry.signer) {
            return matches!(
                entry.kind,
                AccountLogEntryType::AccountKeyRotate
                    | AccountLogEntryType::RecoveryKeySet
                    | AccountLogEntryType::Move
            );
        }
        entry.kind == AccountLogEntryType::Generation
            && entry.seq < constant::ACCOUNT_LOG_MAX_ENTRIES - constant::ACCOUNT_LOG_RESERVED
            && self.session(&entry.signer).is_some_and(|s| s.is_active())
    }

    /// Whether the log holds `hash` at `seq` (a pinned head).
    #[must_use]
    pub fn extends_head(&self, seq: i64, hash: &[u8]) -> bool {
        seq >= 0 && (seq as usize) < self.marks.len() && self.marks[seq as usize].hash == hash
    }

    /// Decides between the log `held` and this newly fetched one by the override rule.
    #[must_use]
    pub fn resolve_against(&self, held: &AccountState) -> Fork {
        if held.is_empty() || self.extends_head(held.seq(), held.hash()) {
            return Fork::Extends;
        }
        let n = held
            .marks
            .iter()
            .zip(&self.marks)
            .take_while(|(a, b)| a.hash == b.hash)
            .count();
        if n == 0 || n >= self.marks.len() || n >= held.marks.len() {
            return Fork::Equivocation;
        }
        let (replaced, replacing) = (&held.marks[n], &self.marks[n]);
        if replacing.recovery() && !replaced.recovery() {
            Fork::Recovered
        } else {
            Fork::Equivocation
        }
    }

    /// The account's identity, which never changes: `H(label("SB account-id") || lp(hash(genesis)))`.
    #[must_use]
    pub fn account_id(&self) -> Option<[u8; 32]> {
        self.marks.first().map(|m| account_id(&m.hash))
    }

    /// When the account was created: its genesis entry's time (ms), 0 for an empty log. Anything given to its address
    /// before then was given to another account and does not apply to this one.
    #[must_use]
    pub fn genesis_time(&self) -> i64 {
        self.marks.first().map_or(0, |m| m.time)
    }

    /// The address the account was created with, which every key derived from its identity binds.
    #[must_use]
    pub fn origin(&self) -> &PeerAddress {
        self.addresses.first().map_or(&self.address, |(a, _)| a)
    }

    /// Every address the account held, oldest first, with the first seq it held each at.
    #[must_use]
    pub fn addresses(&self) -> &[(PeerAddress, i64)] {
        &self.addresses
    }

    /// Whether the account held `address` at some point.
    #[must_use]
    pub fn is_known_address(&self, address: &PeerAddress) -> bool {
        self.addresses.iter().any(|(a, _)| a == address)
    }

    /// Whether the account moved away from its origin.
    #[must_use]
    pub fn has_moved(&self) -> bool {
        self.addresses.len() > 1
    }

    /// The recovery key.
    #[must_use]
    pub fn recovery_key(&self) -> Option<&TypedKey> {
        self.recovery_key.as_ref()
    }

    /// What a verifier keeps of every entry.
    #[must_use]
    pub fn marks(&self) -> &[Mark] {
        &self.marks
    }

    /// Whether the log is the one pinned, or a branch the recovery key made that a verifier with these pins takes.
    /// `receipts` fetches the proofs that the branch was listed in time; `trusted` says whether a transparency head is
    /// one the verifier trusts.
    pub fn is_accepted(
        &self,
        pins: &AccountPins,
        now: i64,
        receipts: impl FnOnce() -> Vec<super::TransparencyProof>,
        trusted: impl Fn(&super::TransparencyHead) -> bool,
    ) -> bool {
        let Some(at) = self.override_start(pins) else {
            return false;
        };
        let Some(latest) = self.receipt_deadline(pins, at, now) else {
            return true;
        };
        receipts().iter().any(|receipt| {
            crate::crypto::transparency::verify_receipt(receipt, self, at, latest)
                && trusted(&receipt.head)
        })
    }

    /// The seq at which the recovery key's branch leaves the pinned log, 0 when the log extends the pins, or `None`
    /// when the log is a fork the recovery key did not make.
    #[must_use]
    pub fn override_start(&self, pins: &AccountPins) -> Option<i64> {
        let pinned = pins.last();
        if self.extends_head(pinned.seq, &pinned.hash) {
            return Some(0);
        }
        let shared = pins
            .heads
            .iter()
            .rev()
            .find(|h| self.extends_head(h.seq, &h.hash))
            .map_or(0, |h| h.seq);
        (shared + 1..=pinned.seq.min(self.seq())).find(|seq| self.marks[*seq as usize].recovery())
    }

    /// When a branch from `start` needs a receipt at a verifier with these pins: the latest time the receipt may
    /// carry. `None` when it needs none.
    #[must_use]
    pub fn receipt_deadline(&self, pins: &AccountPins, start: i64, now: i64) -> Option<i64> {
        let settled = pins.settled(now)?;
        let moved_by_pinned_key = || {
            self.marks[start as usize..].iter().any(|m| {
                m.kind == AccountLogEntryType::Move
                    && m.recovery_key.is_some()
                    && m.recovery_key.as_ref().map(AccountPins::hash_of) == pins.recovery_key
            })
        };
        if start == 0 || self.extends_head(settled.seq, &settled.hash) || moved_by_pinned_key() {
            return None;
        }
        Some(settled.since + constant::OVERRIDE_WINDOW_MS)
    }

    /// The address the account held at a seq.
    #[must_use]
    pub fn address_at(&self, seq: i64) -> Option<&PeerAddress> {
        self.addresses
            .iter()
            .rev()
            .find(|(_, from)| *from <= seq && seq <= self.seq())
            .map(|(address, _)| address)
    }

    /// When a generation was replaced: `i64::MAX` for the current one, 0 for one the log does not hold.
    #[must_use]
    pub fn replaced(&self, number: i64) -> i64 {
        if number < 1 || number > self.generations.len() as i64 {
            return 0;
        }
        self.generations
            .get(number as usize)
            .map_or(i64::MAX, |next| next.time)
    }

    /// The account's safety code, which two people compare to know they mean the same account.
    #[must_use]
    pub fn safety_code(&self) -> Option<String> {
        let id = crate::crypto::totp::base32_encode(&self.account_id()?).to_lowercase();
        Some(crate::crypto::safety_code(&format!("sb:{id}")))
    }

    /// A session by signing key.
    #[must_use]
    pub fn session(&self, key: &TypedKey) -> Option<&AccountSession> {
        self.index.get(key).map(|i| &self.sessions[*i])
    }

    /// A session's status.
    #[must_use]
    pub fn session_status(&self, key: &TypedKey) -> SessionStatus {
        self.session(key)
            .map_or(SessionStatus::NotFound, |s| s.status)
    }

    /// Every session, in log order.
    #[must_use]
    pub fn sessions(&self) -> &[AccountSession] {
        &self.sessions
    }

    /// The active sessions.
    pub fn active_sessions(&self) -> impl Iterator<Item = &AccountSession> {
        self.sessions.iter().filter(|s| s.is_active())
    }

    /// The account's current address, the last `move`'s or the origin.
    #[must_use]
    pub fn address(&self) -> &PeerAddress {
        &self.address
    }

    /// The current account key.
    #[must_use]
    pub fn account_key(&self) -> Option<&TypedKey> {
        self.account_key.as_ref()
    }

    /// The current account kex key.
    #[must_use]
    pub fn account_kex_key(&self) -> Option<&TypedKey> {
        self.account_kex_key.as_ref()
    }

    /// Every generation.
    #[must_use]
    pub fn generations(&self) -> &[Generation] {
        &self.generations
    }

    /// The newest generation.
    #[must_use]
    pub fn current_generation(&self) -> Option<&Generation> {
        self.generations.last()
    }

    /// A generation by number.
    #[must_use]
    pub fn generation(&self, number: i64) -> Option<&Generation> {
        (number >= 1)
            .then(|| self.generations.get(number as usize - 1))
            .flatten()
    }

    /// Whether the log is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.marks.is_empty()
    }

    /// Sequence of the last entry (-1 when empty).
    #[must_use]
    pub fn seq(&self) -> i64 {
        self.marks.len() as i64 - 1
    }

    /// Hash of the last entry (empty when empty).
    #[must_use]
    pub fn hash(&self) -> &[u8] {
        self.marks.last().map_or(&[], |m| m.hash.as_slice())
    }

    /// The head.
    #[must_use]
    pub fn head(&self) -> AccountLogHead {
        AccountLogHead {
            seq: self.seq(),
            hash: Bytes(self.hash().to_vec()),
        }
    }

    /// Time of the last entry.
    #[must_use]
    pub fn time(&self) -> i64 {
        self.time
    }
}

/// An account id from the hash of its genesis entry.
#[must_use]
pub fn account_id(genesis_hash: &[u8]) -> [u8; 32] {
    crate::crypto::hash(&LpWriter::label(label::ACCOUNT_ID).lp(genesis_hash).finish())
}
