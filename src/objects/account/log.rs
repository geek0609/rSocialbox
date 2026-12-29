//! The account log: its entries, heads and relationship heads.

use super::state::AccountState;
use crate::crypto::{Algorithm, HASH_LENGTH, SigningKeyPair, TypedKey};
use crate::encoding::{Bytes, LpWriter};
use crate::objects::{PeerAddress, Signed};
use crate::protocol::{label, now_ms};
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;

/// Account log entry types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum AccountLogEntryType {
    Genesis,
    SessionAdd,
    SessionRevoke,
    Generation,
    AccountKeyRotate,
    RecoveryKeySet,
    Move,
}

impl AccountLogEntryType {
    fn name(self) -> &'static str {
        match self {
            Self::Genesis => "genesis",
            Self::SessionAdd => "session_add",
            Self::SessionRevoke => "session_revoke",
            Self::Generation => "generation",
            Self::AccountKeyRotate => "account_key_rotate",
            Self::RecoveryKeySet => "recovery_key_set",
            Self::Move => "move",
        }
    }
}

/// The head of a relationship list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelationshipHead {
    /// Sequence of the newest entry.
    pub seq: i64,
    /// Hash of the newest entry.
    pub hash: Bytes,
    /// Time of the newest entry.
    pub time: i64,
}

impl RelationshipHead {
    fn write(writer: LpWriter, head: Option<&RelationshipHead>) -> LpWriter {
        match head {
            Some(h) => writer.int(h.seq).lp(&h.hash).int(h.time),
            None => writer.int(-1).lp(&[]).int(0),
        }
    }

    fn is_valid(head: Option<&RelationshipHead>) -> bool {
        head.is_none_or(|h| h.seq >= 0 && h.hash.len() == HASH_LENGTH && h.time > 0)
    }
}

/// One entry of an account log.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountLogEntry {
    /// The account.
    pub address: PeerAddress,
    /// The position in the log, starting at 0.
    pub seq: i64,
    /// Hash of the previous entry (empty for seq 0).
    pub prev: Bytes,
    /// What the entry does.
    #[serde(rename = "type")]
    pub kind: AccountLogEntryType,
    /// The entry's key; absent for a `move`.
    pub key: Option<TypedKey>,
    /// The kex key of genesis, `session_add` and `account_key_rotate`.
    pub kex_key: Option<TypedKey>,
    /// Members of a generation.
    #[serde(default)]
    pub members: Vec<TypedKey>,
    /// The blocks list head of a revocation.
    pub blocks_head: Option<RelationshipHead>,
    /// The revocations list head of a revocation.
    pub revocations_head: Option<RelationshipHead>,
    /// The generation whose root secret a `generation`'s link seals, 0 for the one before it. Only the account key names
    /// an older one, to step over generations that do not open. 0 for every other type.
    #[serde(default)]
    pub chain_from: i64,
    /// What a `generation`'s root secret answers to, so whoever unwinds the chain knows the right secret. Empty for
    /// every other type.
    #[serde(default)]
    pub root_check: Bytes,
    /// Whether a `session_revoke` revokes a session the user believes was taken. Its signatures then count only for
    /// devices that stored them before they learned of the revocation. A retired session's count when dated at or
    /// before the revocation. False for every other type.
    #[serde(default)]
    pub compromised: bool,
    /// The heads of the space logs whose entries of a compromised session the user stands by.
    #[serde(default)]
    pub space_heads: Vec<Bytes>,
    /// When it happened, in milliseconds since the Unix epoch.
    pub time: i64,
    /// The key that signed it.
    pub signer: TypedKey,
    /// The signature over its signing bytes.
    pub signature: Bytes,
}

/// Most members of one generation.
pub const MAX_GENERATION_MEMBERS: usize = 256;
/// Most space log heads of one revocation.
pub const MAX_SPACE_HEADS: usize = 1_024;

/// What a `generation` or a `session_revoke` adds to the fields every entry has.
#[derive(Default)]
struct Extra {
    chain_from: i64,
    root_check: Bytes,
    compromised: bool,
    space_heads: Vec<Bytes>,
}

impl AccountLogEntry {
    /// Creates and signs the next entry after `head` (or the first one).
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn create(
        head: Option<&AccountState>,
        address: &PeerAddress,
        kind: AccountLogEntryType,
        key: TypedKey,
        kex_key: Option<TypedKey>,
        members: Vec<TypedKey>,
        blocks_head: Option<RelationshipHead>,
        revocations_head: Option<RelationshipHead>,
        signer: &SigningKeyPair,
    ) -> Self {
        Self::sign_next(
            head,
            address,
            kind,
            Some(key),
            kex_key,
            members,
            blocks_head,
            revocations_head,
            Extra::default(),
            signer,
        )
    }

    /// Creates and signs a `generation` of `members`, whose link seals the root secret of generation `chain_from` (0
    /// for the one before it) and whose own root secret answers to `root_check`.
    #[must_use]
    pub fn generation(
        head: &AccountState,
        address: &PeerAddress,
        encryption_key: TypedKey,
        root_check: &[u8],
        members: Vec<TypedKey>,
        chain_from: i64,
        signer: &SigningKeyPair,
    ) -> Self {
        Self::sign_next(
            Some(head),
            address,
            AccountLogEntryType::Generation,
            Some(encryption_key),
            None,
            members,
            None,
            None,
            Extra {
                chain_from,
                root_check: root_check.into(),
                ..Extra::default()
            },
            signer,
        )
    }

    /// Creates a `session_revoke` of `session`. `taken` holds, for a session the user believes was taken, the space log
    /// heads the user stands by; it is `None` for a retired one.
    #[must_use]
    pub fn revoke(
        head: &AccountState,
        address: &PeerAddress,
        session: TypedKey,
        blocks_head: Option<RelationshipHead>,
        revocations_head: Option<RelationshipHead>,
        taken: Option<Vec<Bytes>>,
        signer: &SigningKeyPair,
    ) -> Self {
        Self::sign_next(
            Some(head),
            address,
            AccountLogEntryType::SessionRevoke,
            Some(session),
            None,
            vec![],
            blocks_head,
            revocations_head,
            Extra {
                compromised: taken.is_some(),
                space_heads: taken.unwrap_or_default(),
                ..Extra::default()
            },
            signer,
        )
    }

    /// Creates a `move` to `address`, on another domain, signed by the account key or the recovery key.
    #[must_use]
    pub fn moved(head: &AccountState, address: &PeerAddress, signer: &SigningKeyPair) -> Self {
        Self::sign_next(
            Some(head),
            address,
            AccountLogEntryType::Move,
            None,
            None,
            vec![],
            None,
            None,
            Extra::default(),
            signer,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_next(
        head: Option<&AccountState>,
        address: &PeerAddress,
        kind: AccountLogEntryType,
        key: Option<TypedKey>,
        kex_key: Option<TypedKey>,
        members: Vec<TypedKey>,
        blocks_head: Option<RelationshipHead>,
        revocations_head: Option<RelationshipHead>,
        extra: Extra,
        signer: &SigningKeyPair,
    ) -> Self {
        let head = head.filter(|h| !h.is_empty());
        let mut entry = AccountLogEntry {
            address: address.clone(),
            seq: head.map_or(0, |h| h.seq() + 1),
            prev: Bytes(head.map_or(Vec::new(), |h| h.hash().to_vec())),
            kind,
            key,
            kex_key,
            members,
            blocks_head,
            revocations_head,
            chain_from: extra.chain_from,
            root_check: extra.root_check,
            compromised: extra.compromised,
            space_heads: extra.space_heads,
            time: now_ms().max(head.map_or(0, |h| h.time())),
            signer: signer.public_key().clone(),
            signature: Bytes::default(),
        };
        entry.signature = Bytes(signer.sign(&entry.tbs()));
        entry
    }

    /// The genesis entry of an account.
    #[must_use]
    pub fn genesis(
        address: &PeerAddress,
        account_key: &SigningKeyPair,
        account_kex_key: TypedKey,
    ) -> Self {
        Self::create(
            None,
            address,
            AccountLogEntryType::Genesis,
            account_key.public_key().clone(),
            Some(account_kex_key),
            vec![],
            None,
            None,
            account_key,
        )
    }
}

impl Signed for AccountLogEntry {
    fn tbs(&self) -> Vec<u8> {
        let mut w = LpWriter::label(label::ACCOUNT_LOG_ENTRY)
            .str(&self.address.to_string())
            .int(self.seq)
            .lp(&self.prev)
            .str(self.kind.name())
            .key(self.key.as_ref())
            .key(self.kex_key.as_ref())
            .int(self.members.len() as i64);
        for member in &self.members {
            w = w.key(Some(member));
        }
        w = RelationshipHead::write(w, self.blocks_head.as_ref());
        w = RelationshipHead::write(w, self.revocations_head.as_ref());
        w = w
            .int(self.chain_from)
            .lp(&self.root_check)
            .bool(self.compromised)
            .int(self.space_heads.len() as i64);
        for head in &self.space_heads {
            w = w.lp(head);
        }
        w.int(self.time).key(Some(&self.signer)).finish()
    }

    fn signer(&self) -> Option<&TypedKey> {
        Some(&self.signer)
    }

    fn signature(&self) -> &[u8] {
        &self.signature
    }

    fn is_well_formed(&self) -> bool {
        use AccountLogEntryType::*;
        if self.address.is_host()
            || (self.key.is_none() && self.kind != Move)
            || self.seq < 0
            || (self.seq == 0) != self.prev.is_empty()
            || (self.seq > 0 && self.prev.len() != HASH_LENGTH)
            || self.signer.algorithm() != Algorithm::MlDsa65
        {
            return false;
        }
        let generation = self.kind == Generation;
        if self.chain_from < 0
            || (!generation && self.chain_from != 0)
            || self.root_check.len() != if generation { HASH_LENGTH } else { 0 }
        {
            return false;
        }
        let unique: std::collections::HashSet<_> = self.members.iter().collect();
        if generation == self.members.is_empty()
            || self.members.len() > MAX_GENERATION_MEMBERS
            || self
                .members
                .iter()
                .any(|m| m.algorithm() != Algorithm::MlDsa65)
            || unique.len() != self.members.len()
        {
            return false;
        }
        let revoke = self.kind == SessionRevoke;
        if (!revoke
            && (self.blocks_head.is_some() || self.revocations_head.is_some() || self.compromised))
            || !RelationshipHead::is_valid(self.blocks_head.as_ref())
            || !RelationshipHead::is_valid(self.revocations_head.as_ref())
        {
            return false;
        }
        if (!self.compromised && !self.space_heads.is_empty())
            || self.space_heads.len() > MAX_SPACE_HEADS
            || self.space_heads.iter().any(|h| h.len() != HASH_LENGTH)
        {
            return false;
        }
        let has_kex = matches!(self.kind, Genesis | SessionAdd | AccountKeyRotate);
        if has_kex != self.kex_key.is_some()
            || self
                .kex_key
                .as_ref()
                .is_some_and(|k| k.algorithm() != Algorithm::X25519MlKem768)
        {
            return false;
        }
        let algorithm = self.key.as_ref().map(|k| k.algorithm());
        match self.kind {
            Genesis => {
                self.seq == 0
                    && self.key.as_ref() == Some(&self.signer)
                    && algorithm == Some(Algorithm::MlDsa65)
            }
            SessionAdd | SessionRevoke | AccountKeyRotate | RecoveryKeySet => {
                self.seq > 0 && algorithm == Some(Algorithm::MlDsa65)
            }
            Generation => self.seq > 0 && algorithm == Some(Algorithm::X25519MlKem768),
            Move => self.seq > 0 && algorithm.is_none(),
        }
    }
}

/// The head of an account log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountLogHead {
    /// Sequence of the last entry (-1 for an empty log).
    pub seq: i64,
    /// Hash of the last entry.
    pub hash: Bytes,
}

/// A page of an account log, with the transparency proofs of override receipts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountLogPage {
    /// The entries, in order.
    #[serde(default)]
    pub entries: Vec<AccountLogEntry>,
    /// Proofs that the log's domain listed an overriding branch in time.
    #[serde(default)]
    pub receipts: Vec<super::TransparencyProof>,
}

/// Most entries of one append.
pub const MAX_APPEND: usize = 16;

/// Most receipts of one [`AccountLogPage`].
pub const MAX_RECEIPTS: usize = 16;
