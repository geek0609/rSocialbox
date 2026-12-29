//! The key transparency log's heads, proofs and witnesses.

use super::log::AccountLogHead;
use crate::crypto::{SigningKeyPair, TypedKey};
use crate::encoding::{Bytes, LpWriter};
use crate::objects::Signed;
use crate::protocol::{label, now_ms};
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;

/// What the author of a sealed object saw when sending it: its own log head, the recipient's, and the transparency
/// histories of both domains as it last saw them.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Witness {
    /// The author's own account log head.
    pub author: AccountLogHead,
    /// The recipient's account log head, when the author knew it.
    pub peer: Option<AccountLogHead>,
    /// The size of the author's domain's transparency history.
    #[serde(default)]
    pub author_size: i64,
    /// Its root (none for size 0).
    pub author_root: Option<Bytes>,
    /// The size of the recipient's domain's history.
    #[serde(default)]
    pub peer_size: i64,
    /// Its root (none for size 0).
    pub peer_root: Option<Bytes>,
}

impl Witness {
    /// Writes an optional witness into signed bytes: `bool(present)` and, when present, its fields.
    #[must_use]
    pub fn write_to(writer: LpWriter, witness: Option<&Witness>) -> LpWriter {
        let writer = writer.bool(witness.is_some());
        let Some(w) = witness else { return writer };
        let empty = Bytes::default();
        writer
            .int(w.author.seq)
            .lp(&w.author.hash)
            .int(w.peer.as_ref().map_or(-1, |p| p.seq))
            .lp(w.peer.as_ref().map_or(&empty, |p| &p.hash))
            .int(w.author_size)
            .lp(w.author_root.as_ref().unwrap_or(&empty))
            .int(w.peer_size)
            .lp(w.peer_root.as_ref().unwrap_or(&empty))
    }

    /// Whether it is well formed: a root exactly when its history is not empty.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.author.seq >= 0
            && self.author_size >= 0
            && self.peer_size >= 0
            && (self.author_size == 0) == self.author_root.is_none()
            && (self.peer_size == 0) == self.peer_root.is_none()
    }
}

/// A domain's signed transparency head.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransparencyHead {
    /// The domain.
    pub domain: String,
    /// Size of the history.
    pub size: i64,
    /// Root of the history.
    pub history_root: Bytes,
    /// Root of the map (the history's last leaf).
    pub map_root: Bytes,
    /// When it happened, in milliseconds since the Unix epoch.
    pub time: i64,
    /// The host key that signed it.
    pub host_key: TypedKey,
    /// The signature over its signing bytes.
    pub signature: Bytes,
}

impl TransparencyHead {
    /// The head of a domain's log, signed now: the history's size and root, and the map root that is its last leaf.
    #[must_use]
    pub fn create(
        domain: &str,
        size: i64,
        history_root: &[u8],
        map_root: &[u8],
        host: &SigningKeyPair,
    ) -> Self {
        let mut head = Self {
            domain: domain.into(),
            size,
            history_root: history_root.into(),
            map_root: map_root.into(),
            time: now_ms(),
            host_key: host.public_key().clone(),
            signature: Bytes::default(),
        };
        head.signature = Bytes(host.sign(&head.tbs()));
        head
    }
}

impl Signed for TransparencyHead {
    fn tbs(&self) -> Vec<u8> {
        LpWriter::label(label::TRANSPARENCY_HEAD)
            .str(&self.domain)
            .int(self.size)
            .lp(&self.history_root)
            .lp(&self.map_root)
            .int(self.time)
            .key(Some(&self.host_key))
            .finish()
    }
    fn signer(&self) -> Option<&TypedKey> {
        Some(&self.host_key)
    }
    fn signature(&self) -> &[u8] {
        &self.signature
    }
    fn is_well_formed(&self) -> bool {
        crate::objects::is_valid_domain(&self.domain)
            && self.size >= 1
            && self.history_root.len() == 32
            && self.map_root.len() == 32
            && self.time > 0
    }
}

/// Where an account stands in its domain's transparency log, with the proofs (`transparencyGetProof`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransparencyProof {
    /// The signed head.
    pub head: TransparencyHead,
    /// The account log's seq.
    pub seq: i64,
    /// The account log's hash.
    #[serde(default)]
    pub hash: Bytes,
    /// The map proof (siblings from the root down).
    #[serde(default)]
    pub map: Vec<Bytes>,
    /// The inclusion of the map root in the history.
    #[serde(default)]
    pub history: Vec<Bytes>,
    /// The history's consistency with the size asked about.
    #[serde(default)]
    pub consistency: Vec<Bytes>,
}
