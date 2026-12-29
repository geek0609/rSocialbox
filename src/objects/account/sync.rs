//! Sync heartbeats and the key boxes and root links that carry an account's secrets.

use super::log::AccountLogHead;
use crate::crypto::{Algorithm, SealedKey, SigningKeyPair, TypedKey};
use crate::encoding::{Bytes, LpWriter};
use crate::objects::{PeerAddress, Signed};
use crate::protocol::{label, now_ms};
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;

/// A session's sealed, self-signed heartbeat.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Heartbeat {
    /// The account.
    pub address: PeerAddress,
    /// The session signing key.
    pub signing_key: TypedKey,
    /// The session's human name, which the account log no longer carries.
    pub label: String,
    /// When it was last active.
    pub last_active: i64,
    /// Log head seq the session saw.
    pub log_seq: i64,
    /// Log head hash the session saw.
    pub log_hash: Bytes,
    /// The sync collections' heads as the session last verified them, by collection name.
    #[serde(default)]
    pub sync: Vec<CollectionHead>,
    /// The key the session's boxes are sealed to from now on, `None` while it uses the one its log entry names.
    pub kex_key: Option<TypedKey>,
    /// Whether the session keeps copies of the account's files.
    #[serde(default)]
    pub keeper: bool,
    /// The signer (the session key).
    pub signer: TypedKey,
    /// The signature over its signing bytes.
    pub signature: Bytes,
}

/// The longest heartbeat label, in bytes.
pub const MAX_HEARTBEAT_LABEL: usize = 64;

/// A sync collection's head as a session verified it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionHead {
    /// The collection.
    pub collection: String,
    /// Its head.
    pub head: i64,
    /// Digest of its members.
    pub digest: Bytes,
}

impl Heartbeat {
    /// Creates and signs a heartbeat.
    #[must_use]
    pub fn create(
        address: &PeerAddress,
        session: &SigningKeyPair,
        label: &str,
        head: &AccountLogHead,
        mut sync: Vec<CollectionHead>,
        kex_key: Option<&TypedKey>,
        keeper: bool,
    ) -> Self {
        sync.sort_by(|a, b| a.collection.cmp(&b.collection));
        let mut hb = Heartbeat {
            address: address.clone(),
            signing_key: session.public_key().clone(),
            label: label.chars().take(MAX_HEARTBEAT_LABEL).collect(),
            last_active: now_ms(),
            log_seq: head.seq,
            log_hash: head.hash.clone(),
            sync,
            kex_key: kex_key.cloned(),
            keeper,
            signer: session.public_key().clone(),
            signature: Bytes::default(),
        };
        hb.signature = Bytes(session.sign(&hb.tbs()));
        hb
    }
}

impl Signed for Heartbeat {
    fn tbs(&self) -> Vec<u8> {
        let w = LpWriter::label(label::HEARTBEAT)
            .str(&self.address.to_string())
            .key(Some(&self.signing_key))
            .str(&self.label)
            .int(self.last_active)
            .int(self.log_seq)
            .lp(&self.log_hash)
            .int(self.sync.len() as i64);
        // signed in collection order
        let mut heads: Vec<&CollectionHead> = self.sync.iter().collect();
        heads.sort_by(|a, b| a.collection.cmp(&b.collection));
        let mut w = w;
        for head in heads {
            w = w.str(&head.collection).int(head.head).lp(&head.digest);
        }
        w.key(self.kex_key.as_ref())
            .bool(self.keeper)
            .key(Some(&self.signer))
            .finish()
    }
    fn signer(&self) -> Option<&TypedKey> {
        Some(&self.signer)
    }
    fn signature(&self) -> &[u8] {
        &self.signature
    }
    fn is_well_formed(&self) -> bool {
        self.signing_key == self.signer
            && crate::objects::utf16_len(&self.label) <= MAX_HEARTBEAT_LABEL
            && self
                .kex_key
                .as_ref()
                .is_none_or(|k| k.algorithm() == Algorithm::X25519MlKem768)
    }
}

/// One link of the root chain: the previous root secret sealed under this generation's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootLink {
    /// The generation whose secret seals the previous one.
    pub generation: i64,
    /// The sealed previous secret.
    pub sealed: Bytes,
    /// The sealed heads of the sync collections at the start of the generation.
    #[serde(default)]
    pub heads: Bytes,
}

/// A generation's root secret sealed to one recipient.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyBox {
    /// A session's signing key, or the account kex key.
    pub recipient: TypedKey,
    /// The newest generation in the box.
    pub generation: i64,
    /// The sealed secret.
    #[serde(rename = "box")]
    pub sealed: SealedKey,
    /// The root chain, when served.
    #[serde(default)]
    pub chain: Vec<RootLink>,
}
