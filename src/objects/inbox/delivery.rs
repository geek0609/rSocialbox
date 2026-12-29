//! Deliveries as servers see them: items, receipts, stamps and settings.

use crate::crypto::transparency::MerkleLog;
use crate::crypto::{
    Algorithm, HASH_LENGTH, KEY_LENGTH, SealedKey, SigningKeyPair, TAG_LENGTH, TypedKey,
};
use crate::encoding::{Bytes, LpWriter};
use crate::objects::{PeerAddress, ReachPass, Signed, Witness};
use crate::protocol::label;
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use uuid::Uuid;

/// What a delivery is, for the recipient's filters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum InboxCategory {
    Message,
    Share,
    Invitation,
    Notification,
    System,
    /// Something a device shows that nobody keeps, such as a call that rings.
    Alert,
    #[serde(other)]
    Unknown,
}

impl InboxCategory {
    /// The wire name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Message => "message",
            Self::Share => "share",
            Self::Invitation => "invitation",
            Self::Notification => "notification",
            Self::System => "system",
            Self::Alert => "alert",
            Self::Unknown => "unknown",
        }
    }
}

/// A delivery's status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum DeliveryStatus {
    Queued,
    Delivered,
    Failed,
    #[serde(other)]
    Unknown,
}

/// What kind of things a share carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum SharedCategory {
    Files,
    Media,
    Contacts,
    Links,
    #[serde(other)]
    Unknown,
}

/// One sealed delivery to a recipient (`inboxSend`).
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delivery {
    /// 32 random bytes; servers use it to deduplicate.
    pub delivery_uuid: Uuid,
    /// The recipient.
    pub recipient: PeerAddress,
    /// The recipient's generation it is sealed to.
    pub generation: i64,
    /// The message key, sealed to the recipient.
    pub key: SealedKey,
    /// The sealed summary and the sender's stamp.
    pub summary: Bytes,
    /// The sealed message.
    pub body: Bytes,
    /// The category of message, which the recipient's server applies the account's incoming settings to; signed in the stamp and checked against the sealed type by the recipient.
    pub category: InboxCategory,
    /// Whether a bot sends it.
    #[serde(default)]
    pub bot: bool,
    /// The recipient's reach pass, without its grant.
    pub pass: Option<ReachPass>,
}

/// Sealed size of a message key.
pub const SEALED_KEY_LENGTH: usize = KEY_LENGTH + TAG_LENGTH;

impl Delivery {
    /// The size counted against limits.
    #[must_use]
    pub fn size(&self) -> usize {
        self.summary.len()
            + self.body.len()
            + SEALED_KEY_LENGTH
            + Algorithm::X25519MlKem768.output_length()
            + 64
    }
}

/// The largest summary and body of a device alert together.
pub const MAX_ALERT_SIZE: usize = 32 * 1024;

/// The outcome of one delivery.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryResult {
    /// The delivery.
    pub delivery_uuid: Uuid,
    /// The recipient.
    pub recipient: PeerAddress,
    /// The state.
    pub status: DeliveryStatus,
    /// Error code when failed.
    #[serde(default)]
    pub error: i64,
    /// A description of the error, `None` if none.
    pub message: Option<String>,
    /// The recipient server's receipt.
    pub receipt: Option<InboxReceipt>,
    /// When it last changed, in milliseconds since the Unix epoch.
    #[serde(default)]
    pub updated: i64,
}

/// A stored message's sealed body (`inboxGetBodies`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxBody {
    /// The item.
    pub item_uuid: Uuid,
    /// The sealed body.
    pub body: Bytes,
}

/// A change of an inbox item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxChange {
    /// The item.
    pub item_uuid: Uuid,
    /// The modification sequence of its last change. It only grows, so a client can ask for what changed after one it knows.
    pub modseq: i64,
}

/// A stored inbox item.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxItem {
    /// The item.
    pub item_uuid: Uuid,
    /// The delivery it came from.
    pub delivery_uuid: Uuid,
    /// Generation it is sealed to.
    pub generation: i64,
    /// The sealed message key, `None` for a tombstone.
    pub key: Option<SealedKey>,
    /// The sealed summary and stamp, `None` for a tombstone.
    pub summary: Option<Bytes>,
    /// The size of the sealed body.
    #[serde(default)]
    pub body_size: i64,
    /// The domain that delivered it (this server's own for local mail).
    pub origin: Option<String>,
    /// When it arrived (ms).
    #[serde(default)]
    pub received: i64,
    /// The modification sequence of its last change. It only grows, so a client can ask for what changed after one it knows.
    #[serde(default)]
    pub modseq: i64,
    /// Whether it is the tombstone a deletion leaves.
    #[serde(default)]
    pub deleted: bool,
    /// The category it was delivered as; the client checks it against the sealed stamp and type.
    pub category: Option<InboxCategory>,
    /// Sent by a bot.
    #[serde(default)]
    pub bot: bool,
    /// The server dropped the body (its retention passed).
    #[serde(default)]
    pub forgotten: bool,
    /// The reach pass the delivery came with.
    pub pass_uuid: Option<Uuid>,
    /// The body itself, on an alert.
    pub body: Option<Bytes>,
    /// The scope of the pass it came with.
    pub pass_scope: Option<Uuid>,
}

/// A recipient server's receipt of a delivery.
///
/// The server signs once for every delivery it accepts in one call, over the root of a Merkle tree of their receipts,
/// and each receipt carries its inclusion proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxReceipt {
    /// The recipient.
    pub recipient: PeerAddress,
    /// The delivery.
    pub delivery_uuid: Uuid,
    /// When it was accepted (ms).
    pub received: i64,
    /// The receipt's place among those signed together.
    #[serde(default)]
    pub index: i32,
    /// How many receipts were signed together.
    #[serde(default)]
    pub size: i32,
    /// The root of their tree.
    #[serde(default)]
    pub root: Bytes,
    /// The receipt's inclusion proof under the root.
    #[serde(default)]
    pub path: Vec<Bytes>,
    /// The host key that signed the root.
    pub host_key: TypedKey,
    /// The signature over its signing bytes.
    pub signature: Bytes,
}

impl InboxReceipt {
    /// The most receipts signed together.
    pub const MAX_SIZE: i32 = 16_384;

    /// The receipts of deliveries accepted together, at most [`Self::MAX_SIZE`], under one signature.
    #[must_use]
    #[allow(
        clippy::missing_panics_doc,
        reason = "the log holds every delivery it roots"
    )]
    pub fn create(
        deliveries: &[(PeerAddress, Uuid)],
        received: i64,
        host: &SigningKeyPair,
    ) -> Vec<Self> {
        let mut log = MerkleLog::new();
        for (recipient, delivery_uuid) in deliveries {
            log.append(Self::leaf(recipient, delivery_uuid, received));
        }
        let size = deliveries.len();
        let mut receipts: Vec<Self> = deliveries
            .iter()
            .enumerate()
            .map(|(i, (recipient, delivery_uuid))| Self {
                recipient: recipient.clone(),
                delivery_uuid: *delivery_uuid,
                received,
                index: i as i32,
                size: size as i32,
                root: Bytes(
                    log.root(size)
                        .expect("the log holds every delivery")
                        .to_vec(),
                ),
                path: log
                    .inclusion(i, size)
                    .expect("the log holds every delivery")
                    .into_iter()
                    .map(|h| Bytes(h.to_vec()))
                    .collect(),
                host_key: host.public_key().clone(),
                signature: Bytes::default(),
            })
            .collect();
        // what is signed is the same for each of them
        let signature = receipts
            .first()
            .map(|r| Bytes(host.sign(&r.tbs())))
            .unwrap_or_default();
        receipts
            .iter_mut()
            .for_each(|r| r.signature = signature.clone());
        receipts
    }

    /// The leaf hash of a receipt's statement.
    #[must_use]
    pub fn leaf(recipient: &PeerAddress, delivery_uuid: &Uuid, received: i64) -> [u8; 32] {
        crate::crypto::transparency::leaf_hash(
            &LpWriter::label(label::INBOX_RECEIPT)
                .str(&recipient.to_string())
                .uuid(Some(delivery_uuid))
                .int(received)
                .finish(),
        )
    }
}

impl Signed for InboxReceipt {
    fn tbs(&self) -> Vec<u8> {
        LpWriter::label(label::INBOX_RECEIPTS)
            .lp(&self.root)
            .int(self.size as i64)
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
        // Whether the receipt is in the signed tree, before its signature is checked.
        !self.delivery_uuid.is_nil()
            && (1..=Self::MAX_SIZE).contains(&self.size)
            && (0..self.size).contains(&self.index)
            && self.root.len() == HASH_LENGTH
            && self.path.iter().all(|h| h.len() == HASH_LENGTH)
            && crate::crypto::transparency::verify_inclusion(
                &Self::leaf(&self.recipient, &self.delivery_uuid, self.received),
                self.index as i64,
                self.size as i64,
                &self.root,
                &self.path,
            )
    }
}

/// Which categories an account accepts, and how long its server keeps messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxSettings {
    /// Whether regular mail is accepted.
    pub message: bool,
    /// Whether shared things (files, contacts, spaces) are accepted.
    pub share: bool,
    /// Whether invitations are accepted.
    pub invitation: bool,
    /// Whether notifications are accepted.
    pub notification: bool,
    /// How long mail every active device of the account archived stays on the server (ms); 0 keeps it until deleted (within quota).
    #[serde(default = "default_retention")]
    pub retention: i64,
    /// Whether bots may deliver.
    #[serde(default = "default_true")]
    pub bots: bool,
}

/// Default retention: 30 days.
pub const DEFAULT_RETENTION: i64 = 30 * 86_400_000;

fn default_retention() -> i64 {
    DEFAULT_RETENTION
}

fn default_true() -> bool {
    true
}

impl Default for InboxSettings {
    fn default() -> Self {
        Self {
            message: true,
            share: true,
            invitation: true,
            notification: true,
            retention: DEFAULT_RETENTION,
            bots: true,
        }
    }
}

impl InboxSettings {
    /// Whether a category is accepted.
    #[must_use]
    pub fn accepts(&self, category: InboxCategory) -> bool {
        match category {
            InboxCategory::Message => self.message,
            InboxCategory::Share => self.share,
            InboxCategory::Invitation => self.invitation,
            InboxCategory::Notification => self.notification,
            InboxCategory::System | InboxCategory::Alert => true,
            InboxCategory::Unknown => false,
        }
    }

    /// Packed bits.
    #[must_use]
    pub fn to_bits(&self) -> i64 {
        self.message as i64
            | (self.share as i64) << 1
            | (self.invitation as i64) << 2
            | (self.notification as i64) << 3
            | (!self.bots as i64) << 4
    }

    /// From packed bits.
    #[must_use]
    pub fn from_bits(bits: i64, retention: i64) -> Self {
        Self {
            message: bits & 1 != 0,
            share: bits & 2 != 0,
            invitation: bits & 4 != 0,
            notification: bits & 8 != 0,
            retention,
            bots: bits & 16 == 0,
        }
    }
}

/// The sender's signed stamp inside a sealed body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxStamp {
    /// The sender.
    pub sender: PeerAddress,
    /// The recipient of this delivery.
    pub recipient: PeerAddress,
    /// The delivery.
    pub delivery_uuid: Uuid,
    /// The message, shared by every delivery of it.
    pub message_uuid: Uuid,
    /// The category the delivery is made as.
    pub category: InboxCategory,
    /// SHA-256 of the sealed summary.
    pub summary_sha256: Bytes,
    /// SHA-256 of the sealed body.
    pub body_sha256: Bytes,
    /// When it happened, in milliseconds since the Unix epoch.
    pub time: i64,
    /// What the sender saw (none only from hosts).
    #[serde(default)]
    pub witness: Option<Witness>,
    /// The key that signed it.
    pub signer: TypedKey,
    /// The signature over its signing bytes.
    pub signature: Bytes,
}

impl InboxStamp {
    /// Creates and signs a stamp.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn create(
        sender: &PeerAddress,
        recipient: &PeerAddress,
        delivery_uuid: Uuid,
        message_uuid: Uuid,
        category: InboxCategory,
        summary_sha256: Vec<u8>,
        body_sha256: Vec<u8>,
        time: i64,
        witness: Option<Witness>,
        key: &SigningKeyPair,
    ) -> Self {
        let mut stamp = Self {
            sender: sender.clone(),
            recipient: recipient.clone(),
            delivery_uuid,
            message_uuid,
            category,
            summary_sha256: Bytes(summary_sha256),
            body_sha256: Bytes(body_sha256),
            time,
            witness,
            signer: key.public_key().clone(),
            signature: Bytes::default(),
        };
        stamp.signature = Bytes(key.sign(&stamp.tbs()));
        stamp
    }

    /// Whether a host stamped it (host notifications).
    #[must_use]
    pub fn is_from_host(&self) -> bool {
        self.sender.is_host()
    }
}

impl Signed for InboxStamp {
    fn tbs(&self) -> Vec<u8> {
        let w = LpWriter::label(label::INBOX_STAMP)
            .str(&self.sender.to_string())
            .str(&self.recipient.to_string())
            .uuid(Some(&self.delivery_uuid))
            .uuid(Some(&self.message_uuid))
            .str(self.category.name())
            .lp(&self.summary_sha256)
            .lp(&self.body_sha256)
            .int(self.time);
        Witness::write_to(w, self.witness.as_ref())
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
        (!self.sender.is_host()
            || matches!(
                self.category,
                InboxCategory::Notification | InboxCategory::Invitation | InboxCategory::Alert
            ))
            && !self.recipient.is_host()
            && !self.delivery_uuid.is_nil()
            && !self.message_uuid.is_nil()
            && self.category != InboxCategory::Unknown
            && self.summary_sha256.len() == HASH_LENGTH
            && self.body_sha256.len() == HASH_LENGTH
            && self.witness.as_ref().is_none_or(Witness::is_well_formed)
            && (self.witness.is_some() || self.is_from_host())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::hash;

    fn node(left: &[u8], right: &[u8]) -> [u8; 32] {
        hash(&[&[1u8][..], left, right].concat())
    }

    /// RFC 9162 tree head of leaves.
    fn root(leaves: &[[u8; 32]]) -> [u8; 32] {
        if leaves.len() == 1 {
            return leaves[0];
        }
        let k = split(leaves.len());
        node(&root(&leaves[..k]), &root(&leaves[k..]))
    }

    /// RFC 9162 inclusion path of leaf `m`.
    fn path(m: usize, leaves: &[[u8; 32]]) -> Vec<Bytes> {
        if leaves.len() == 1 {
            return vec![];
        }
        let k = split(leaves.len());
        let (mut p, sibling) = if m < k {
            (path(m, &leaves[..k]), root(&leaves[k..]))
        } else {
            (path(m - k, &leaves[k..]), root(&leaves[..k]))
        };
        p.push(Bytes(sibling.to_vec()));
        p
    }

    fn split(n: usize) -> usize {
        (n - 1).next_power_of_two() / if (n - 1).is_power_of_two() { 1 } else { 2 }
    }

    /// Signs receipts together under one root, as a server does.
    fn create_all(
        entries: &[(PeerAddress, Uuid, i64)],
        host: &SigningKeyPair,
    ) -> Vec<InboxReceipt> {
        let leaves: Vec<[u8; 32]> = entries
            .iter()
            .map(|(r, d, t)| InboxReceipt::leaf(r, d, *t))
            .collect();
        let tree = Bytes(root(&leaves).to_vec());
        let mut receipts: Vec<InboxReceipt> = entries
            .iter()
            .enumerate()
            .map(|(i, (r, d, t))| InboxReceipt {
                recipient: r.clone(),
                delivery_uuid: *d,
                received: *t,
                index: i as i32,
                size: entries.len() as i32,
                root: tree.clone(),
                path: path(i, &leaves),
                host_key: host.public_key().clone(),
                signature: Bytes(vec![]),
            })
            .collect();
        let signature = Bytes(host.sign(&receipts[0].tbs()));
        receipts
            .iter_mut()
            .for_each(|r| r.signature = signature.clone());
        receipts
    }

    #[test]
    fn receipt_batches() {
        let (john, carol) = (
            PeerAddress::parse("john@example.org").unwrap(),
            PeerAddress::parse("carol@example.org").unwrap(),
        );
        let host = SigningKeyPair::generate();
        for size in [1usize, 2, 5, 17] {
            let entries: Vec<_> = (0..size)
                .map(|i| {
                    (
                        if i % 2 == 0 {
                            john.clone()
                        } else {
                            carol.clone()
                        },
                        crate::crypto::uuid_v7(),
                        1000 + i as i64,
                    )
                })
                .collect();
            let receipts = create_all(&entries, &host);
            for (i, receipt) in receipts.iter().enumerate() {
                assert!(receipt.verify_signature(), "{size}/{i}");
                let other_recipient = if receipt.recipient == john {
                    carol.clone()
                } else {
                    john.clone()
                };
                assert!(
                    !InboxReceipt {
                        recipient: other_recipient,
                        ..receipt.clone()
                    }
                    .verify_signature()
                );
                assert!(
                    !InboxReceipt {
                        delivery_uuid: crate::crypto::uuid_v7(),
                        ..receipt.clone()
                    }
                    .verify_signature()
                );
                assert!(
                    !InboxReceipt {
                        received: receipt.received + 1,
                        ..receipt.clone()
                    }
                    .verify_signature()
                );
                if size > 1 {
                    // Another receipt's place, or a wrong path, does not prove this one
                    let other = &receipts[(i + 1) % size];
                    assert!(
                        !InboxReceipt {
                            index: other.index,
                            ..receipt.clone()
                        }
                        .verify_signature()
                    );
                    assert!(
                        !InboxReceipt {
                            path: vec![Bytes(vec![0; 32])],
                            ..receipt.clone()
                        }
                        .verify_signature()
                    );
                }
            }
            // A root signed for another size does not check
            assert!(
                !InboxReceipt {
                    size: size as i32 + 1,
                    ..receipts[0].clone()
                }
                .verify_signature()
            );
        }
    }
}
