//! Sealed inbox deliveries: a message key sealed to the recipient's generation, a summary carrying the sender's stamp,
//! and a body.

use super::{
    KEY_LENGTH, KexKeyPair, SealedKey, SigningKeyPair, TypedKey, hash, pad, random32, seal, unpad,
    unseal,
};
use crate::encoding::schema::{MAX_UNPACKED, decode_typed, encode_typed};
use crate::encoding::{LpReader, LpWriter};
use crate::error::{Error, Result};
use crate::objects::{Delivery, InboxStamp, Message, MessageSummary, PeerAddress, Witness};
use crate::protocol::label;

const SUMMARY: &str = "objects/inbox.capnp:MessageSummary";
const BODY: &str = "objects/inbox.capnp:Message";
const STAMP: &str = "objects/inbox.capnp:InboxStamp";
const MAX_PLAINTEXT: usize = MAX_UNPACKED;
use uuid::Uuid;

fn key_context(recipient: &PeerAddress, delivery_uuid: &Uuid, generation: i64) -> Vec<u8> {
    LpWriter::new()
        .str(&recipient.to_string())
        .uuid(Some(delivery_uuid))
        .int(generation)
        .finish()
}

fn summary_aad(delivery_uuid: &Uuid) -> Vec<u8> {
    LpWriter::label(label::INBOX_SUMMARY)
        .uuid(Some(delivery_uuid))
        .finish()
}

fn body_aad(delivery_uuid: &Uuid) -> Vec<u8> {
    LpWriter::label(label::INBOX_BODY)
        .uuid(Some(delivery_uuid))
        .finish()
}

/// Seals a message to one recipient's generation key, with what the sender saw.
///
/// # Errors
///
/// Fails when the summary or message does not encode, or the encryption key is not a key exchange key.
#[allow(clippy::too_many_arguments)]
pub fn seal_delivery(
    sender: &PeerAddress,
    sender_session: &SigningKeyPair,
    recipient: &PeerAddress,
    encryption_key: &TypedKey,
    generation: i64,
    summary: &MessageSummary,
    message: &Message,
    witness: Option<Witness>,
) -> Result<Delivery> {
    let delivery_uuid = super::uuid_v7();
    let message_key = random32();
    let summary_bytes = encode_typed(SUMMARY, summary)?;
    let body_bytes = encode_typed(BODY, message)?;
    let category = summary.kind.category();
    let stamp = InboxStamp::create(
        sender,
        recipient,
        delivery_uuid,
        message.message_uuid,
        category,
        hash(&summary_bytes).to_vec(),
        hash(&body_bytes).to_vec(),
        message.time,
        witness,
        sender_session,
    );
    let key = SealedKey::seal(
        label::INBOX_KEY,
        &key_context(recipient, &delivery_uuid, generation),
        recipient,
        encryption_key,
        &message_key,
    )?;
    let inner = LpWriter::new()
        .lp(&summary_bytes)
        .lp(&encode_typed(STAMP, &stamp)?)
        .finish();
    let sealed_summary = seal(&message_key, &pad(&inner), &summary_aad(&delivery_uuid))?;
    let sealed_body = seal(&message_key, &pad(&body_bytes), &body_aad(&delivery_uuid))?;
    Ok(Delivery {
        delivery_uuid,
        recipient: recipient.clone(),
        generation,
        key,
        summary: sealed_summary.into(),
        body: sealed_body.into(),
        category,
        bot: sender.is_bot(),
        pass: None,
    })
}

/// Opens a delivery's message key.
///
/// # Errors
///
/// Fails when the key is malformed, sealed to another account, or does not open with the encryption key pair.
pub fn open_key(
    recipient: &PeerAddress,
    delivery_uuid: &Uuid,
    generation: i64,
    key: &SealedKey,
    encryption_key: &KexKeyPair,
) -> Result<Vec<u8>> {
    if !key.is_well_formed() || &key.recipient != recipient {
        return Err(Error::crypto(
            "the message key is not sealed to this account",
        ));
    }
    let message_key = key.unseal(
        label::INBOX_KEY,
        &key_context(recipient, delivery_uuid, generation),
        encryption_key,
    )?;
    if message_key.len() != KEY_LENGTH {
        return Err(Error::crypto("malformed message key"));
    }
    Ok(message_key)
}

/// A message summary opened with the recipient's key, with the stamp its sender sealed.
#[derive(Debug, Clone)]
pub struct OpenedSummary {
    /// The encoded summary (its hash is stamped).
    pub encoded: Vec<u8>,
    /// The summary the sender wrote: subject, preview and attachments.
    pub summary: MessageSummary,
    /// The sender's stamp.
    pub stamp: InboxStamp,
}

/// Opens a sealed summary.
///
/// # Errors
///
/// Fails when the summary does not open with the message key, or opens to something malformed.
pub fn open_summary(
    message_key: &[u8],
    delivery_uuid: &Uuid,
    sealed: &[u8],
) -> Result<OpenedSummary> {
    let plaintext = unpad(&unseal(message_key, sealed, &summary_aad(delivery_uuid))?)?;
    let malformed = || Error::crypto("malformed summary");
    let mut r = LpReader::new(&plaintext);
    let summary_bytes = r.lp().map_err(|_| malformed())?.to_vec();
    let stamp_bytes = r.lp().map_err(|_| malformed())?;
    if r.has_remaining() {
        return Err(malformed());
    }
    Ok(OpenedSummary {
        summary: decode_typed(SUMMARY, &summary_bytes, MAX_PLAINTEXT).map_err(|_| malformed())?,
        stamp: decode_typed(STAMP, stamp_bytes, MAX_PLAINTEXT).map_err(|_| malformed())?,
        encoded: summary_bytes,
    })
}

/// Opens a sealed body; returns the encoded body (its hash is stamped) and the message.
///
/// # Errors
///
/// Fails when the body does not open with the message key, or opens to something that is not a message.
pub fn open_body(
    message_key: &[u8],
    delivery_uuid: &Uuid,
    sealed: &[u8],
) -> Result<(Vec<u8>, Message)> {
    let body = unpad(&unseal(message_key, sealed, &body_aad(delivery_uuid))?)?;
    let message = decode_typed(BODY, &body, MAX_PLAINTEXT)
        .map_err(|e| Error::crypto(format!("malformed message: {e}")))?;
    Ok((body, message))
}
