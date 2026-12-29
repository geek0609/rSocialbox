//! Private space cryptography.
//!
//! It holds the keys derived from the member, admin and owner secrets, membership proofs, sealed records, epoch links,
//! direct chat envelopes and typing signals.

use super::{
    KEY_LENGTH, KexKeyPair, SealedKey, SigningKeyPair, TypedKey, derive_key, hash, pad,
    random_bytes, seal, unpad, unseal,
};
use crate::encoding::schema::MAX_UNPACKED;
use crate::encoding::{Encoding, LpReader, LpWriter, decode_typed, encode_typed};
use crate::error::{Error, Result};
use crate::objects::{
    BoardRecord, ChatEnvelope, ChatRecord, ChatRekeySeal, ChatTyping, DirectEvent, Generation,
    PeerAddress, RecordClass, SealedRecord, SpaceAddress, SpaceKeySlot, SpaceProof, SpaceSecrets,
    SpaceType,
};
use crate::protocol::{label, now_ms};
use uuid::Uuid;

/// Length of a space secret.
pub const SECRET_LENGTH: usize = 32;
/// Length of a space nonce.
pub const NONCE_LENGTH: usize = 16;

struct Labels {
    name: &'static str,
    access: &'static str,
    admin: &'static str,
    owner: &'static str,
    content: &'static str,
    record: &'static str,
    signal: &'static str,
    slot: &'static str,
    seal: &'static str,
}

fn labels(kind: SpaceType) -> Labels {
    match kind {
        SpaceType::Board => Labels {
            name: label::BOARD_NAME,
            access: label::BOARD_ACCESS,
            admin: label::BOARD_ADMIN,
            owner: label::BOARD_OWNER,
            content: label::BOARD_CONTENT,
            record: label::BOARD_RECORD,
            signal: label::BOARD_SIGNAL_KEY,
            slot: label::BOARD_SLOT,
            seal: label::BOARD_SEAL,
        },
        SpaceType::Chat => Labels {
            name: label::CHAT_NAME,
            access: label::CHAT_ACCESS,
            admin: label::CHAT_ADMIN,
            owner: label::CHAT_OWNER,
            content: label::CHAT_CONTENT,
            record: label::CHAT_RECORD,
            signal: label::CHAT_SIGNAL_KEY,
            slot: label::CHAT_SLOT,
            seal: label::CHAT_SEAL,
        },
    }
}

fn context(nonce: &[u8], epoch: i64) -> Vec<u8> {
    LpWriter::new().lp(nonce).int(epoch).finish()
}

/// A new space secret.
#[must_use]
pub fn generate_secret() -> Vec<u8> {
    random_bytes(SECRET_LENGTH)
}

/// A new space nonce.
#[must_use]
pub fn generate_nonce() -> Vec<u8> {
    random_bytes(NONCE_LENGTH)
}

/// Length of an epoch-key commitment: the epoch, then the hashes of the epoch's access and administrator keys.
pub const EPOCH_KEYS_LENGTH: usize = 8 + 32 + 32;

fn key_hash(key: &TypedKey) -> [u8; 32] {
    hash(&LpWriter::new().key(Some(key)).finish())
}

/// The commitment a private space's create or rekey log entry makes to the public keys of the epoch it starts.
///
/// Members take secrets only when they derive to the keys the signed log names, whoever sent them.
#[must_use]
pub fn epoch_keys(epoch: i64, access: &TypedKey, admin: &TypedKey) -> Vec<u8> {
    let mut out = Vec::with_capacity(EPOCH_KEYS_LENGTH);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&key_hash(access));
    out.extend_from_slice(&key_hash(admin));
    out
}

/// The commitment to the epoch of full secrets (member and administrator).
#[must_use]
pub fn epoch_keys_of(kind: SpaceType, nonce: &[u8], secrets: &SpaceSecrets) -> Option<Vec<u8>> {
    let admin = secrets.admin.as_ref()?;
    Some(epoch_keys(
        secrets.epoch,
        access_key(kind, nonce, secrets.epoch, &secrets.member).public_key(),
        admin_key(kind, nonce, secrets.epoch, admin).public_key(),
    ))
}

/// The epoch a commitment names, -1 if malformed.
#[must_use]
pub fn epoch_of(epoch_keys: &[u8]) -> i64 {
    match epoch_keys.first_chunk() {
        Some(epoch) if epoch_keys.len() == EPOCH_KEYS_LENGTH => i64::from_be_bytes(*epoch),
        _ => -1,
    }
}

/// Whether secrets derive to the keys a commitment names: the member secret to its access key, and the administrator
/// secret, when present, to its administrator key.
#[must_use]
pub fn matches(
    kind: SpaceType,
    nonce: &[u8],
    secrets: &SpaceSecrets,
    epoch_keys: Option<&[u8]>,
) -> bool {
    let Some(epoch_keys) = epoch_keys else {
        return false;
    };
    if secrets.member.is_empty() || epoch_of(epoch_keys) != secrets.epoch {
        return false;
    }
    let access = key_hash(access_key(kind, nonce, secrets.epoch, &secrets.member).public_key());
    if !super::ct_eq(&access, &epoch_keys[8..40]) {
        return false;
    }
    secrets.admin.as_ref().is_none_or(|admin| {
        super::ct_eq(
            &key_hash(admin_key(kind, nonce, secrets.epoch, admin).public_key()),
            &epoch_keys[40..],
        )
    })
}

/// The access key of an epoch (members sign proofs with it).
#[must_use]
pub fn access_key(
    kind: SpaceType,
    nonce: &[u8],
    epoch: i64,
    member_secret: &[u8],
) -> SigningKeyPair {
    SigningKeyPair::from_seed(&derive_key(
        labels(kind).access,
        &context(nonce, epoch),
        member_secret,
    ))
}

/// The admin key of an epoch.
#[must_use]
pub fn admin_key(kind: SpaceType, nonce: &[u8], epoch: i64, admin_secret: &[u8]) -> SigningKeyPair {
    SigningKeyPair::from_seed(&derive_key(
        labels(kind).admin,
        &context(nonce, epoch),
        admin_secret,
    ))
}

/// The owner key of a space, derived from its nonce and owner secret.
#[must_use]
pub fn owner_key(kind: SpaceType, nonce: &[u8], owner_secret: &[u8]) -> SigningKeyPair {
    SigningKeyPair::from_seed(&derive_key(
        labels(kind).owner,
        &LpWriter::new().lp(nonce).finish(),
        owner_secret,
    ))
}

/// The content key of an epoch.
#[must_use]
pub fn content_key(kind: SpaceType, nonce: &[u8], epoch: i64, member_secret: &[u8]) -> [u8; 32] {
    derive_key(labels(kind).content, &context(nonce, epoch), member_secret)
}

/// The key of one record, from its epoch's content key.
#[must_use]
pub fn record_key(kind: SpaceType, content_key: &[u8], record_uuid: &Uuid) -> [u8; 32] {
    let context = LpWriter::new().uuid(Some(record_uuid)).finish();
    derive_key(labels(kind).record, &context, content_key)
}

/// The key of an epoch's live signals, which are no records.
#[must_use]
pub fn signal_key(kind: SpaceType, nonce: &[u8], epoch: i64, member_secret: &[u8]) -> [u8; 32] {
    derive_key(labels(kind).signal, &context(nonce, epoch), member_secret)
}

/// The hash of a space's empty record stream, `h_0`.
#[must_use]
pub fn stream_start(space: &SpaceAddress) -> [u8; 32] {
    hash(
        &LpWriter::label(label::SPACE_STREAM)
            .str(&space.to_string())
            .finish(),
    )
}

/// The hash of a record stream after one more record, whose sealed bytes hash to `sealed_hash`.
#[must_use]
pub fn stream_next(previous: &[u8], record_uuid: &Uuid, sealed_hash: &[u8]) -> [u8; 32] {
    let input = LpWriter::label(label::SPACE_STREAM)
        .lp(previous)
        .uuid(Some(record_uuid))
        .lp(sealed_hash);
    hash(&input.finish())
}

/// What a compromised session's revocation names a space log's head by.
#[must_use]
pub fn space_head(space: &SpaceAddress, seq: i64, entry_hash: &[u8]) -> [u8; 32] {
    let input = LpWriter::label(label::SPACE_HEAD)
        .str(&space.to_string())
        .int(seq)
        .lp(entry_hash);
    hash(&input.finish())
}

/// The tag by which an account finds its key slot of an epoch, which tells nobody else whose it is. `base` is the
/// member secret of the epoch the rekey started from.
#[must_use]
pub fn slot_tag(
    kind: SpaceType,
    nonce: &[u8],
    epoch: i64,
    base: &[u8],
    account: &PeerAddress,
    generation: i64,
) -> Vec<u8> {
    let slot = labels(kind).slot;
    let key = derive_key(slot, &context(nonce, epoch), base);
    let input = LpWriter::label(slot)
        .str(&account.to_string())
        .int(generation);
    super::hmac(&key, &input.finish())[..SpaceKeySlot::TAG_LENGTH].to_vec()
}

fn slot_context(space: &SpaceAddress, epoch: i64, tag: &[u8]) -> Vec<u8> {
    LpWriter::new()
        .str(&space.to_string())
        .int(epoch)
        .lp(tag)
        .finish()
}

/// Seals an epoch's secrets for one account's slot. Every slot has the same length, administrator or not.
///
/// # Errors
///
/// Fails when `encryption_key` is not a key exchange key.
pub fn seal_slot(
    space: &SpaceAddress,
    tag: Vec<u8>,
    account: &PeerAddress,
    encryption_key: &TypedKey,
    secrets: &SpaceSecrets,
) -> Result<SpaceKeySlot> {
    let none = [0; SECRET_LENGTH];
    let payload = LpWriter::new()
        .int(secrets.epoch)
        .lp(&secrets.member)
        .lp(secrets.admin.as_deref().map_or(&none, |a| a))
        .bool(secrets.admin.is_some())
        .finish();
    let context = slot_context(space, secrets.epoch, &tag);
    let seal = labels(space.kind()).seal;
    let sealed = SealedKey::seal(seal, &context, account, encryption_key, &payload)?;
    Ok(SpaceKeySlot {
        tag: tag.into(),
        encapsulation: sealed.encapsulation,
        wrapped_key: sealed.wrapped_key,
    })
}

/// Opens this account's slot of an epoch.
///
/// # Errors
///
/// Fails when the slot does not open for this account, space and epoch, or is malformed.
pub fn open_slot(
    space: &SpaceAddress,
    epoch: i64,
    slot: &SpaceKeySlot,
    account: &PeerAddress,
    encryption_key: &KexKeyPair,
) -> Result<SpaceSecrets> {
    let sealed = SealedKey {
        recipient: account.clone(),
        encapsulation: slot.encapsulation.clone(),
        wrapped_key: slot.wrapped_key.clone(),
    };
    let context = slot_context(space, epoch, &slot.tag);
    let payload = sealed.unseal(labels(space.kind()).seal, &context, encryption_key)?;
    let mut r = LpReader::new(&payload);
    let (named, member, admin) = (r.int()?, r.lp()?, r.lp()?);
    let manages = r.int()? == 1;
    if r.has_remaining()
        || named != epoch
        || member.len() != SECRET_LENGTH
        || admin.len() != SECRET_LENGTH
    {
        return Err(Error::crypto("malformed key slot"));
    }
    Ok(SpaceSecrets {
        epoch,
        member: member.into(),
        admin: manages.then(|| admin.into()),
    })
}

fn beside_context(space: &SpaceAddress, epoch: i64, record_uuid: &Uuid) -> Vec<u8> {
    LpWriter::new()
        .str(&space.to_string())
        .int(epoch)
        .uuid(Some(record_uuid))
        .finish()
}

/// Seals a secret for the account a role or transfer entry names, in the entry's own record.
///
/// # Errors
///
/// Fails when `encryption_key` is not a key exchange key.
pub fn seal_beside(
    space: &SpaceAddress,
    epoch: i64,
    record_uuid: &Uuid,
    account: &PeerAddress,
    encryption_key: &TypedKey,
    secret: &[u8],
) -> Result<SealedKey> {
    let context = beside_context(space, epoch, record_uuid);
    SealedKey::seal(
        labels(space.kind()).seal,
        &context,
        account,
        encryption_key,
        secret,
    )
}

/// Opens a secret sealed beside an entry.
///
/// # Errors
///
/// Fails when it does not open for this space, epoch and record, or is no secret.
pub fn open_beside(
    space: &SpaceAddress,
    epoch: i64,
    record_uuid: &Uuid,
    sealed: &SealedKey,
    encryption_key: &KexKeyPair,
) -> Result<Vec<u8>> {
    let context = beside_context(space, epoch, record_uuid);
    let secret = sealed.unseal(labels(space.kind()).seal, &context, encryption_key)?;
    if secret.len() != SECRET_LENGTH {
        return Err(Error::crypto("malformed secret beside an entry"));
    }
    Ok(secret)
}

/// Digest of `spacesPutKeys`.
#[must_use]
pub fn digest_put_keys(
    keys_uuid: &Uuid,
    epoch: i64,
    base: i64,
    slots: &[SpaceKeySlot],
) -> [u8; 32] {
    let w = LpWriter::new()
        .uuid(Some(keys_uuid))
        .int(epoch)
        .int(base)
        .int(slots.len() as i64);
    digest(slots.iter().fold(w, |w, s| {
        w.lp(&s.tag).lp(&s.encapsulation).lp(&s.wrapped_key)
    }))
}

/// Digest of `spacesGetKeys`.
#[must_use]
pub fn digest_get_keys(epoch: i64, tags: &[Vec<u8>]) -> [u8; 32] {
    let w = LpWriter::new().int(epoch).int(tags.len() as i64);
    digest(tags.iter().fold(w, |w, tag| w.lp(tag)))
}

/// A private space's name: the hash of its domain, nonce and first keys.
#[must_use]
pub fn name(
    kind: SpaceType,
    domain: &str,
    nonce: &[u8],
    access: &TypedKey,
    admin: &TypedKey,
) -> String {
    hex::encode(hash(
        &LpWriter::label(labels(kind).name)
            .str(domain)
            .lp(nonce)
            .key(Some(access))
            .key(Some(admin))
            .finish(),
    ))
}

/// The bytes a membership proof signs.
#[must_use]
pub fn proof_input(
    space: &SpaceAddress,
    epoch: i64,
    session: &Uuid,
    method: &str,
    digest: &[u8],
    time: i64,
) -> Vec<u8> {
    LpWriter::label(labels(space.kind()).access)
        .str(&space.to_string())
        .int(epoch)
        .uuid(Some(session))
        .str(method)
        .lp(digest)
        .int(time)
        .finish()
}

/// A membership proof with the access or admin key.
#[must_use]
pub fn prove(
    key: &SigningKeyPair,
    admin: bool,
    space: &SpaceAddress,
    epoch: i64,
    session: &Uuid,
    method: &str,
    digest: &[u8],
) -> SpaceProof {
    let time = now_ms();
    SpaceProof {
        epoch,
        admin,
        time,
        signature: key
            .sign(&proof_input(space, epoch, session, method, digest, time))
            .into(),
        owner: false,
    }
}

/// A proof that the caller holds the space's owner key.
#[must_use]
pub fn prove_owner(
    owner_key: &SigningKeyPair,
    space: &SpaceAddress,
    epoch: i64,
    session: &Uuid,
    method: &str,
    digest: &[u8],
) -> SpaceProof {
    let time = now_ms();
    SpaceProof {
        epoch,
        admin: false,
        time,
        signature: owner_key
            .sign(&proof_input(space, epoch, session, method, digest, time))
            .into(),
        owner: true,
    }
}

/// Digest of a proved call's arguments.
#[must_use]
pub fn digest(arguments: LpWriter) -> [u8; 32] {
    hash(&arguments.finish())
}

/// Digest of `spacesCreate`.
#[must_use]
pub fn digest_create(
    nonce: &[u8],
    access: &TypedKey,
    admin: &TypedKey,
    owner: &TypedKey,
) -> [u8; 32] {
    digest(
        LpWriter::new()
            .lp(nonce)
            .key(Some(access))
            .key(Some(admin))
            .key(Some(owner)),
    )
}

/// Digest of `spacesSetPolicy`.
#[must_use]
pub fn digest_policy(
    cleanup: i64,
    picture_uuid: Option<&Uuid>,
    picture: Option<&[u8]>,
) -> [u8; 32] {
    let w = LpWriter::new()
        .int(cleanup)
        .uuid(picture_uuid)
        .bool(picture.is_some());
    digest(match picture {
        Some(sealed) => w.lp(&hash(sealed)),
        None => w,
    })
}

/// Digest of `spacesDelete`.
#[must_use]
pub fn digest_delete(space: &str) -> [u8; 32] {
    digest(LpWriter::new().str(space))
}

/// Digest of `spacesSetOwnerKey`.
#[must_use]
pub fn digest_set_owner_key(owner: &TypedKey) -> [u8; 32] {
    digest(LpWriter::new().key(Some(owner)))
}

/// Digest of `spacesPutRecords`.
#[must_use]
pub fn digest_put(records: &[SealedRecord]) -> [u8; 32] {
    let mut w = LpWriter::new().int(records.len() as i64);
    for r in records {
        let class = if r.record_class == RecordClass::Unknown {
            RecordClass::Content
        } else {
            r.record_class
        };
        w = w
            .uuid(Some(&r.record_uuid))
            .int(r.epoch)
            .str(class.name())
            .lp(&hash(&r.sealed))
            .int(r.files.len() as i64);
        w = r.files.iter().fold(w, |w, file| w.uuid(Some(file)));
    }
    digest(w)
}

/// Digest of `spacesGetRecords`.
#[must_use]
pub fn digest_get(after: i64, limit: i32) -> [u8; 32] {
    digest(LpWriter::new().int(after).int(limit as i64))
}

/// Digest of `spacesRekey`.
#[must_use]
pub fn digest_rekey(
    epoch: i64,
    access: &TypedKey,
    admin: &TypedKey,
    keys_uuid: &Uuid,
    seen: i64,
    records: &[SealedRecord],
) -> [u8; 32] {
    digest(
        LpWriter::new()
            .int(epoch)
            .key(Some(access))
            .key(Some(admin))
            .uuid(Some(keys_uuid))
            .int(seen)
            .lp(&digest_put(records)),
    )
}

/// Digest of `spacesDeleteRecords`.
#[must_use]
pub fn digest_purge(record_uuids: &[Uuid]) -> [u8; 32] {
    let mut w = LpWriter::new().int(record_uuids.len() as i64);
    for u in record_uuids {
        w = w.uuid(Some(u));
    }
    digest(w)
}

/// Digest of a call naming a container.
#[must_use]
pub fn digest_container(value: &str) -> [u8; 32] {
    digest(LpWriter::new().str(value))
}

fn record_aad(space: &SpaceAddress, epoch: i64, record_uuid: &Uuid) -> Vec<u8> {
    LpWriter::label(labels(space.kind()).content)
        .str(&space.to_string())
        .int(epoch)
        .uuid(Some(record_uuid))
        .finish()
}

fn link_aad(space: &SpaceAddress, epoch: i64, record_uuid: &Uuid) -> Vec<u8> {
    LpWriter::label(label::EPOCH_CHAIN)
        .str(&space.to_string())
        .int(epoch)
        .uuid(Some(record_uuid))
        .finish()
}

/// Seals a record's bytes under an epoch's content key.
///
/// # Errors
///
/// Fails when the content key is not 32 bytes.
pub fn seal_bytes(
    content_key: &[u8],
    space: &SpaceAddress,
    epoch: i64,
    record_uuid: &Uuid,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    seal(
        &record_key(space.kind(), content_key, record_uuid),
        &pad(plaintext),
        &record_aad(space, epoch, record_uuid),
    )
}

/// Opens a record's bytes.
///
/// # Errors
///
/// Fails when the bytes do not open with this key for this space, epoch and record.
pub fn open_bytes(
    content_key: &[u8],
    space: &SpaceAddress,
    epoch: i64,
    record_uuid: &Uuid,
    sealed: &[u8],
) -> Result<Vec<u8>> {
    unpad(&unseal(
        &record_key(space.kind(), content_key, record_uuid),
        sealed,
        &record_aad(space, epoch, record_uuid),
    )?)
}

/// Seals the link from an epoch to the previous epoch's member secret.
///
/// # Errors
///
/// Fails when the content key is not 32 bytes.
pub fn seal_link(
    content_key: &[u8],
    space: &SpaceAddress,
    epoch: i64,
    record_uuid: &Uuid,
    previous: &SpaceSecrets,
) -> Result<Vec<u8>> {
    let payload = LpWriter::new()
        .int(previous.epoch)
        .lp(&previous.member)
        .finish();
    seal(
        &record_key(space.kind(), content_key, record_uuid),
        &pad(&payload),
        &link_aad(space, epoch, record_uuid),
    )
}

/// Opens an epoch link: the previous epoch's member secret.
///
/// # Errors
///
/// Fails when the link does not open with this key for this space, epoch and record, or is malformed.
pub fn open_link(
    content_key: &[u8],
    space: &SpaceAddress,
    epoch: i64,
    record_uuid: &Uuid,
    sealed: &[u8],
) -> Result<SpaceSecrets> {
    let payload = unpad(&unseal(
        &record_key(space.kind(), content_key, record_uuid),
        sealed,
        &link_aad(space, epoch, record_uuid),
    )?)?;
    let malformed = || Error::crypto("Malformed epoch link");
    let mut r = LpReader::new(&payload);
    let previous = r.int().map_err(|_| malformed())?;
    let member = r.lp().map_err(|_| malformed())?.to_vec();
    if r.has_remaining() || previous < 1 || previous >= epoch || member.len() != SECRET_LENGTH {
        return Err(malformed());
    }
    Ok(SpaceSecrets {
        epoch: previous,
        member: member.into(),
        admin: None,
    })
}

/// Seals a private board record.
///
/// # Errors
///
/// Fails when the record does not encode, or the content key is not 32 bytes.
pub fn seal_board_record(
    content_key: &[u8],
    board: &SpaceAddress,
    epoch: i64,
    record_uuid: &Uuid,
    record: &BoardRecord,
) -> Result<Vec<u8>> {
    seal_bytes(
        content_key,
        board,
        epoch,
        record_uuid,
        &encode_typed(Encoding::Msgpack, record)?,
    )
}

/// Opens a private board record.
///
/// # Errors
///
/// Fails as [`open_bytes`] does, or when the bytes are not a board record.
pub fn open_board_record(
    content_key: &[u8],
    board: &SpaceAddress,
    epoch: i64,
    record_uuid: &Uuid,
    sealed: &[u8],
) -> Result<BoardRecord> {
    decode_typed(
        Encoding::Msgpack,
        &open_bytes(content_key, board, epoch, record_uuid, sealed)?,
    )
    .map_err(|_| Error::crypto("Malformed board record"))
}

/// Seals a private chat record.
///
/// # Errors
///
/// Fails when the record does not encode, or the content key is not 32 bytes.
pub fn seal_chat_record(
    content_key: &[u8],
    chat: &SpaceAddress,
    epoch: i64,
    record_uuid: &Uuid,
    record: &ChatRecord,
) -> Result<Vec<u8>> {
    seal_bytes(
        content_key,
        chat,
        epoch,
        record_uuid,
        &encode_typed(Encoding::Msgpack, record)?,
    )
}

/// Opens a private chat record.
///
/// # Errors
///
/// Fails as [`open_bytes`] does, or when the bytes are not a chat record.
pub fn open_chat_record(
    content_key: &[u8],
    chat: &SpaceAddress,
    epoch: i64,
    record_uuid: &Uuid,
    sealed: &[u8],
) -> Result<ChatRecord> {
    decode_typed(
        Encoding::Msgpack,
        &open_bytes(content_key, chat, epoch, record_uuid, sealed)?,
    )
    .map_err(|_| Error::crypto("Malformed chat record"))
}

fn rekey_check(chat_uuid: &Uuid, epoch: i64, secret: &[u8]) -> [u8; 32] {
    let input = LpWriter::label(label::CHAT_REKEY)
        .uuid(Some(chat_uuid))
        .int(epoch)
        .lp(secret);
    hash(&input.finish())
}

fn rekey_context(chat_uuid: &Uuid, epoch: i64, generation: i64) -> Vec<u8> {
    LpWriter::new()
        .uuid(Some(chat_uuid))
        .int(epoch)
        .int(generation)
        .finish()
}

/// Seals the secret that starts a direct chat's epoch to one account's generation.
///
/// # Errors
///
/// Fails when the generation's key is not a key exchange key.
pub fn seal_rekey(
    chat_uuid: &Uuid,
    epoch: i64,
    account: &PeerAddress,
    generation: &Generation,
    secret: &[u8],
) -> Result<ChatRekeySeal> {
    let context = rekey_context(chat_uuid, epoch, generation.number);
    let key = &generation.encryption_key;
    Ok(ChatRekeySeal {
        generation: generation.number,
        seal: SealedKey::seal(label::CHAT_REKEY, &context, account, key, secret)?,
        check: rekey_check(chat_uuid, epoch, secret).to_vec().into(),
    })
}

/// Opens a rekey's secret with the key pair of the generation it is sealed to.
///
/// # Errors
///
/// Fails when the seal does not open, or holds another secret than its check names.
pub fn open_rekey(
    chat_uuid: &Uuid,
    epoch: i64,
    seal: &ChatRekeySeal,
    encryption_key: &KexKeyPair,
) -> Result<Vec<u8>> {
    let context = rekey_context(chat_uuid, epoch, seal.generation);
    let secret = seal
        .seal
        .unseal(label::CHAT_REKEY, &context, encryption_key)?;
    if secret.len() != KEY_LENGTH
        || !super::ct_eq(&rekey_check(chat_uuid, epoch, &secret), &seal.check)
    {
        return Err(Error::crypto("malformed rekey secret"));
    }
    Ok(secret)
}

/// The key of a direct chat's epoch, from the key before it and the secret a rekey carried.
#[must_use]
pub fn rekey(current: &[u8], chat_uuid: &Uuid, epoch: i64, secret: &[u8]) -> [u8; 32] {
    let context = LpWriter::new().uuid(Some(chat_uuid)).int(epoch).finish();
    derive_key(label::CHAT_REKEY, &context, &[current, secret].concat())
}

/// A new direct chat key.
#[must_use]
pub fn generate_chat_key() -> [u8; 32] {
    super::random32()
}

const DIRECT_EVENT: &str = "objects/chats.capnp:DirectEvent";
const CHAT_TYPING: &str = "objects/chats.capnp:ChatTyping";
const MAX_PLAINTEXT: usize = MAX_UNPACKED;

fn event_aad(chat_uuid: &Uuid, event_uuid: &Uuid, epoch: i64) -> Vec<u8> {
    LpWriter::label(label::CHAT_EVENT)
        .uuid(Some(chat_uuid))
        .uuid(Some(event_uuid))
        .int(epoch)
        .finish()
}

/// Seals a direct chat event.
///
/// # Errors
///
/// Fails when the event does not encode, or the chat key is not 32 bytes.
pub fn seal_event(
    chat_key: &[u8],
    chat_uuid: &Uuid,
    epoch: i64,
    event: &DirectEvent,
) -> Result<ChatEnvelope> {
    let event_uuid = super::uuid_v7();
    let sealed = seal(
        chat_key,
        &pad(&crate::encoding::schema::encode_typed(DIRECT_EVENT, event)?),
        &event_aad(chat_uuid, &event_uuid, epoch),
    )?;
    Ok(ChatEnvelope {
        chat_uuid: *chat_uuid,
        event_uuid,
        epoch,
        sealed: sealed.into(),
        seq: 0,
    })
}

/// Opens a direct chat event.
///
/// # Errors
///
/// Fails when the envelope does not open with the chat key, or does not hold a direct event.
pub fn open_event(chat_key: &[u8], envelope: &ChatEnvelope) -> Result<DirectEvent> {
    let plaintext = unpad(&unseal(
        chat_key,
        &envelope.sealed,
        &event_aad(&envelope.chat_uuid, &envelope.event_uuid, envelope.epoch),
    )?)?;
    crate::encoding::schema::decode_typed(DIRECT_EVENT, &plaintext, MAX_PLAINTEXT)
        .map_err(|_| Error::crypto("Malformed chat event"))
}

fn signal_aad(chat: &str, epoch: i64) -> Vec<u8> {
    LpWriter::label(label::CHAT_SIGNAL)
        .str(chat)
        .int(epoch)
        .finish()
}

/// Seals a typing notice: `u64_be(epoch) || sealed`.
///
/// # Errors
///
/// Fails when the notice does not encode, or the key is not 32 bytes.
pub fn seal_signal(key: &[u8], chat: &str, epoch: i64, signal: &ChatTyping) -> Result<Vec<u8>> {
    let sealed = seal(
        key,
        &pad(&crate::encoding::schema::encode_typed(CHAT_TYPING, signal)?),
        &signal_aad(chat, epoch),
    )?;
    let mut out = epoch.to_be_bytes().to_vec();
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// The epoch a sealed signal names.
///
/// # Errors
///
/// Fails when the signal is too short to name an epoch and hold anything.
pub fn signal_epoch(sealed: &[u8]) -> Result<i64> {
    match sealed.split_first_chunk() {
        Some((epoch, rest)) if !rest.is_empty() => Ok(i64::from_be_bytes(*epoch)),
        _ => Err(Error::crypto("Malformed chat signal")),
    }
}

/// Opens a typing notice.
///
/// # Errors
///
/// Fails when the signal does not open with the key for this chat and its epoch, or does not hold a typing notice.
pub fn open_signal(key: &[u8], chat: &str, sealed: &[u8]) -> Result<ChatTyping> {
    let epoch = signal_epoch(sealed)?;
    let plaintext = unpad(&unseal(key, &sealed[8..], &signal_aad(chat, epoch))?)?;
    crate::encoding::schema::decode_typed(CHAT_TYPING, &plaintext, MAX_PLAINTEXT)
        .map_err(|_| Error::crypto("Malformed chat signal"))
}

/// The bytes a content signature signs (portable files).
#[must_use]
pub fn content_signature_input(
    author: &PeerAddress,
    sha256: &[u8],
    time: i64,
    signer: &TypedKey,
) -> Vec<u8> {
    LpWriter::label(label::CONTENT_SIGNATURE)
        .str(&author.to_string())
        .lp(sha256)
        .int(time)
        .key(Some(signer))
        .finish()
}

/// Signs content as an author's session.
#[must_use]
pub fn sign_content(
    author: &PeerAddress,
    session: &SigningKeyPair,
    content: &[u8],
    time: i64,
) -> Vec<u8> {
    session.sign(&content_signature_input(
        author,
        &hash(content),
        time,
        session.public_key(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::{ChatContent, ChatMessage, ChatMessageType, Signed};

    #[test]
    fn records_links_events_and_signals_round_trip() {
        let (nonce, secret) = (generate_nonce(), generate_secret());
        let access = access_key(SpaceType::Chat, &nonce, 1, &secret);
        let admin = admin_key(SpaceType::Chat, &nonce, 1, &secret);
        let space = SpaceAddress::chat(
            &name(
                SpaceType::Chat,
                "coffee.com",
                &nonce,
                access.public_key(),
                admin.public_key(),
            ),
            "coffee.com",
        )
        .unwrap();
        assert!(space.is_private());
        let key = content_key(SpaceType::Chat, &nonce, 2, &secret);
        let record = Uuid::now_v7();
        let link = seal_link(
            &key,
            &space,
            2,
            &record,
            &SpaceSecrets {
                epoch: 1,
                member: secret.clone().into(),
                admin: None,
            },
        )
        .unwrap();
        assert_eq!(
            open_link(&key, &space, 2, &record, &link).unwrap().member.0,
            secret
        );
        assert!(open_link(&key, &space, 3, &record, &link).is_err());

        let session = SigningKeyPair::generate();
        let author = PeerAddress::parse("alice@coffee.com").unwrap();
        let content = ChatContent::text("hello");
        let message = ChatMessage::create(
            &space.to_string(),
            &author,
            ChatMessageType::Message,
            None,
            None,
            Some(&content),
            &session,
        )
        .unwrap();
        let sealed = seal_chat_record(
            &key,
            &space,
            2,
            &record,
            &ChatRecord {
                message: Some(message.clone()),
                content: Some(content),
                ..Default::default()
            },
        )
        .unwrap();
        let opened = open_chat_record(&key, &space, 2, &record, &sealed).unwrap();
        assert!(opened.message.as_ref().unwrap().verify_signature());
        assert!(message.matches_content(opened.content.as_ref()));

        let chat_uuid = Uuid::now_v7();
        let event = DirectEvent {
            message,
            content: Some(ChatContent::text("hi")),
        };
        let envelope = seal_event(&key, &chat_uuid, 1, &event).unwrap();
        assert_eq!(open_event(&key, &envelope).unwrap(), event);

        let typing = ChatTyping::create("direct:x", &author, "typing", &session);
        let signal = seal_signal(&key, "direct:x", 7, &typing).unwrap();
        assert_eq!(signal_epoch(&signal).unwrap(), 7);
        assert_eq!(open_signal(&key, "direct:x", &signal).unwrap(), typing);
    }

    #[test]
    fn derived_values_follow_the_spec() {
        // Specification test vectors
        let seq = |from: u8| -> [u8; 32] { std::array::from_fn(|i| from + i as u8) };
        let nonce: [u8; 16] = std::array::from_fn(|i| i as u8);
        let record = Uuid::from_bytes(nonce);
        let alice = PeerAddress::parse("alice@example.com").unwrap();
        let group = SpaceAddress::chat("group", "example.com").unwrap();
        let kind = SpaceType::Chat;
        let content = content_key(kind, &nonce, 1, &seq(0));
        let key = TypedKey::new(crate::crypto::Algorithm::MlDsa65, vec![0; 1952]).unwrap();
        let raw = |pair: SigningKeyPair| hash(pair.public_key().raw());
        for (value, expected) in [
            (
                content,
                "829da1fcdd39a90e787cf98c00626ab0a989346b7a163805f8c5e5e656c026a7",
            ),
            (
                record_key(kind, &content, &record),
                "b999e59990b28f957497c617c3707958e55370c189c46d290dd3816f5992f269",
            ),
            (
                signal_key(kind, &nonce, 1, &seq(0)),
                "4eef2a1b1385b29c947adb839e39bde4f7c323c48fc75effd0935857d7f2677a",
            ),
            (
                stream_next(&stream_start(&group), &record, &seq(0)),
                "f15e2fc80012251a351d120da876f6b469909d177c5d1c510e5915306f66e81f",
            ),
            (
                raw(access_key(kind, &nonce, 1, &seq(0))),
                "18b49cc61826e5b161746c9483ad6084405974eec46108f550268c9a217761b2",
            ),
            (
                raw(admin_key(kind, &nonce, 1, &seq(32))),
                "a4d04c1a0a536e0e4760a1858df72ecc5756afb5f3017b25de431fda8e9ac65f",
            ),
            (
                raw(owner_key(kind, &nonce, &seq(64))),
                "b291d5f80c2e92f062e344f07e84b4bded6f56a8849b7363e44031081f9bad14",
            ),
            (
                space_head(&group, 3, &seq(0)),
                "ac43e1d7eb8747c46d9a1f1580c73d195fdc5a2e2e7c7985bef53ed03446d833",
            ),
            (
                rekey(&seq(0), &record, 2, &seq(32)),
                "43b6ba03eacef0a78b3ea795a60bcd6c5df924aeaf35343acf24fd7e436265a9",
            ),
            (
                rekey_check(&record, 2, &seq(32)),
                "c655549dc39380cdc3ecc486286117da7c52c203d7617cdc1d83e038f95dc22d",
            ),
        ] {
            assert_eq!(hex::encode(value), expected);
        }
        assert_eq!(
            hex::encode(slot_tag(kind, &nonce, 2, &seq(0), &alice, 1)),
            "528029c525414ce8376fe223b17a5279"
        );
        assert_eq!(
            name(kind, "example.com", &nonce, &key, &key),
            "4d7c957b124be9be9559091878f7576395e8661c4034475cc7a3ec08686a2703"
        );
    }

    #[test]
    fn direct_chat_seals_follow_the_spec() {
        // Specification test vectors
        let seq = |from: u8| -> [u8; 32] { std::array::from_fn(|i| from + i as u8) };
        let chat = Uuid::from_bytes(std::array::from_fn(|i| i as u8));
        let keys = KexKeyPair::from_seed(&seq(32));
        let (encapsulation, _) =
            KexKeyPair::encapsulate_with(keys.public_key(), &seq(64), &seq(96)).unwrap();
        use crate::encoding::Bytes;
        let bytes = |hex: &str| Bytes(hex::decode(hex).unwrap());
        let seal = ChatRekeySeal {
            generation: 1,
            seal: SealedKey {
                recipient: PeerAddress::parse("alice@example.com").unwrap(),
                encapsulation: Bytes(encapsulation),
                wrapped_key: bytes(
                    "81737d2e5abc1413031ca9fb4e75d1d6df0484cbbd517a5dbcc8a574f7f1d4d3a2546705f8ee5e0153e2025b7e344892",
                ),
            },
            check: bytes("c655549dc39380cdc3ecc486286117da7c52c203d7617cdc1d83e038f95dc22d"),
        };
        assert_eq!(open_rekey(&chat, 2, &seal, &keys).unwrap(), seq(32));
        assert!(open_rekey(&chat, 3, &seal, &keys).is_err());
        let nonce: [u8; 12] = std::array::from_fn(|i| i as u8);
        let sealed =
            crate::crypto::encrypt(&seq(0), &nonce, &pad(b"hi"), &event_aad(&chat, &chat, 1))
                .unwrap();
        assert_eq!(
            hex::encode(hash(&[nonce.as_slice(), &sealed].concat())),
            "d52078751391b685e39dd5e2312d56de9ce17b8740517550800178b8782dd29e"
        );
    }

    #[test]
    fn slots_and_seals_beside_open_only_in_place() {
        let (pair, other) = (KexKeyPair::generate(), KexKeyPair::generate());
        let alice = PeerAddress::parse("alice@example.com").unwrap();
        let space = SpaceAddress::chat(&"ab".repeat(32), "example.com").unwrap();
        let secrets = SpaceSecrets {
            epoch: 2,
            member: vec![1; 32].into(),
            admin: None,
        };
        let tag = slot_tag(SpaceType::Chat, &[0; 16], 2, &[9; 32], &alice, 1);
        let slot = seal_slot(&space, tag, &alice, pair.public_key(), &secrets).unwrap();
        assert!(slot.is_well_formed());
        assert_eq!(open_slot(&space, 2, &slot, &alice, &pair).unwrap(), secrets);
        assert!(open_slot(&space, 3, &slot, &alice, &pair).is_err());
        assert!(open_slot(&space, 2, &slot, &alice, &other).is_err());
        let record = Uuid::now_v7();
        let beside = seal_beside(&space, 2, &record, &alice, pair.public_key(), &[3; 32]).unwrap();
        assert_eq!(
            open_beside(&space, 2, &record, &beside, &pair).unwrap(),
            [3; 32]
        );
        assert!(open_beside(&space, 2, &Uuid::now_v7(), &beside, &pair).is_err());
    }

    #[test]
    fn epoch_keys_match_only_their_secrets() {
        let nonce = generate_nonce();
        let secrets = |epoch, member: &[u8], admin: Option<&[u8]>| SpaceSecrets {
            epoch,
            member: crate::encoding::Bytes(member.to_vec()),
            admin: admin.map(|a| crate::encoding::Bytes(a.to_vec())),
        };
        let (member, admin) = (generate_secret(), generate_secret());
        let real = secrets(3, &member, Some(&admin));
        let committed = epoch_keys_of(SpaceType::Chat, &nonce, &real).unwrap();
        assert_eq!(epoch_of(&committed), 3);
        assert!(matches(SpaceType::Chat, &nonce, &real, Some(&committed)));
        assert!(matches(
            SpaceType::Chat,
            &nonce,
            &secrets(3, &member, None),
            Some(&committed)
        ));
        // A swapped member or administrator secret, another epoch, another type or no commitment never match
        assert!(!matches(
            SpaceType::Chat,
            &nonce,
            &secrets(3, &generate_secret(), None),
            Some(&committed)
        ));
        assert!(!matches(
            SpaceType::Chat,
            &nonce,
            &secrets(3, &member, Some(&generate_secret())),
            Some(&committed)
        ));
        assert!(!matches(
            SpaceType::Chat,
            &nonce,
            &secrets(4, &member, Some(&admin)),
            Some(&committed)
        ));
        assert!(!matches(SpaceType::Board, &nonce, &real, Some(&committed)));
        assert!(!matches(SpaceType::Chat, &nonce, &real, None));
        assert_eq!(epoch_of(&[0; 5]), -1);
    }
}
