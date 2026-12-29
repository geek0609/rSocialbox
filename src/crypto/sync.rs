//! Root secrets, generations, key boxes and the sync store's record sealing.

use super::{
    KexKeyPair, SealedKey, SigningKeyPair, TypedKey, derive_key, hmac, pad, random_bytes, seal,
    unpad, unseal,
};
use crate::encoding::{Bytes, LpReader, LpWriter};
use crate::error::{Error, Result};
use crate::objects::{AccountLogEntry, AccountState, KeyBox, PeerAddress, RootLink};
use crate::protocol::label;
use std::collections::{BTreeMap, HashMap};

/// The length of a root or vault secret, in bytes.
pub const ROOT_SECRET_LENGTH: usize = 32;
/// Exact wrapped length of a key box: `int(g) || lp(root) || lp(vault)` plus the tag.
pub const KEY_BOX_LENGTH: usize = 12 + 2 * (4 + ROOT_SECRET_LENGTH) + 16;
/// The longest sealed list of sync heads a root link carries.
pub const MAX_HEADS_LENGTH: usize = 65_536;

/// The heads of sync collections at the start of a generation, by collection.
pub type SyncHeads = BTreeMap<String, i64>;

/// A generation's two secrets. The root secret unwinds to older ones, the vault secret, whose keys open mail, does not.
#[derive(Clone, PartialEq, Eq)]
pub struct Secrets {
    /// The root secret.
    pub root: Vec<u8>,
    /// The vault secret.
    pub vault: Vec<u8>,
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secrets").finish_non_exhaustive()
    }
}

impl Secrets {
    /// Two fresh, independent secrets.
    #[must_use]
    pub fn generate() -> Self {
        Self {
            root: generate_root_secret(),
            vault: random_bytes(ROOT_SECRET_LENGTH),
        }
    }

    /// A fresh root secret with the vault secret derived from it, for bots, which replace no vault.
    #[must_use]
    pub fn chained(address: &PeerAddress, generation: i64) -> Self {
        let root = generate_root_secret();
        let vault = chained_vault(address, generation, &root).to_vec();
        Self { root, vault }
    }
}

/// A fresh root secret.
#[must_use]
pub fn generate_root_secret() -> Vec<u8> {
    random_bytes(ROOT_SECRET_LENGTH)
}

fn generation_context(address: &PeerAddress, generation: i64) -> Vec<u8> {
    LpWriter::new()
        .str(&address.to_string())
        .int(generation)
        .finish()
}

/// The vault secret a bot's generation derives from its root secret.
#[must_use]
pub fn chained_vault(address: &PeerAddress, generation: i64, root: &[u8]) -> [u8; 32] {
    derive_key(
        label::CHAINED_VAULT,
        &generation_context(address, generation),
        root,
    )
}

/// What the account log says a generation's root secret answers to.
#[must_use]
pub fn root_check(address: &PeerAddress, generation: i64, root: &[u8]) -> [u8; 32] {
    derive_key(
        label::ROOT_CHECK,
        &generation_context(address, generation),
        root,
    )
}

/// The secret a generation's encryption key pair comes from. Deleting it, with the vault, makes the generation's mail
/// unreadable.
#[must_use]
pub fn delivery_secret(address: &PeerAddress, generation: i64, vault: &[u8]) -> [u8; 32] {
    derive_key(
        label::ENCRYPTION_KEY,
        &generation_context(address, generation),
        vault,
    )
}

/// The key a generation seals kept values under.
#[must_use]
pub fn keep_key(address: &PeerAddress, generation: i64, vault: &[u8]) -> [u8; 32] {
    derive_key(
        label::KEEP_KEY,
        &generation_context(address, generation),
        vault,
    )
}

/// The key of a generation's digest terms.
#[must_use]
pub fn digest_key(address: &PeerAddress, generation: i64, root: &[u8]) -> [u8; 32] {
    derive_key(
        label::SYNC_DIGEST,
        &generation_context(address, generation),
        root,
    )
}

/// A kept value sealed under the keep key of one generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptSeal {
    /// The generation.
    pub generation: i64,
    /// The sealed value.
    pub sealed: Vec<u8>,
}

fn kept_context(address: &PeerAddress, generation: i64, collection: &str, name: &str) -> Vec<u8> {
    LpWriter::label(label::KEPT_VALUE)
        .str(&address.to_string())
        .int(generation)
        .str(collection)
        .str(name)
        .finish()
}

impl KeptSeal {
    /// Seals a value for its collection and name.
    ///
    /// # Errors
    ///
    /// Fails when the keep key is not 32 bytes.
    pub fn seal(
        keep_key: &[u8],
        address: &PeerAddress,
        generation: i64,
        collection: &str,
        name: &str,
        value: &[u8],
    ) -> Result<Self> {
        let context = kept_context(address, generation, collection, name);
        Ok(Self {
            generation,
            sealed: seal(keep_key, value, &context)?,
        })
    }

    /// Opens the value.
    ///
    /// # Errors
    ///
    /// Fails when it was not sealed with this key for this account, collection and name.
    pub fn open(
        &self,
        keep_key: &[u8],
        address: &PeerAddress,
        collection: &str,
        name: &str,
    ) -> Result<Vec<u8>> {
        let context = kept_context(address, self.generation, collection, name);
        unseal(keep_key, &self.sealed, &context)
    }

    /// The value a record holds for a list of seals.
    #[must_use]
    pub fn encode(seals: &[Self]) -> Vec<u8> {
        seals
            .iter()
            .fold(LpWriter::new(), |w, s| w.int(s.generation).lp(&s.sealed))
            .finish()
    }

    /// The seals of a record's value, empty when it is malformed.
    #[must_use]
    pub fn decode(value: &[u8]) -> Vec<Self> {
        let mut reader = LpReader::new(value);
        let mut seals = Vec::new();
        while reader.has_remaining() {
            let (Ok(generation), Ok(sealed)) = (reader.int(), reader.lp()) else {
                return Vec::new();
            };
            seals.push(Self {
                generation,
                sealed: sealed.to_vec(),
            });
        }
        seals
    }
}

/// The account kex key pair derived from the account key's seed.
#[must_use]
pub fn account_kex_key_pair(address: &PeerAddress, account_key: &SigningKeyPair) -> KexKeyPair {
    KexKeyPair::derive(
        label::ACCOUNT_KEX,
        &LpWriter::new().str(&address.to_string()).finish(),
        account_key.seed(),
    )
}

/// A generation's encryption key pair, from its vault secret.
#[must_use]
pub fn encryption_key_pair(address: &PeerAddress, generation: i64, vault: &[u8]) -> KexKeyPair {
    KexKeyPair::from_seed(&delivery_secret(address, generation, vault))
}

/// A generation's sync key.
#[must_use]
pub fn sync_key(address: &PeerAddress, generation: i64, root_secret: &[u8]) -> [u8; 32] {
    derive_key(
        label::SYNC_KEY,
        &LpWriter::new()
            .str(&address.to_string())
            .int(generation)
            .finish(),
        root_secret,
    )
}

/// The stable index key, from the first generation's secret.
#[must_use]
pub fn index_key(address: &PeerAddress, first_root_secret: &[u8]) -> [u8; 32] {
    derive_key(
        label::SYNC_INDEX,
        &LpWriter::new().str(&address.to_string()).finish(),
        first_root_secret,
    )
}

/// A generation's archive key.
#[must_use]
pub fn archive_key(address: &PeerAddress, generation: i64, root_secret: &[u8]) -> [u8; 32] {
    let context = LpWriter::label(label::ARCHIVE_KEY)
        .str(&address.to_string())
        .int(generation)
        .finish();
    derive_key(label::ARCHIVE_KEY, &context, root_secret)
}

/// The record id of a collection's head, the only record with a derived id: every other one's is random.
#[must_use]
pub fn head_id(index_key: &[u8], collection: &str) -> [u8; 32] {
    hmac(
        index_key,
        &LpWriter::label(label::SYNC_INDEX).str(collection).finish(),
    )
}

fn record_aad(address: &PeerAddress, record_id: &[u8], revision: i64, generation: i64) -> Vec<u8> {
    LpWriter::label(label::SYNC_RECORD)
        .str(&address.to_string())
        .lp(record_id)
        .int(revision)
        .int(generation)
        .finish()
}

/// Where a sealed sync record lives. Its seal is bound to all of it, so a server cannot move a record to another
/// account, id, revision or generation without the record failing to open.
#[derive(Debug, Clone, Copy)]
pub struct RecordSlot<'a> {
    /// The account the record belongs to.
    pub address: &'a PeerAddress,
    /// The record's id, 32 random bytes or a head's [`head_id`].
    pub record_id: &'a [u8],
    /// The revision the record is written at.
    pub revision: i64,
    /// The key generation whose sync key seals it.
    pub generation: i64,
}

impl RecordSlot<'_> {
    fn aad(&self) -> Vec<u8> {
        record_aad(self.address, self.record_id, self.revision, self.generation)
    }
}

/// Seals a sync record's `(collection, name, value)` for its slot.
///
/// # Errors
///
/// Fails when `sync_key` is not a valid key.
pub fn seal_record(
    sync_key: &[u8],
    slot: &RecordSlot<'_>,
    collection: &str,
    name: &str,
    value: &[u8],
) -> Result<Vec<u8>> {
    let plain = pad(&LpWriter::new().str(collection).str(name).lp(value).finish());
    seal(sync_key, &plain, &slot.aad())
}

/// Opens a sync record into `(collection, name, value)`.
///
/// # Errors
///
/// Fails when the record was not sealed with `sync_key` for this slot, or does not hold the three values.
pub fn open_record(
    sync_key: &[u8],
    slot: &RecordSlot<'_>,
    sealed: &[u8],
) -> Result<(String, String, Vec<u8>)> {
    let plain = unpad(&unseal(sync_key, sealed, &slot.aad())?)?;
    let mut r = LpReader::new(&plain);
    let entry = (r.str()?.to_owned(), r.str()?.to_owned(), r.lp()?.to_vec());
    if r.has_remaining() {
        return Err(Error::crypto("malformed sync record"));
    }
    Ok(entry)
}

/// A digest term of a record revision, `HMAC(digest_key, label || lp(id) || int(rev))`.
#[must_use]
pub fn digest_term(digest_key: &[u8], record_id: &[u8], revision: i64) -> [u8; 32] {
    hmac(
        digest_key,
        &LpWriter::label(label::SYNC_DIGEST)
            .lp(record_id)
            .int(revision)
            .finish(),
    )
}

/// Adds two digests modulo 2^256 (big endian).
#[must_use]
pub fn digest_add(a: &[u8], b: &[u8]) -> [u8; 32] {
    let (a, b) = (to32(a), to32(b));
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let sum = a[i] as u16 + b[i] as u16 + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    out
}

/// Subtracts two digests modulo 2^256.
#[must_use]
pub fn digest_subtract(a: &[u8], b: &[u8]) -> [u8; 32] {
    let (a, b) = (to32(a), to32(b));
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut diff = a[i] as i16 - b[i] as i16 - borrow;
        borrow = (diff < 0) as i16;
        if diff < 0 {
            diff += 256;
        }
        out[i] = diff as u8;
    }
    out
}

fn to32(v: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let n = v.len().min(32);
    out[32 - n..].copy_from_slice(&v[v.len() - n..]);
    out
}

fn box_context(generation: i64, recipient: &TypedKey) -> Vec<u8> {
    LpWriter::new()
        .int(generation)
        .key(Some(recipient))
        .finish()
}

/// Seals a generation's secrets to a recipient.
///
/// # Errors
///
/// Fails when a secret is not 32 bytes or `recipient_kex` is not a key exchange key.
pub fn seal_key_box(
    address: &PeerAddress,
    recipient: &TypedKey,
    recipient_kex: &TypedKey,
    generation: i64,
    secrets: &Secrets,
) -> Result<KeyBox> {
    if [&secrets.root, &secrets.vault]
        .iter()
        .any(|s| s.len() != ROOT_SECRET_LENGTH)
    {
        return Err(Error::crypto("a generation's secrets are 32 bytes each"));
    }
    let payload = LpWriter::new()
        .int(generation)
        .lp(&secrets.root)
        .lp(&secrets.vault)
        .finish();
    Ok(KeyBox {
        recipient: recipient.clone(),
        generation,
        sealed: SealedKey::seal(
            label::ROOT_SECRET,
            &box_context(generation, recipient),
            address,
            recipient_kex,
            &payload,
        )?,
        chain: vec![],
    })
}

/// What a key box opens to.
#[derive(Debug, Clone)]
pub struct OpenedBox {
    /// The root secrets up to the box's generation, generation 1 first, a void generation's empty.
    pub roots: Vec<Vec<u8>>,
    /// The vault secret of the box's generation.
    pub vault: Vec<u8>,
    /// The sync heads the generation started from, empty when they were another server's.
    pub heads: SyncHeads,
}

/// A box of the current secrets with the whole chain, sealed to the account key, which a recovery opens later.
///
/// # Errors
///
/// Fails when the log has no generation or account kex key, or a live generation's secret is missing.
pub fn seal_kept_box(
    state: &AccountState,
    roots: &[Vec<u8>],
    vault: &[u8],
    heads: &SyncHeads,
) -> Result<KeyBox> {
    let missing = || Error::crypto("this session does not hold every root secret");
    let newest = state.current_generation().ok_or_else(missing)?.number;
    let root = |g: i64| {
        usize::try_from(g - 1)
            .ok()
            .and_then(|i| roots.get(i))
            .filter(|s| !s.is_empty())
            .ok_or_else(missing)
    };
    let mut chain = Vec::new();
    let mut g = newest;
    while g > 1 {
        let from = state.generation(g).ok_or_else(missing)?.chain_from;
        let none = SyncHeads::new();
        let heads = if g == newest { heads } else { &none };
        let (secret, previous) = (root(g)?, root(from)?);
        chain.push(seal_root_link(
            state.origin(),
            g,
            secret,
            previous,
            state.address(),
            heads,
        )?);
        g = from;
    }
    chain.reverse();
    let kex = state.account_kex_key().ok_or_else(missing)?;
    let secrets = Secrets {
        root: root(newest)?.clone(),
        vault: vault.to_vec(),
    };
    Ok(KeyBox {
        chain,
        ..seal_key_box(state.origin(), kex, kex, newest, &secrets)?
    })
}

/// Opens a key box and unwinds every older root secret, checking each against the log.
///
/// # Errors
///
/// Fails when the box is malformed, names a generation the log does not have or another account, does not open with
/// `kex`, or a secret does not answer to the log.
pub fn open_key_box(state: &AccountState, key_box: &KeyBox, kex: &KexKeyPair) -> Result<OpenedBox> {
    if key_box.generation < 1
        || state.generation(key_box.generation).is_none()
        || key_box.sealed.wrapped_key.len() != KEY_BOX_LENGTH
        || &key_box.sealed.recipient != state.origin()
    {
        return Err(Error::crypto("malformed key box"));
    }
    let payload = key_box.sealed.unseal(
        label::ROOT_SECRET,
        &box_context(key_box.generation, &key_box.recipient),
        kex,
    )?;
    let mut r = LpReader::new(&payload);
    if r.int()? != key_box.generation {
        return Err(Error::crypto("malformed key box"));
    }
    let newest = r.lp()?.to_vec();
    let vault = r.lp()?.to_vec();
    if r.has_remaining() {
        return Err(Error::crypto("malformed key box"));
    }
    let generation = key_box.generation;
    let logged = state.generation(generation).map(|g| &g.encryption_key);
    if vault.len() != ROOT_SECRET_LENGTH
        || logged != Some(encryption_key_pair(state.origin(), generation, &vault).public_key())
    {
        return Err(Error::crypto(format!(
            "the vault secret of generation {generation} does not match the account log"
        )));
    }
    let heads = open_heads(state, key_box, &newest)?;
    Ok(OpenedBox {
        roots: unwind(state, generation, newest, &key_box.chain)?,
        vault,
        heads,
    })
}

fn open_heads(state: &AccountState, key_box: &KeyBox, root: &[u8]) -> Result<SyncHeads> {
    let generation = key_box.generation;
    if generation == 1 {
        return Ok(SyncHeads::new());
    }
    let link = key_box.chain.iter().find(|l| l.generation == generation);
    let sealed = link
        .map(|l| &l.heads)
        .filter(|h| !h.is_empty())
        .ok_or_else(|| {
            Error::crypto(format!(
                "generation {generation} came without its sync heads"
            ))
        })?;
    let context = generation_context(state.origin(), generation);
    let key = derive_key(label::SYNC_HEADS, &context, root);
    let aad = LpWriter::label(label::SYNC_HEADS).raw(&context).finish();
    let plain = unpad(&unseal(&key, sealed, &aad)?)?;
    let mut r = LpReader::new(&plain);
    // the heads of another server's store say nothing about this one's
    let here = r.str()? == state.address().to_string();
    let mut heads = SyncHeads::new();
    for _ in 0..r.int()? {
        heads.insert(r.str()?.to_owned(), r.int()?);
    }
    Ok(if here { heads } else { SyncHeads::new() })
}

/// Seals the previous generation's root secret under the new one, with the sync heads at `home` that the generation
/// starts from.
///
/// # Errors
///
/// Fails when a secret is not 32 bytes.
pub fn seal_root_link(
    address: &PeerAddress,
    generation: i64,
    secret: &[u8],
    previous: &[u8],
    home: &PeerAddress,
    heads: &SyncHeads,
) -> Result<RootLink> {
    let context = generation_context(address, generation);
    let listed = LpWriter::new()
        .str(&home.to_string())
        .int(heads.len() as i64);
    let listed = heads
        .iter()
        .fold(listed, |w, (c, head)| w.str(c).int(*head));
    let key = derive_key(label::ROOT_CHAIN, &context, secret);
    Ok(RootLink {
        generation,
        sealed: Bytes(seal(
            &key,
            previous,
            &LpWriter::label(label::ROOT_CHAIN).raw(&context).finish(),
        )?),
        heads: Bytes(seal(
            &derive_key(label::SYNC_HEADS, &context, secret),
            &pad(&listed.finish()),
            &LpWriter::label(label::SYNC_HEADS).raw(&context).finish(),
        )?),
    })
}

/// Unwinds the secrets of generations `1..=generation` from the newest along each generation's chain, checking each
/// answers to the log.
///
/// A void generation (one a newer chain steps over) holds no secret: its place stays empty.
///
/// # Errors
///
/// Fails when a secret does not answer to its generation's logged check, or a link is missing or does not open.
pub fn unwind(
    state: &AccountState,
    generation: i64,
    newest: Vec<u8>,
    chain: &[RootLink],
) -> Result<Vec<Vec<u8>>> {
    let mut secrets = vec![Vec::new(); generation.max(0) as usize];
    let mut current = newest;
    let mut g = generation;
    while g >= 1 {
        check_secret(state, g, &current)?;
        let from = state.generation(g).map_or(g - 1, |x| x.chain_from);
        secrets[g as usize - 1] = std::mem::take(&mut current);
        if from < 1 {
            break;
        }
        let link = chain.iter().find(|l| l.generation == g).ok_or_else(|| {
            Error::crypto(format!("the root chain misses the link of generation {g}"))
        })?;
        let context = generation_context(state.origin(), g);
        current = unseal(
            &derive_key(label::ROOT_CHAIN, &context, &secrets[g as usize - 1]),
            &link.sealed,
            &LpWriter::label(label::ROOT_CHAIN).raw(&context).finish(),
        )?;
        g = from;
    }
    Ok(secrets)
}

/// Checks that every root secret answers to its generation's logged check.
///
/// # Errors
///
/// Fails at the first secret that does not answer to its generation's logged check, or when a live generation's secret is
/// missing.
pub fn verify_secrets(state: &AccountState, secrets: &[Vec<u8>]) -> Result<()> {
    // Only a void generation may be missing
    secrets
        .iter()
        .enumerate()
        .filter(|(i, s)| !s.is_empty() || state.is_live(*i as i64 + 1))
        .try_for_each(|(i, s)| check_secret(state, i as i64 + 1, s))
}

fn check_secret(state: &AccountState, number: i64, secret: &[u8]) -> Result<()> {
    match state.generation(number) {
        Some(g)
            if secret.len() == ROOT_SECRET_LENGTH
                && super::ct_eq(&root_check(state.origin(), number, secret), &g.root_check) =>
        {
            Ok(())
        }
        _ => Err(Error::crypto(format!(
            "the root secret of generation {number} does not match the account log"
        ))),
    }
}

/// A new generation ready to append: entries, key boxes, the root link and its secret.
#[derive(Debug, Clone)]
pub struct GenerationDraft {
    /// Entries to append (preceding entries, then the generation).
    pub entries: Vec<AccountLogEntry>,
    /// One box per member and one for the account kex key.
    pub boxes: Vec<KeyBox>,
    /// The root link (absent for the first generation).
    pub link: Option<RootLink>,
    /// The generation's number.
    pub number: i64,
    /// Its secrets.
    pub secrets: Secrets,
}

/// How a generation is drafted beyond its members; the default is a person's regular generation.
#[derive(Debug, Clone, Default)]
pub struct GenerationOptions {
    /// The generation whose root secret the link seals, 0 for the one before it. Only the account key names an older
    /// one, to step over generations that do not open.
    pub chain_from: i64,
    /// The keys sessions asked their boxes to be sealed to, in place of their logged ones.
    pub box_keys: HashMap<TypedKey, TypedKey>,
    /// Whether the vault secret derives from the root secret, as a bot's does.
    pub chained: bool,
    /// The sync heads the generation starts from.
    pub heads: SyncHeads,
}

/// The `generation` entry that starts `secrets` for `members`.
#[must_use]
pub fn generation_entry(
    state: &AccountState,
    address: &PeerAddress,
    secrets: &Secrets,
    members: Vec<TypedKey>,
    chain_from: i64,
    signer: &SigningKeyPair,
) -> AccountLogEntry {
    let (origin, number) = (state.origin(), state.generations().len() as i64 + 1);
    AccountLogEntry::generation(
        state,
        address,
        encryption_key_pair(origin, number, &secrets.vault)
            .public_key()
            .clone(),
        &root_check(origin, number, &secrets.root),
        members,
        chain_from,
        signer,
    )
}

/// Drafts a generation including every active session not excluded.
///
/// # Errors
///
/// Fails as [`draft_generation_with`] does.
pub fn draft_generation(
    address: &PeerAddress,
    state: &AccountState,
    preceding: Vec<AccountLogEntry>,
    exclude: &[TypedKey],
    previous_secret: Option<&[u8]>,
    signer: &SigningKeyPair,
) -> Result<GenerationDraft> {
    draft_generation_with(
        address,
        state,
        preceding,
        exclude,
        previous_secret,
        &GenerationOptions::default(),
        signer,
    )
}

/// Drafts a generation including every active session not excluded, with options.
///
/// # Errors
///
/// Fails when `preceding` does not extend the state, no active session is left, or a key box cannot be sealed.
pub fn draft_generation_with(
    address: &PeerAddress,
    state: &AccountState,
    preceding: Vec<AccountLogEntry>,
    exclude: &[TypedKey],
    previous_secret: Option<&[u8]>,
    options: &GenerationOptions,
    signer: &SigningKeyPair,
) -> Result<GenerationDraft> {
    let next = state.with(&preceding)?;
    // keys bind the origin, the entry carries the current address
    let origin = next.origin();
    let members: Vec<TypedKey> = next
        .active_sessions()
        .map(|s| s.signing_key.clone())
        .filter(|k| !exclude.contains(k))
        .collect();
    if members.is_empty() {
        return Err(Error::invalid(
            "a generation must include at least one session",
        ));
    }
    let number = next.generations().len() as i64 + 1;
    let secrets = if options.chained {
        Secrets::chained(origin, number)
    } else {
        Secrets::generate()
    };
    let current = if next.is_empty() {
        address
    } else {
        next.address()
    };
    let mut boxes = Vec::with_capacity(members.len() + 1);
    for member in &members {
        let logged = next.session(member).and_then(|s| s.kex_key.as_ref());
        let kex = options
            .box_keys
            .get(member)
            .or(logged)
            .ok_or_else(|| Error::invalid("a member has no kex key"))?;
        boxes.push(seal_key_box(origin, member, kex, number, &secrets)?);
    }
    let account_kex = next
        .account_kex_key()
        .ok_or_else(|| Error::invalid("the account has no kex key"))?;
    boxes.push(seal_key_box(
        origin,
        account_kex,
        account_kex,
        number,
        &secrets,
    )?);
    let link = previous_secret
        .map(|p| seal_root_link(origin, number, &secrets.root, p, current, &options.heads))
        .transpose()?;
    let mut entries = preceding;
    entries.push(generation_entry(
        &next,
        current,
        &secrets,
        members,
        options.chain_from,
        signer,
    ));
    Ok(GenerationDraft {
        entries,
        boxes,
        link,
        number,
        secrets,
    })
}

/// The root secrets a session holds, generation 1 first, and the archive keys derived from them. A void generation
/// (stepped over by the account key) holds no secret, so its place is empty.
#[derive(Debug, Clone, Default)]
pub struct KeyRing {
    address: Option<PeerAddress>,
    secrets: Vec<Vec<u8>>,
    vaults: BTreeMap<i64, Vec<u8>>,
    archive_keys: BTreeMap<i64, Vec<u8>>,
}

impl KeyRing {
    /// A ring of an account's root secrets, the vault secrets not yet deleted, and kept archive keys (`None` entries
    /// unknown).
    #[must_use]
    pub fn new(
        address: Option<PeerAddress>,
        secrets: Vec<Vec<u8>>,
        vaults: BTreeMap<i64, Vec<u8>>,
        archive_keys: Vec<Option<Vec<u8>>>,
    ) -> Self {
        let archive_keys = archive_keys
            .into_iter()
            .enumerate()
            .filter_map(|(i, k)| k.map(|k| (i as i64 + 1, k)))
            .collect();
        Self {
            address,
            secrets,
            vaults,
            archive_keys,
        }
    }

    /// Takes a longer list of root secrets, and the vault secret of the newest of them.
    pub fn update(&mut self, secrets: Vec<Vec<u8>>, vault: Option<Vec<u8>>) {
        if let Some(vault) = vault {
            self.vaults.insert(secrets.len() as i64, vault);
        }
        if secrets.len() > self.secrets.len() {
            self.secrets = secrets;
        }
    }

    /// The newest generation held.
    #[must_use]
    pub fn generation(&self) -> i64 {
        self.secrets.len() as i64
    }

    /// The root secrets of every generation, oldest first.
    #[must_use]
    pub fn secrets(&self) -> &[Vec<u8>] {
        &self.secrets
    }

    /// The account's origin, which every key derived from its secrets binds.
    ///
    /// # Errors
    ///
    /// Fails for an anonymous session, which holds no root secrets.
    pub fn address(&self) -> Result<&PeerAddress> {
        self.address
            .as_ref()
            .ok_or_else(|| Error::invalid("anonymous sessions hold no root secrets"))
    }

    /// A generation's secret.
    ///
    /// # Errors
    ///
    /// Fails when the ring does not hold that generation's secret.
    pub fn secret(&self, generation: i64) -> Result<&[u8]> {
        (generation >= 1)
            .then(|| self.secrets.get(generation as usize - 1))
            .flatten()
            .filter(|s| !s.is_empty())
            .map(Vec::as_slice)
            .ok_or_else(|| {
                Error::crypto(format!(
                    "this session does not hold the root secret of generation {generation}"
                ))
            })
    }

    /// A generation's sync key.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::address`] and [`Self::secret`] do.
    pub fn sync_key(&self, generation: i64) -> Result<[u8; 32]> {
        Ok(sync_key(
            self.address()?,
            generation,
            self.secret(generation)?,
        ))
    }

    /// A generation's vault secret: the one kept, or a bot's, which its root secret gives.
    fn vault(&self, generation: i64) -> Result<Vec<u8>> {
        match self.vaults.get(&generation) {
            Some(vault) => Ok(vault.clone()),
            None => {
                let root = self.secret(generation)?;
                Ok(chained_vault(self.address()?, generation, root).to_vec())
            }
        }
    }

    /// Whether the ring holds a generation's vault secret.
    #[must_use]
    pub fn has_vault(&self, generation: i64) -> bool {
        self.vaults.contains_key(&generation)
    }

    /// The vault secrets held, by generation.
    #[must_use]
    pub fn vaults(&self) -> &BTreeMap<i64, Vec<u8>> {
        &self.vaults
    }

    /// Deletes the vault secrets of replaced generations, once the values they seal are kept another way.
    pub fn forget_older_vaults(&mut self) {
        self.vaults = self.vaults.split_off(&self.generation());
    }

    /// A generation's keep key.
    ///
    /// # Errors
    ///
    /// Fails when the ring holds neither secret of the generation.
    pub fn keep_key(&self, generation: i64) -> Result<[u8; 32]> {
        Ok(keep_key(
            self.address()?,
            generation,
            &self.vault(generation)?,
        ))
    }

    /// The secret of a generation's encryption key pair.
    ///
    /// # Errors
    ///
    /// Fails when the ring holds neither secret of the generation.
    pub fn delivery_secret(&self, generation: i64) -> Result<[u8; 32]> {
        Ok(delivery_secret(
            self.address()?,
            generation,
            &self.vault(generation)?,
        ))
    }

    /// A generation's digest key.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::address`] and [`Self::secret`] do.
    pub fn digest_key(&self, generation: i64) -> Result<[u8; 32]> {
        Ok(digest_key(
            self.address()?,
            generation,
            self.secret(generation)?,
        ))
    }

    /// The index key.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::address`] and [`Self::secret`] do, for generation 1.
    pub fn index_key(&self) -> Result<[u8; 32]> {
        Ok(index_key(self.address()?, self.secret(1)?))
    }

    /// The newest generation with an archive key.
    #[must_use]
    pub fn archive_generation(&self) -> i64 {
        self.generation()
            .max(self.archive_keys.keys().next_back().copied().unwrap_or(0))
    }

    /// A generation's archive key.
    ///
    /// # Errors
    ///
    /// Fails when the ring holds neither the generation's secret nor its archive key.
    pub fn archive_key(&mut self, generation: i64) -> Result<Vec<u8>> {
        if let Ok(secret) = self.secret(generation) {
            let secret = secret.to_vec();
            let key = archive_key(self.address()?, generation, &secret).to_vec();
            self.archive_keys.insert(generation, key.clone());
            return Ok(key);
        }
        self.archive_keys.get(&generation).cloned().ok_or_else(|| {
            Error::crypto(format!(
                "this session does not hold the archive key of generation {generation}"
            ))
        })
    }

    /// Every archive key, `None` where unknown.
    pub fn archive_keys(&mut self) -> Vec<Option<Vec<u8>>> {
        (1..=self.archive_generation())
            .map(|g| self.archive_key(g).ok())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::AccountLogEntryType;

    struct Account {
        address: PeerAddress,
        key: SigningKeyPair,
        kex: KexKeyPair,
        session: SigningKeyPair,
        session_kex: KexKeyPair,
        state: AccountState,
    }

    /// An account with its recovery key and one session.
    fn account() -> Account {
        let address = PeerAddress::parse("alice@example.com").unwrap();
        let (key, session) = (SigningKeyPair::generate(), SigningKeyPair::generate());
        let (kex, session_kex) = (account_kex_key_pair(&address, &key), KexKeyPair::generate());
        let mut state = AccountState::empty(address.clone());
        let genesis = AccountLogEntry::genesis(&address, &key, kex.public_key().clone());
        state.apply(&genesis).unwrap();
        let set = |state: &AccountState, kind, new: &SigningKeyPair, kex: Option<&KexKeyPair>| {
            let kex = kex.map(|k| k.public_key().clone());
            let new = new.public_key().clone();
            AccountLogEntry::create(
                Some(state),
                &address,
                kind,
                new,
                kex,
                vec![],
                None,
                None,
                &key,
            )
        };
        let recovery = SigningKeyPair::generate();
        let entry = set(&state, AccountLogEntryType::RecoveryKeySet, &recovery, None);
        state.apply(&entry).unwrap();
        let entry = set(
            &state,
            AccountLogEntryType::SessionAdd,
            &session,
            Some(&session_kex),
        );
        state.apply(&entry).unwrap();
        Account {
            address,
            key,
            kex,
            session,
            session_kex,
            state,
        }
    }

    #[test]
    fn digests_wrap() {
        let max = [0xffu8; 32];
        let one = to32(&[1]);
        assert_eq!(digest_add(&max, &one), [0; 32]);
        assert_eq!(digest_subtract(&[0; 32], &one), max);
        assert_eq!(digest_subtract(&digest_add(&max, &[5]), &[5]), max);
    }

    #[test]
    fn derived_keys_follow_the_spec() {
        // Specification test vectors
        let seq = |from: u8| -> [u8; 32] { std::array::from_fn(|i| from + i as u8) };
        let alice = PeerAddress::parse("alice@example.com").unwrap();
        for (derived, expected) in [
            (
                root_check(&alice, 1, &seq(0)),
                "13dacaf40afa7a381f5f537b3d53e337885091df580db96e0301462d7ba04586",
            ),
            (
                delivery_secret(&alice, 1, &seq(32)),
                "78a0474ea21d76c883ffb7765346d26b4bbfbf1a682855148f63148db170e2ab",
            ),
            (
                keep_key(&alice, 1, &seq(32)),
                "ada011988280d1805cd347e03431af9041ec256e2e6c315f33c18ac95866a4bb",
            ),
            (
                chained_vault(&alice, 1, &seq(0)),
                "010d57cda3f7e9553b0d2c17808c64f82c7b0381e3f99de36f556f7dec6807e1",
            ),
            (
                digest_key(&alice, 1, &seq(0)),
                "10d5852557876659e844b30092541f3d8859d7959defc25ea7e82b0a38557660",
            ),
            (
                head_id(&index_key(&alice, &seq(0)), "core.contacts"),
                "d5fe0b893d21b2f1d91dbe97bfc8097c9e113646bbeca4953b2ac12dfb17f41e",
            ),
        ] {
            assert_eq!(hex::encode(derived), expected);
        }
    }

    #[test]
    fn kept_values_open_only_where_they_were_sealed() {
        let alice = PeerAddress::parse("alice@example.com").unwrap();
        let keys = [[1; 32], [2; 32]];
        let seals: Vec<KeptSeal> = (0..2)
            .map(|i| {
                KeptSeal::seal(&keys[i], &alice, i as i64 + 1, "core.keys", "a", b"v").unwrap()
            })
            .collect();
        let read = KeptSeal::decode(&KeptSeal::encode(&seals));
        assert_eq!(read, seals);
        assert_eq!(
            read[1].open(&keys[1], &alice, "core.keys", "a").unwrap(),
            b"v"
        );
        assert!(read[1].open(&keys[1], &alice, "core.keys", "b").is_err());
        assert!(read[1].open(&keys[0], &alice, "core.keys", "a").is_err());
        assert!(KeptSeal::decode(b"junk").is_empty());
    }

    #[test]
    fn generations_and_key_boxes() {
        let mut a = account();
        let first = draft_generation(&a.address, &a.state, vec![], &[], None, &a.key).unwrap();
        a.state.apply_all(&first.entries).unwrap();
        let heads = SyncHeads::from([("core.contacts".to_owned(), 7)]);
        // the session asked for its boxes under a newer key than the logged one
        let newer = KexKeyPair::generate();
        let session_key = a.session.public_key().clone();
        let options = GenerationOptions {
            heads: heads.clone(),
            box_keys: HashMap::from([(session_key, newer.public_key().clone())]),
            ..GenerationOptions::default()
        };
        let previous = Some(first.secrets.root.as_slice());
        let second = draft_generation_with(
            &a.address,
            &a.state,
            vec![],
            &[],
            previous,
            &options,
            &a.session,
        )
        .unwrap();
        a.state.apply_all(&second.entries).unwrap();
        let mut key_box = second.boxes[0].clone();
        key_box.chain = vec![second.link.clone().unwrap()];
        assert!(open_key_box(&a.state, &key_box, &a.session_kex).is_err());
        let opened = open_key_box(&a.state, &key_box, &newer).unwrap();
        assert_eq!(
            opened.roots,
            [first.secrets.root.clone(), second.secrets.root.clone()]
        );
        assert_eq!(
            (&opened.vault, &opened.heads),
            (&second.secrets.vault, &heads)
        );
        // without its heads the box could hide that the store was rolled back
        let mut bare = key_box.clone();
        bare.chain[0].heads = Bytes::default();
        assert!(open_key_box(&a.state, &bare, &newer).is_err());
        let kept = seal_kept_box(&a.state, &opened.roots, &opened.vault, &heads).unwrap();
        assert_eq!(
            open_key_box(&a.state, &kept, &a.kex).unwrap().roots,
            opened.roots
        );

        let sk = sync_key(&a.address, 2, &second.secrets.root);
        let slot = |revision| RecordSlot {
            address: &a.address,
            record_id: &[1; 32],
            revision,
            generation: 2,
        };
        let sealed = seal_record(&sk, &slot(3), "core.settings", "x", b"v").unwrap();
        assert_eq!(open_record(&sk, &slot(3), &sealed).unwrap().2, b"v");
        assert!(open_record(&sk, &slot(4), &sealed).is_err());
    }

    #[test]
    fn the_account_key_steps_over_a_broken_generation() {
        let mut a = account();
        let member = vec![a.session.public_key().clone()];
        let first = Secrets::generate();
        let entry = |state: &AccountState, secrets: &Secrets, from, signer: &SigningKeyPair| {
            generation_entry(state, &a.address, secrets, member.clone(), from, signer)
        };
        let one = entry(&a.state, &first, 0, &a.session);
        a.state.apply(&one).unwrap();
        // Generation 2 names a key whose secret nobody was given, as a session that made up its boxes would
        let two = entry(&a.state, &Secrets::generate(), 0, &a.session);
        a.state.apply(&two).unwrap();
        // A session cannot step over generations, the account key can
        let stepped = entry(&a.state, &Secrets::generate(), 1, &a.session);
        assert!(a.state.with(&[stepped]).is_err());
        let options = GenerationOptions {
            chain_from: 1,
            ..GenerationOptions::default()
        };
        let previous = Some(first.root.as_slice());
        let draft = draft_generation_with(
            &a.address,
            &a.state,
            vec![],
            &[],
            previous,
            &options,
            &a.key,
        )
        .unwrap();
        let recovered = a.state.with(&draft.entries).unwrap();
        assert!(!recovered.is_live(2));
        assert!(recovered.is_live(1) && recovered.is_live(3));
        let key_box = KeyBox {
            chain: vec![draft.link.clone().unwrap()],
            ..draft.boxes[0].clone()
        };
        let opened = open_key_box(&recovered, &key_box, &a.session_kex)
            .unwrap()
            .roots;
        assert_eq!(opened.len(), 3);
        assert_eq!(opened[0], first.root);
        assert!(opened[1].is_empty(), "the void generation has no secret");
        verify_secrets(&recovered, &opened).unwrap();
    }
}
