//! The encrypted session: envelope headers, sealing with per-epoch keys, request signatures, replay windows.

use crate::StandardError;
pub(crate) use crate::crypto::SEAL_OVERHEAD;
use crate::crypto::{
    KexKeyPair, NONCE_LENGTH, SigningKeyPair, decrypt, encrypt, hkdf_expand, hkdf_extract,
    random_bytes,
};
use crate::encoding::schema::{decode_typed, encode_typed};
use crate::encoding::{Bytes, LpWriter};
use crate::error::{Error, Result};
use crate::locks::Lock;
use crate::objects::{ClientFinish, ClientHello, FinishResult, ServerHello, transcript};
use crate::protocol::{
    EnvelopeType, VERSION, constant, is_compatible, label, now_ms, parse_version,
};
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// The length of an envelope header, in bytes.
pub const HEADER_SIZE: usize = 35;

/// The 35-byte envelope header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeHeader {
    /// The protocol's major version.
    pub major: u8,
    /// The protocol's minor version.
    pub minor: u8,
    /// What the envelope carries.
    pub kind: EnvelopeType,
    /// The session the envelope belongs to.
    pub session: Uuid,
    /// Sequence in this direction.
    pub seq: i64,
    /// Milliseconds since the epoch.
    pub time: i64,
}

impl EnvelopeHeader {
    /// A header stamped now.
    #[must_use]
    #[allow(
        clippy::missing_panics_doc,
        reason = "the crate's own protocol version parses"
    )]
    pub fn now(kind: EnvelopeType, session: Uuid, seq: i64) -> Self {
        let (major, minor) = parse_version(VERSION).expect("the protocol version parses");
        Self {
            major,
            minor,
            kind,
            session,
            seq,
            time: now_ms(),
        }
    }

    /// The `major.minor` version.
    #[must_use]
    pub fn version(&self) -> String {
        format!("{}.{}", self.major, self.minor)
    }

    /// The header's wire bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; HEADER_SIZE] {
        let mut out = [0u8; HEADER_SIZE];
        out[0] = self.major;
        out[1] = self.minor;
        out[2] = self.kind as u8;
        out[3..19].copy_from_slice(self.session.as_bytes());
        out[19..27].copy_from_slice(&self.seq.to_be_bytes());
        out[27..35].copy_from_slice(&self.time.to_be_bytes());
        out
    }

    /// Decodes a header from the start of an envelope.
    ///
    /// # Errors
    ///
    /// Fails when the bytes are shorter than a header, or the type byte names no envelope type.
    #[allow(clippy::missing_panics_doc, reason = "the length is checked first")]
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HEADER_SIZE {
            return Err(Error::encoding("envelope is too short"));
        }
        let int = |r: std::ops::Range<usize>| {
            let mut field = [0; 8];
            field.copy_from_slice(&bytes[r]);
            i64::from_be_bytes(field)
        };
        Ok(Self {
            major: bytes[0],
            minor: bytes[1],
            kind: EnvelopeType::from_u8(bytes[2])
                .ok_or_else(|| Error::encoding("unknown envelope type"))?,
            session: Uuid::from_bytes(bytes[3..19].try_into().unwrap()),
            seq: int(19..27),
            time: int(27..35),
        })
    }

    /// Whether the envelope was stamped within the allowed clock skew of `now`.
    #[must_use]
    pub fn is_fresh(&self, now: i64) -> bool {
        now.abs_diff(self.time) <= constant::MAX_CLOCK_SKEW_MS as u64
    }
}

/// A sealed envelope: header plus `nonce || AEAD`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedEnvelope {
    /// The header (the AEAD's additional data).
    pub header: EnvelopeHeader,
    /// `nonce || ciphertext || tag`.
    pub payload: Vec<u8>,
}

impl SealedEnvelope {
    /// Pads and seals a body under a transport key, bound to the header.
    ///
    /// # Errors
    ///
    /// Fails when the body cannot be encrypted.
    pub fn seal(header: EnvelopeHeader, key: &[u8; 32], body: &[u8]) -> Result<Self> {
        let plain = pad_envelope(body);
        let nonce = random_bytes(NONCE_LENGTH);
        let mut payload = nonce.clone();
        payload.extend(encrypt(key, &nonce, &plain, &header.encode())?);
        Self::new(header, payload)
    }

    /// Opens the envelope with the transport key of its number. Its session, type, time and number are the caller's to
    /// check.
    ///
    /// # Errors
    ///
    /// Fails when the envelope does not authenticate or its padding is malformed.
    pub fn open(&self, key: &[u8; 32]) -> Result<Envelope> {
        if self.payload.len() < SEAL_OVERHEAD {
            return Err(Error::encoding("envelope is too short"));
        }
        let (nonce, ciphertext) = self.payload.split_at(NONCE_LENGTH);
        let plain = decrypt(key, nonce, ciphertext, &self.header.encode())?;
        Ok(Envelope {
            header: self.header,
            body: unpad_envelope(&plain)?.to_vec(),
        })
    }

    /// Parses `header || payload`.
    ///
    /// # Errors
    ///
    /// Fails as [`EnvelopeHeader::decode`] and [`Self::new`] do.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let header = EnvelopeHeader::decode(bytes)?;
        Self::new(header, bytes[HEADER_SIZE..].to_vec())
    }

    /// An envelope of a header and payload.
    ///
    /// # Errors
    ///
    /// Fails when the payload is shorter than a seal.
    pub fn new(header: EnvelopeHeader, payload: Vec<u8>) -> Result<Self> {
        if payload.len() < SEAL_OVERHEAD {
            return Err(Error::encoding("envelope is too short"));
        }
        Ok(Self { header, payload })
    }

    /// The envelope's wire bytes: `header || payload`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.header.encode().to_vec();
        out.extend_from_slice(&self.payload);
        out
    }
}

/// An envelope opened with its session's key.
#[derive(Debug, Clone)]
pub struct Envelope {
    /// The header, as sent in the clear.
    pub header: EnvelopeHeader,
    /// The body (packed `Messages`, or a handshake's `ClientFinish` or `FinishResult`).
    pub body: Vec<u8>,
}

pub(crate) const FINISH_STRUCT: &str = "objects/protocol.capnp:ClientFinish";
pub(crate) const FINISH_RESULT_STRUCT: &str = "objects/protocol.capnp:FinishResult";

/// The sequence numbers one transport key seals.
pub(crate) const EPOCH_LENGTH: i64 = 1 << 12;
/// How many epochs ahead of its own a side derives a key.
const MAX_SKIPPED: i64 = 1 << 8;

/// One direction's transport key: the key of the newest epoch and of the one before, older ones are gone.
#[derive(Clone)]
pub struct TransportKey {
    epoch: i64,
    key: [u8; 32],
    previous: Option<[u8; 32]>,
}

impl std::fmt::Debug for TransportKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransportKey")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

impl TransportKey {
    /// The key of an epoch.
    #[must_use]
    pub fn new(epoch: i64, key: [u8; 32]) -> Self {
        Self {
            epoch,
            key,
            previous: None,
        }
    }

    /// The newest epoch.
    #[must_use]
    pub fn epoch(&self) -> i64 {
        self.epoch
    }

    /// The key of a sequence number, derived without moving on when its epoch is ahead.
    ///
    /// # Errors
    ///
    /// Fails when the key was deleted or the number is too far ahead.
    pub fn at(&self, seq: i64) -> Result<[u8; 32]> {
        let wanted = seq / EPOCH_LENGTH;
        if self.is_deleted(seq) {
            return Err(Error::crypto("the key of this sequence number was deleted"));
        }
        if wanted < self.epoch {
            return Ok(self.previous.unwrap_or(self.key));
        }
        if wanted - self.epoch > MAX_SKIPPED {
            return Err(Error::crypto("the sequence number is too far ahead"));
        }
        Ok((self.epoch + 1..=wanted).fold(self.key, |key, epoch| next_key(&key, epoch)))
    }

    /// Whether the key of a sequence number is gone.
    #[must_use]
    pub fn is_deleted(&self, seq: i64) -> bool {
        let oldest = self.epoch - i64::from(self.previous.is_some());
        seq / EPOCH_LENGTH < oldest
    }

    /// Moves on to the epoch of a sequence number, once an envelope of it was authenticated or sealed.
    ///
    /// # Errors
    ///
    /// Fails when the number is too far ahead.
    pub fn advance(&mut self, seq: i64) -> Result<()> {
        let wanted = seq / EPOCH_LENGTH;
        if wanted > self.epoch {
            let previous = self.at((wanted - 1) * EPOCH_LENGTH)?;
            *self = Self {
                epoch: wanted,
                key: next_key(&previous, wanted),
                previous: Some(previous),
            };
        }
        Ok(())
    }

    /// The older of the two keys, which a server stores: every later one follows from it.
    #[must_use]
    pub fn oldest(&self) -> (i64, [u8; 32]) {
        match self.previous {
            Some(previous) => (self.epoch - 1, previous),
            None => (self.epoch, self.key),
        }
    }
}

fn next_key(key: &[u8; 32], epoch: i64) -> [u8; 32] {
    let info = LpWriter::label(label::SESSION_EPOCH).int(epoch).finish();
    hkdf_expand(key, &info, 32)
        .try_into()
        .expect("an expansion of 32 bytes")
}

/// The Padmé length of a plaintext: the last `E - S` bits are rounded up to zero, where `E = floor(log2 L)` and `S =
/// floor(log2 E) + 1`. It costs at most 12 % and hides the exact size.
#[must_use]
pub fn padme_length(length: usize) -> usize {
    if length < 4 {
        return length;
    }
    let e = length.ilog2();
    let mask = (1usize << (e - (e.ilog2() + 1))) - 1;
    (length + mask) & !mask
}

/// `padded(x) = u32_be(len(x)) || x || zeros`, to the Padmé length of `len(x) + 4`.
fn pad_envelope(content: &[u8]) -> Vec<u8> {
    let mut padded = Vec::with_capacity(padme_length(content.len() + 4));
    padded.extend_from_slice(&(content.len() as u32).to_be_bytes());
    padded.extend_from_slice(content);
    padded.resize(padme_length(padded.len()), 0);
    padded
}

/// The padded content, refusing any length the sender would not have produced.
fn unpad_envelope(padded: &[u8]) -> Result<&[u8]> {
    let malformed = || Error::encoding("malformed envelope padding");
    let (prefix, rest) = padded.split_first_chunk::<4>().ok_or_else(malformed)?;
    let length = u32::from_be_bytes(*prefix) as usize;
    if length > rest.len()
        || padme_length(length + 4) != padded.len()
        || rest[length..].iter().any(|b| *b != 0)
    {
        return Err(malformed());
    }
    Ok(&rest[..length])
}

/// A sliding window of accepted sequence numbers.
#[derive(Debug)]
pub struct ReplayWindow {
    size: i64,
    seen: Vec<bool>,
    floor: i64,
    highest: i64,
}

impl ReplayWindow {
    /// A window above `highest` of `size` entries.
    #[must_use]
    pub fn new(highest: i64, size: i64) -> Self {
        let floor = highest.max(0);
        Self {
            size,
            seen: vec![false; size as usize],
            floor,
            highest: floor,
        }
    }

    /// The highest sequence number accepted, or the floor the window started from.
    #[must_use]
    pub fn highest(&self) -> i64 {
        self.highest
    }

    /// Whether a sequence number was accepted before, as far back as the window goes.
    #[must_use]
    pub fn was_seen(&self, seq: i64) -> bool {
        seq > self.floor
            && seq <= self.highest
            && self.highest - seq < self.size
            && self.seen[(seq % self.size) as usize]
    }

    /// Accepts a sequence number once.
    pub fn accept(&mut self, seq: i64) -> bool {
        if seq <= self.floor || seq < 0 {
            return false;
        }
        let slot = |s: i64| (s % self.size) as usize;
        if seq > self.highest {
            if seq - self.highest >= self.size {
                self.seen.iter_mut().for_each(|s| *s = false);
            } else {
                for s in self.highest + 1..=seq {
                    let i = slot(s);
                    self.seen[i] = false;
                }
            }
            self.highest = seq;
            let i = slot(seq);
            self.seen[i] = true;
            return true;
        }
        if self.highest - seq >= self.size || self.seen[slot(seq)] {
            return false;
        }
        let i = slot(seq);
        self.seen[i] = true;
        true
    }
}

/// The two direction keys of a session.
#[derive(Clone)]
pub struct SessionKeys {
    /// The key of envelopes from the client to the server.
    pub c2s: [u8; 32],
    /// The key of envelopes from the server to the client.
    pub s2c: [u8; 32],
}

impl std::fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionKeys(..)")
    }
}

impl SessionKeys {
    /// `PRK = HKDF-Extract(T, ss)`, then the two expansions.
    #[must_use]
    #[allow(
        clippy::missing_panics_doc,
        reason = "32-byte expansions of a 32-byte key"
    )]
    pub fn derive(transcript: &[u8], shared: &[u8]) -> Self {
        let prk = hkdf_extract(transcript, shared);
        let expand = |l: &str| {
            hkdf_expand(&prk, &LpWriter::label(l).finish(), 32)
                .try_into()
                .unwrap()
        };
        Self {
            c2s: expand(label::SESSION_CLIENT_TO_SERVER),
            s2c: expand(label::SESSION_SERVER_TO_CLIENT),
        }
    }
}

/// An established session of a client: its keys, which stay in memory only, sequence numbers and replay window.
pub struct Session {
    uuid: Uuid,
    client_key: Mutex<TransportKey>,
    server_key: Mutex<TransportKey>,
    seq: AtomicI64,
    server_window: Mutex<ReplayWindow>,
    created: Instant,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("uuid", &self.uuid)
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// A session from the keys of its handshake.
    #[must_use]
    pub fn new(uuid: Uuid, keys: &SessionKeys) -> Self {
        // Server envelopes can arrive out of order (pushes and answers are sealed apart), so the window is wide
        Self {
            uuid,
            client_key: Mutex::new(TransportKey::new(0, keys.c2s)),
            server_key: Mutex::new(TransportKey::new(0, keys.s2c)),
            seq: AtomicI64::new(0),
            server_window: Mutex::new(ReplayWindow::new(0, constant::SERVER_WINDOW)),
            created: Instant::now(),
        }
    }

    /// Verifies the server hello and derives the session; returns it and the transcript.
    ///
    /// # Errors
    ///
    /// Fails when the server answered with an incompatible version, its signature over the transcript does not verify,
    /// or the key exchange fails.
    pub fn establish(
        client: &ClientHello,
        server: &ServerHello,
        ephemeral: &KexKeyPair,
    ) -> Result<(Self, [u8; 32])> {
        if !is_compatible(&server.version) {
            return Err(Error::protocol(
                StandardError::UnsupportedVersion,
                format!(
                    "the server answered with protocol version {}",
                    server.version
                ),
            ));
        }
        let t = transcript(client, server);
        if !server.host_key.verify(
            &LpWriter::label(label::SERVER_HELLO).lp(&t).finish(),
            &server.signature,
        ) {
            return Err(Error::crypto("the server's handshake signature is invalid"));
        }
        let keys = SessionKeys::derive(&t, &ephemeral.decapsulate(&server.encapsulation)?);
        Ok((Self::new(server.session_uuid, &keys), t))
    }

    fn seal(&self, kind: EnvelopeType, body: &[u8]) -> Result<SealedEnvelope> {
        // the number and its key are taken together, so no number falls behind the epochs kept
        let mut key = self.client_key.locked();
        let seq = self
            .seq
            .load(Ordering::SeqCst)
            .checked_add(1)
            .ok_or_else(|| Error::invalid("the session exhausted its sequence numbers"))?;
        key.advance(seq)?;
        let sealing = key.at(seq)?;
        self.seq.store(seq, Ordering::SeqCst);
        drop(key);
        SealedEnvelope::seal(EnvelopeHeader::now(kind, self.uuid, seq), &sealing, body)
    }

    /// The FINISH envelope of the handshake, which says who the client is and proves it.
    ///
    /// # Errors
    ///
    /// Fails when the envelope cannot be sealed.
    pub fn seal_finish(
        &self,
        transcript: &[u8],
        mut finish: ClientFinish,
        identity_key: Option<&SigningKeyPair>,
        account_key: Option<&SigningKeyPair>,
    ) -> Result<SealedEnvelope> {
        finish.signature = identity_key.map(|k| Bytes(k.sign(&finish.signature_input(transcript))));
        finish.account_proof = identity_key
            .and(account_key)
            .map(|k| Bytes(k.sign(&finish.account_proof_input(transcript))));
        self.seal(EnvelopeType::Finish, &encode_typed(FINISH_STRUCT, &finish)?)
    }

    /// Seals a MESSAGES envelope.
    ///
    /// # Errors
    ///
    /// Fails when the session's sequence numbers are spent or the envelope cannot be sealed.
    pub fn seal_messages(&self, body: &[u8]) -> Result<SealedEnvelope> {
        self.seal(EnvelopeType::Messages, body)
    }

    /// Opens the server's answer to the finish.
    ///
    /// # Errors
    ///
    /// Fails as [`open`](Self::open) does, or when the answer does not decode.
    pub fn open_finish(&self, sealed: &SealedEnvelope) -> Result<FinishResult> {
        decode_typed(
            FINISH_RESULT_STRUCT,
            &self.open_as(sealed, EnvelopeType::Finish)?.body,
            constant::MAX_FRAME_SIZE,
        )
    }

    /// Opens a server envelope: a MESSAGES envelope of this session, fresh, and not received before.
    ///
    /// # Errors
    ///
    /// Fails when the envelope does not open with the session's key, is of another type or session, is not fresh, or
    /// was received before.
    pub fn open(&self, sealed: &SealedEnvelope) -> Result<Envelope> {
        self.open_as(sealed, EnvelopeType::Messages)
    }

    fn open_as(&self, sealed: &SealedEnvelope, kind: EnvelopeType) -> Result<Envelope> {
        let key = self.server_key.locked().at(sealed.header.seq)?;
        let envelope = sealed.open(&key)?;
        let h = envelope.header;
        if h.kind != kind || h.session != self.uuid {
            return Err(Error::encoding("the server sent an unexpected envelope"));
        }
        if !h.is_fresh(now_ms()) {
            return Err(Error::protocol(
                StandardError::ClockSkew,
                "the server's envelope time is outside the allowed clock skew",
            ));
        }
        if !self.server_window.locked().accept(h.seq) {
            return Err(Error::encoding("the server's envelope was received before"));
        }
        self.server_key.locked().advance(h.seq)?;
        Ok(envelope)
    }

    /// The session's UUID.
    pub fn uuid(&self) -> Uuid {
        self.uuid
    }

    /// The seq of the last envelope sealed.
    pub fn seq(&self) -> i64 {
        self.seq.load(Ordering::SeqCst)
    }

    /// How long ago the handshake was that made the keys.
    pub fn age(&self) -> Duration {
        self.created.elapsed()
    }

    /// Moves the counter to at least `highest` (never back), after the server refused an envelope as a replay; false
    /// for a number no server would name.
    pub fn advance_past(&self, highest: i64) -> bool {
        let key = self.client_key.locked();
        if !(0..i64::MAX).contains(&highest) || highest / EPOCH_LENGTH - key.epoch() >= MAX_SKIPPED
        {
            return false;
        }
        self.seq.fetch_max(highest, Ordering::SeqCst);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_keys_follow_the_spec() {
        // Specification test vectors
        let transcript =
            hex::decode("aba2a9390773786b627f59c26df419840ebb01c095f689472db59283c1e72cf2")
                .unwrap();
        let shared: [u8; 32] = std::array::from_fn(|i| i as u8);
        let keys = SessionKeys::derive(&transcript, &shared);
        assert_eq!(
            hex::encode(keys.c2s),
            "abf610cb34c49669c5491bb64a1ff8446d1922812eb3739216b5062a2f50ca6b"
        );
        assert_eq!(
            hex::encode(keys.s2c),
            "23ff4da07251a52ea1a01bedf8e9500c28868009a65d90ed123ababa9da50b34"
        );
    }

    #[test]
    fn replay_window() {
        let mut w = ReplayWindow::new(0, 4);
        assert!(w.accept(1) && w.accept(3) && w.accept(2));
        assert!(w.was_seen(2) && !w.was_seen(0) && !w.was_seen(4) && w.highest() == 3);
        assert!(!w.accept(2) && !w.accept(0));
        assert!(w.accept(10));
        assert!(!w.accept(6) && w.accept(7));
    }

    #[test]
    fn padding_follows_padme() {
        // lengths and what they are padded to
        for (length, padded) in [
            (12, 12),
            (13, 14),
            (100, 104),
            (1000, 1024),
            (4097, 4352),
            (65536, 65536),
            (1_000_000, 1_015_808),
        ] {
            assert_eq!(padme_length(length), padded, "{length}");
        }
        for length in 0..2000 {
            let content = vec![7; length];
            assert_eq!(unpad_envelope(&pad_envelope(&content)).unwrap(), content);
        }
        let padded = pad_envelope(&[7; 96]);
        assert!(
            unpad_envelope(&padded[..padded.len() - 1]).is_err(),
            "not a Padmé length"
        );
        let mut longer = padded.clone();
        longer.resize(padme_length(padded.len() + 1), 0);
        assert!(
            unpad_envelope(&longer).is_err(),
            "padded further than needed"
        );
        let mut dirty = padded;
        *dirty.last_mut().unwrap() = 1;
        assert!(unpad_envelope(&dirty).is_err(), "padding that is not zero");
        assert!(unpad_envelope(&[0xFF, 0xFF, 0xFF, 0xFF]).is_err());
    }

    #[test]
    fn epochs_follow_one_another() {
        let first = [1; 32];
        let mut key = TransportKey::new(0, first);
        assert_eq!(key.at(4_095).unwrap(), first);
        let second = key.at(4_096).unwrap();
        assert!(
            second != first && key.epoch() == 0,
            "looking ahead moves nothing"
        );
        key.advance(4_096).unwrap();
        assert_eq!(
            (key.at(1).unwrap(), key.at(5_000).unwrap()),
            (first, second)
        );
        assert_eq!(key.oldest(), (0, first));
        // skipping epochs gives the same keys as going through them
        let mut skipped = TransportKey::new(0, first);
        skipped.advance(3 * EPOCH_LENGTH).unwrap();
        key.advance(2 * EPOCH_LENGTH).unwrap();
        key.advance(3 * EPOCH_LENGTH).unwrap();
        assert_eq!(
            key.at(3 * EPOCH_LENGTH).unwrap(),
            skipped.at(3 * EPOCH_LENGTH).unwrap()
        );
        assert!(key.is_deleted(2 * EPOCH_LENGTH - 1) && key.at(1).is_err());
        assert!(!key.is_deleted(2 * EPOCH_LENGTH));
        assert!(key.at((3 + MAX_SKIPPED) * EPOCH_LENGTH).is_ok());
        assert!(key.at((4 + MAX_SKIPPED) * EPOCH_LENGTH).is_err());
    }

    #[test]
    fn tampered_envelopes_do_not_open() {
        let keys = SessionKeys::derive(&[1; 32], &[2; 32]);
        let header = EnvelopeHeader::now(EnvelopeType::Messages, Uuid::nil(), 1);
        let sealed = SealedEnvelope::seal(header, &keys.s2c, b"body").unwrap();
        let parsed = SealedEnvelope::from_bytes(&sealed.to_bytes()).unwrap();
        assert_eq!(parsed.open(&keys.s2c).unwrap().body, b"body");
        let mut tampered = parsed.clone();
        tampered.header.seq += 1;
        assert!(tampered.open(&keys.s2c).is_err());
    }
}
