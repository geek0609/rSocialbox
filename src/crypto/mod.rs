//! Cryptography of the protocol.
//!
//! It holds typed keys, ML-DSA-65 signatures, the `x25519-mlkem768` hybrid KEM, HKDF key derivation, ChaCha20-Poly1305
//! seals, padding and sealing to a public key.
//!
//! ```
//! use rsocialbox::crypto::{SigningKeyPair, random32, seal, unseal};
//!
//! let pair = SigningKeyPair::generate();
//! let signature = pair.sign(b"hello");
//! assert!(pair.public_key().verify(b"hello", &signature));
//!
//! let key = random32();
//! let sealed = seal(&key, b"secret", b"context")?;
//! assert_eq!(unseal(&key, &sealed, b"context")?, b"secret");
//! # Ok::<(), rsocialbox::Error>(())
//! ```

pub mod files;
pub mod inbox;
mod keys;
mod misc;
pub mod p2p;
pub mod spaces;
pub mod sync;
/// Checks a domain's transparency proofs.
pub mod transparency;

pub use keys::{Algorithm, CryptoParams, KexKeyPair, SigningKeyPair, TypedKey};
pub use misc::{
    TicketRequest, container_file_owner, file_owner, file_uuid, password_key, password_key_pair,
    password_proof_input, proof_of_work_challenge, proof_of_work_check, proof_of_work_solve,
    refill_challenge, ticket_id, totp, uuid_from_hash, uuid_v7,
};

use crate::encoding::{Bytes, LpWriter};
use crate::error::{Error, Result};
use crate::objects::PeerAddress;
use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The length of a symmetric key, in bytes.
pub const KEY_LENGTH: usize = 32;
/// Seed length of every key pair.
pub const SEED_LENGTH: usize = 32;
/// The length of a ChaCha20-Poly1305 nonce, in bytes.
pub const NONCE_LENGTH: usize = 12;
/// The length of a ChaCha20-Poly1305 tag, in bytes.
pub const TAG_LENGTH: usize = 16;
/// Bytes a seal adds to its plaintext.
pub const SEAL_OVERHEAD: usize = NONCE_LENGTH + TAG_LENGTH;
/// The length of a SHA-256 digest, in bytes.
pub const HASH_LENGTH: usize = 32;
/// Smallest padded size of a user-private value.
pub const MIN_BUCKET: usize = 256;

/// Random bytes from the operating system.
///
/// # Panics
///
/// Panics when the operating system's random source fails.
#[must_use]
pub fn random_bytes(length: usize) -> Vec<u8> {
    let mut bytes = vec![0; length];
    getrandom::fill(&mut bytes).expect("the operating system's random source failed");
    bytes
}

/// 32 random bytes.
///
/// # Panics
///
/// Panics when the operating system's random source fails.
#[must_use]
pub fn random32() -> [u8; 32] {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).expect("the operating system's random source failed");
    bytes
}

/// The SHA-256 digest of the data.
#[must_use]
pub fn hash(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// HMAC-SHA256; an empty key means 32 zero bytes.
#[must_use]
#[allow(clippy::missing_panics_doc, reason = "HMAC takes keys of any length")]
pub fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let key = if key.is_empty() { &[0u8; 32][..] } else { key };
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// HKDF-Extract; an empty salt means 32 zero bytes.
#[must_use]
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    hmac(salt, ikm)
}

/// HKDF-Expand.
///
/// # Panics
///
/// Panics when `prk` is shorter than 32 bytes, or `length` is more than 8160 bytes (255 blocks).
#[must_use]
pub fn hkdf_expand(prk: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    let hkdf = hkdf::Hkdf::<Sha256>::from_prk(prk).expect("PRK is 32 bytes");
    let mut out = vec![0; length];
    hkdf.expand(info, &mut out)
        .expect("HKDF output length is valid");
    out
}

/// HKDF (extract then expand).
#[must_use]
pub fn hkdf(salt: &[u8], ikm: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    hkdf_expand(&hkdf_extract(salt, ikm), info, length)
}

/// Derives a key for one purpose and context: `DeriveKey(purpose, context, ikm)`.
#[must_use]
#[allow(
    clippy::missing_panics_doc,
    reason = "a 32-byte expansion of a 32-byte key"
)]
pub fn derive_key(label: &str, context: &[u8], ikm: &[u8]) -> [u8; 32] {
    let salt = hash(&LpWriter::label(label).lp(context).finish());
    hkdf(&salt, ikm, &LpWriter::label(label).finish(), KEY_LENGTH)
        .try_into()
        .unwrap()
}

/// ChaCha20-Poly1305 encryption with a given nonce.
///
/// # Errors
///
/// Fails when the key is not 32 bytes or the nonce not 12.
pub fn encrypt(key: &[u8], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| Error::crypto("AEAD keys are 32 bytes"))?;
    let nonce = nonce
        .try_into()
        .map_err(|_| Error::crypto("AEAD nonces are 12 bytes"))?;
    cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::crypto("encryption failed"))
}

/// ChaCha20-Poly1305 decryption with a given nonce.
///
/// # Errors
///
/// Fails when the key is not 32 bytes, the nonce not 12, or the ciphertext does not authenticate with this key and
/// `aad`.
pub fn decrypt(key: &[u8], nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| Error::crypto("AEAD keys are 32 bytes"))?;
    let nonce = nonce
        .try_into()
        .map_err(|_| Error::crypto("AEAD nonces are 12 bytes"))?;
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| Error::crypto("decryption failed"))
}

/// A sealed value: `nonce || AEAD(key, nonce, plaintext, aad)`.
///
/// # Errors
///
/// Fails when the key is not 32 bytes.
pub fn seal(key: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let nonce = random_bytes(NONCE_LENGTH);
    let mut out = nonce.clone();
    out.extend(encrypt(key, &nonce, plaintext, aad)?);
    Ok(out)
}

/// Opens a sealed value.
///
/// # Errors
///
/// Fails when the value is shorter than a seal, or does not open with this key and `aad`.
pub fn unseal(key: &[u8], sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if sealed.len() < SEAL_OVERHEAD {
        return Err(Error::crypto("sealed data is too short"));
    }
    decrypt(key, &sealed[..NONCE_LENGTH], &sealed[NONCE_LENGTH..], aad)
}

/// The padded size of a plaintext: the smallest power of two of at least 256 that holds it and its length.
#[must_use]
pub fn bucket_size(length: usize) -> usize {
    (length + 4).max(MIN_BUCKET).next_power_of_two()
}

/// `u32_be(len) || plaintext || zeros`, to the bucket size.
#[must_use]
pub fn pad(plaintext: &[u8]) -> Vec<u8> {
    let mut padded = vec![0; bucket_size(plaintext.len())];
    padded[..4].copy_from_slice(&(plaintext.len() as u32).to_be_bytes());
    padded[4..4 + plaintext.len()].copy_from_slice(plaintext);
    padded
}

/// Removes padding, refusing malformed shapes.
///
/// # Errors
///
/// Fails when the length prefix runs past the end, the size is not the bucket the length pads to, or the padding is not
/// zeros.
pub fn unpad(padded: &[u8]) -> Result<Vec<u8>> {
    let Some(length) = padded.first_chunk() else {
        return Err(Error::crypto("malformed padding"));
    };
    let length = u32::from_be_bytes(*length) as usize;
    if length > padded.len() - 4
        || padded.len() != bucket_size(length)
        || padded[4 + length..].iter().any(|b| *b != 0)
    {
        return Err(Error::crypto("malformed padding"));
    }
    Ok(padded[4..4 + length].to_vec())
}

/// Whether a sealed, padded value has a legal size (its length minus the seal overhead is a bucket).
#[must_use]
pub fn is_padded_shape(sealed_len: usize) -> bool {
    sealed_len >= SEAL_OVERHEAD + MIN_BUCKET && (sealed_len - SEAL_OVERHEAD).is_power_of_two()
}

/// The 32 byte key Argon2id makes of a password: 3 passes over 64 MiB in one lane.
///
/// # Errors
///
/// Fails when the password is empty, or the salt is shorter than 8 bytes.
pub fn password_hash(password: &str, salt: &[u8]) -> Result<[u8; KEY_LENGTH]> {
    if password.is_empty() {
        return Err(Error::invalid("passwords cannot be empty"));
    }
    let failed = |e| Error::crypto(format!("Argon2id failed: {e}"));
    let params = argon2::Params::new(65_536, 3, 1, Some(KEY_LENGTH)).map_err(failed)?;
    let mut out = [0; KEY_LENGTH];
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, &mut out)
        .map_err(failed)?;
    Ok(out)
}

/// A code two people read to each other: the first 16 bytes of a text's hash, in groups of four digits.
#[must_use]
pub fn safety_code(text: &str) -> String {
    let digits = hex::encode_upper(&hash(text.as_bytes())[..16]);
    let groups: Vec<&str> = (0..digits.len())
        .step_by(4)
        .map(|i| &digits[i..i + 4])
        .collect();
    groups.join(" ")
}

/// Whether two byte strings are equal, compared in constant time.
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// A secret sealed to an account's `kex` key with a fresh encapsulation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedKey {
    /// The account the seal is addressed to.
    pub recipient: PeerAddress,
    /// The key encapsulation ciphertext the recipient decapsulates.
    pub encapsulation: Bytes,
    /// The secret, sealed under the encapsulated key.
    pub wrapped_key: Bytes,
}

const ZERO_NONCE: [u8; NONCE_LENGTH] = [0; NONCE_LENGTH];

impl SealedKey {
    /// Seals a secret to a recipient's kex key.
    ///
    /// # Errors
    ///
    /// Fails when `key` is not an X25519-MLKEM768 key.
    pub fn seal(
        label: &str,
        context: &[u8],
        recipient: &PeerAddress,
        key: &TypedKey,
        secret: &[u8],
    ) -> Result<Self> {
        if key.algorithm() != Algorithm::X25519MlKem768 {
            return Err(Error::crypto(format!("{recipient} has no encryption key")));
        }
        let (encapsulation, ss) = KexKeyPair::encapsulate(key)?;
        let wrapping = Self::wrapping_key(label, context, recipient, &encapsulation, key, &ss);
        Ok(SealedKey {
            recipient: recipient.clone(),
            wrapped_key: Bytes(encrypt(&wrapping, &ZERO_NONCE, secret, context)?),
            encapsulation: Bytes(encapsulation),
        })
    }

    /// Opens a seal with the recipient's key pair.
    ///
    /// # Errors
    ///
    /// Fails when the seal does not open with this key pair, label and context.
    pub fn unseal(&self, label: &str, context: &[u8], pair: &KexKeyPair) -> Result<Vec<u8>> {
        let ss = pair.decapsulate(&self.encapsulation)?;
        let wrapping = Self::wrapping_key(
            label,
            context,
            &self.recipient,
            &self.encapsulation,
            pair.public_key(),
            &ss,
        );
        decrypt(&wrapping, &ZERO_NONCE, &self.wrapped_key, context)
    }

    /// Whether the seal has a well-formed shape.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        !self.recipient.is_host()
            && self.encapsulation.len() == Algorithm::X25519MlKem768.output_length()
            && !self.wrapped_key.is_empty()
    }

    fn wrapping_key(
        label: &str,
        context: &[u8],
        recipient: &PeerAddress,
        encapsulation: &[u8],
        key: &TypedKey,
        ss: &[u8],
    ) -> [u8; 32] {
        let ctx = LpWriter::new()
            .lp(context)
            .str(&recipient.to_string())
            .lp(encapsulation)
            .key(Some(key))
            .finish();
        derive_key(label, &ctx, ss)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_vectors() {
        // RFC 5869 A.1
        let okm = hkdf(
            &hex::decode("000102030405060708090a0b0c").unwrap(),
            &hex::decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b").unwrap(),
            &hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap(),
            42,
        );
        assert_eq!(
            hex::encode(okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn seals_and_pads() {
        let key = random32();
        let sealed = seal(&key, b"hello", b"aad").unwrap();
        assert_eq!(unseal(&key, &sealed, b"aad").unwrap(), b"hello");
        assert!(unseal(&key, &sealed, b"other").is_err());
        assert_eq!(bucket_size(0), 256);
        assert_eq!(bucket_size(252), 256);
        assert_eq!(bucket_size(253), 512);
        let padded = pad(b"abc");
        assert_eq!(padded.len(), 256);
        assert_eq!(unpad(&padded).unwrap(), b"abc");
        assert!(unpad(&padded[..255]).is_err());
    }

    #[test]
    fn seals_to_a_public_key() {
        let pair = KexKeyPair::generate();
        let alice = PeerAddress::parse("alice@example.com").unwrap();
        let sealed = SealedKey::seal(
            crate::protocol::label::ROOT_SECRET,
            b"ctx",
            &alice,
            pair.public_key(),
            b"secret",
        )
        .unwrap();
        assert!(sealed.is_well_formed());
        assert_eq!(
            sealed
                .unseal(crate::protocol::label::ROOT_SECRET, b"ctx", &pair)
                .unwrap(),
            b"secret"
        );
        assert!(
            sealed
                .unseal(crate::protocol::label::ROOT_SECRET, b"other", &pair)
                .is_err()
        );
    }
}
