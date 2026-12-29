//! Typed keys and key pairs derived from 32 byte seeds.

use super::{SEED_LENGTH, derive_key, hash, hkdf, random32};
use crate::encoding::{LpWriter, b64, unb64};
use crate::error::{Error, Result, StandardError};
use crate::protocol::label;
use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, Signature, VerifyingKey};
use ml_kem::{Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem768};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

const MLKEM_PUBLIC_LENGTH: usize = 1184;
const MLKEM_CIPHERTEXT_LENGTH: usize = 1088;
const X25519_BASEPOINT: [u8; 32] = {
    let mut b = [0; 32];
    b[0] = 9;
    b
};

/// A registered algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub enum Algorithm {
    MlDsa65,
    X25519MlKem768,
    HkdfSha256,
    ChaCha20Poly1305,
    Sha256,
    HmacSha256,
    Argon2id,
}

impl Algorithm {
    /// Every registered algorithm, in role order.
    pub const ALL: [Self; 7] = [
        Self::MlDsa65,
        Self::X25519MlKem768,
        Self::HkdfSha256,
        Self::ChaCha20Poly1305,
        Self::Sha256,
        Self::HmacSha256,
        Self::Argon2id,
    ];

    /// The algorithm's registered name, as keys write it before their bytes.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ml-dsa-65",
            Self::X25519MlKem768 => "x25519-mlkem768",
            Self::HkdfSha256 => "hkdf-sha256",
            Self::ChaCha20Poly1305 => "chacha20-poly1305",
            Self::Sha256 => "sha256",
            Self::HmacSha256 => "hmac-sha256",
            Self::Argon2id => "argon2id",
        }
    }

    /// The algorithm of a registered name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.name() == name)
    }

    /// Public key length; 0 for algorithms without keys.
    #[must_use]
    pub fn public_key_length(self) -> usize {
        match self {
            Self::MlDsa65 => 1952,
            Self::X25519MlKem768 => 1216,
            _ => 0,
        }
    }

    /// Signature or ciphertext length.
    #[must_use]
    pub fn output_length(self) -> usize {
        match self {
            Self::MlDsa65 => 3309,
            Self::X25519MlKem768 => 1120,
            _ => 0,
        }
    }
}

/// A public key with its algorithm, written `<algorithm>:<base64url(raw)>`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct TypedKey {
    algorithm: Algorithm,
    raw: Vec<u8>,
}

impl TypedKey {
    /// A key, checking its length.
    ///
    /// # Errors
    ///
    /// Fails when the algorithm is not one this library implements, or the key is not that algorithm's length.
    pub fn new(algorithm: Algorithm, raw: Vec<u8>) -> Result<Self> {
        if algorithm.public_key_length() == 0 {
            return Err(Error::crypto(format!(
                "unsupported key algorithm '{}'",
                algorithm.name()
            )));
        }
        if raw.len() != algorithm.public_key_length() {
            return Err(Error::crypto(format!(
                "invalid {} key length {}",
                algorithm.name(),
                raw.len()
            )));
        }
        Ok(Self { algorithm, raw })
    }

    /// Parses `<algorithm>:<base64url>`.
    ///
    /// # Errors
    ///
    /// Fails when the algorithm is missing or unknown, or the key is not canonical base64url of the right length.
    pub fn parse(value: &str) -> Result<Self> {
        let (name, raw) = value
            .split_once(':')
            .ok_or_else(|| Error::crypto("typed key is missing its algorithm"))?;
        let algorithm = Algorithm::from_name(name).ok_or_else(|| unsupported(name))?;
        Self::new(
            algorithm,
            unb64(raw).map_err(|_| Error::crypto("typed key is not valid base64url"))?,
        )
    }

    /// The algorithm.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The raw key bytes.
    #[must_use]
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// The key's fingerprint: `SHA-256(str(algorithm) || lp(raw))`.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        hash(&LpWriter::new().key(Some(self)).finish())
    }

    /// Verifies an ML-DSA-65 signature; false for any other key, malformed input or a bad signature.
    #[must_use]
    pub fn verify(&self, data: &[u8], signature: &[u8]) -> bool {
        if self.algorithm != Algorithm::MlDsa65
            || signature.len() != Algorithm::MlDsa65.output_length()
        {
            return false;
        }
        let Ok(encoded) = EncodedVerifyingKey::<MlDsa65>::try_from(self.raw.as_slice()) else {
            return false;
        };
        let Ok(signature) = Signature::<MlDsa65>::try_from(signature) else {
            return false;
        };
        VerifyingKey::<MlDsa65>::decode(&encoded).verify_with_context(data, &[], &signature)
    }
}

fn unsupported(name: &str) -> Error {
    Error::Protocol {
        error: StandardError::UnsupportedAlgorithm,
        code: StandardError::UnsupportedAlgorithm.code(),
        message: format!("unsupported key algorithm '{name}'"),
        data: None,
        authenticated: false,
    }
}

impl fmt::Display for TypedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.algorithm.name(), b64(&self.raw))
    }
}

impl fmt::Debug for TypedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "TypedKey({}:{}…)",
            self.algorithm.name(),
            &b64(&self.fingerprint())[..12]
        )
    }
}

impl Serialize for TypedKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for TypedKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        TypedKey::parse(&text).map_err(serde::de::Error::custom)
    }
}

fn parse_private(value: &str, expected: Algorithm) -> Result<[u8; 32]> {
    let (name, seed) = value
        .split_once(':')
        .ok_or_else(|| Error::crypto("private key is missing its algorithm"))?;
    if Algorithm::from_name(name) != Some(expected) {
        return Err(Error::crypto(format!(
            "'{name}' is not a {} key",
            expected.name()
        )));
    }
    unb64(seed)
        .ok()
        .and_then(|s| <[u8; 32]>::try_from(s).ok())
        .ok_or_else(|| Error::crypto(format!("invalid {} private key", expected.name())))
}

/// An ML-DSA-65 key pair from its 32 byte seed ξ.
#[derive(Clone)]
pub struct SigningKeyPair {
    public: TypedKey,
    seed: [u8; 32],
    // boxed: the expanded key is tens of KB, too big to move through futures on the stack
    expanded: Box<ExpandedSigningKey<MlDsa65>>,
}

impl SigningKeyPair {
    /// A fresh key pair.
    #[must_use]
    pub fn generate() -> Self {
        Self::from_seed(&random32())
    }

    /// The key pair of a seed (`ML-DSA.KeyGen_internal`).
    #[must_use]
    pub fn from_seed(seed: &[u8; SEED_LENGTH]) -> Self {
        let expanded = Box::new(ExpandedSigningKey::<MlDsa65>::from_seed(&(*seed).into()));
        let raw = expanded.verifying_key().encode().to_vec();
        Self {
            public: TypedKey {
                algorithm: Algorithm::MlDsa65,
                raw,
            },
            seed: *seed,
            expanded,
        }
    }

    /// Parses `ml-dsa-65:<base64url(seed)>`.
    ///
    /// # Errors
    ///
    /// Fails when the text is not an ML-DSA-65 seed in that form.
    pub fn from_private_string(value: &str) -> Result<Self> {
        Ok(Self::from_seed(&parse_private(value, Algorithm::MlDsa65)?))
    }

    /// The private key as text: `ml-dsa-65:<base64url(seed)>`.
    #[must_use]
    pub fn to_private_string(&self) -> String {
        format!("{}:{}", Algorithm::MlDsa65.name(), b64(&self.seed))
    }

    /// The public key.
    #[must_use]
    pub fn public_key(&self) -> &TypedKey {
        &self.public
    }

    /// The 32-byte seed the key pair derives from.
    #[must_use]
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    /// Signs with pure, hedged ML-DSA-65 and an empty context.
    #[must_use]
    pub fn sign(&self, data: &[u8]) -> Vec<u8> {
        // M' = 0 || |ctx| || ctx || M with an empty ctx (FIPS 204 Algorithm 2)
        self.expanded
            .sign_internal(&[&[0, 0], data], &random32().into())
            .encode()
            .to_vec()
    }
}

impl fmt::Debug for SigningKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SigningKeyPair[{:?}]", self.public)
    }
}

/// An `x25519-mlkem768` key pair from its 32 byte seed.
#[derive(Clone)]
pub struct KexKeyPair {
    public: TypedKey,
    seed: [u8; 32],
    mlkem: Box<DecapsulationKey<MlKem768>>,
    x25519: [u8; 32],
}

impl KexKeyPair {
    /// A fresh key pair.
    #[must_use]
    pub fn generate() -> Self {
        Self::from_seed(&random32())
    }

    /// The key pair of a seed.
    #[must_use]
    pub fn from_seed(seed: &[u8; SEED_LENGTH]) -> Self {
        let seed_label = LpWriter::label(label::KEM_SEED).finish();
        let expanded = hkdf(&hash(&seed_label), seed, &seed_label, 96);
        let mut mlkem_seed = [0; 64];
        let mut x25519 = [0; 32];
        mlkem_seed.copy_from_slice(&expanded[..64]);
        x25519.copy_from_slice(&expanded[64..]);
        let mlkem = Box::new(DecapsulationKey::<MlKem768>::from_seed(mlkem_seed.into()));
        let mut raw = mlkem.encapsulation_key().to_bytes().to_vec();
        raw.extend(x25519_dalek::x25519(x25519, X25519_BASEPOINT));
        Self {
            public: TypedKey {
                algorithm: Algorithm::X25519MlKem768,
                raw,
            },
            seed: *seed,
            mlkem,
            x25519,
        }
    }

    /// Parses `x25519-mlkem768:<base64url(seed)>`.
    ///
    /// # Errors
    ///
    /// Fails when the text is not an X25519-MLKEM768 seed in that form.
    pub fn from_private_string(value: &str) -> Result<Self> {
        Ok(Self::from_seed(&parse_private(
            value,
            Algorithm::X25519MlKem768,
        )?))
    }

    /// The private key as text: `x25519-mlkem768:<base64url(seed)>`.
    #[must_use]
    pub fn to_private_string(&self) -> String {
        format!("{}:{}", Algorithm::X25519MlKem768.name(), b64(&self.seed))
    }

    /// The key pair derived with `DeriveKey(label, context, ikm)` as its seed.
    #[must_use]
    pub fn derive(label: &str, context: &[u8], ikm: &[u8]) -> Self {
        Self::from_seed(&derive_key(label, context, ikm))
    }

    /// The public key.
    #[must_use]
    pub fn public_key(&self) -> &TypedKey {
        &self.public
    }

    /// The 32-byte seed the key pair derives from.
    #[must_use]
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    /// Encapsulates to a public key: returns `(ciphertext, secret)`.
    ///
    /// # Errors
    ///
    /// Fails when the key is not an X25519-MLKEM768 key.
    pub fn encapsulate(key: &TypedKey) -> Result<(Vec<u8>, [u8; 32])> {
        Self::encapsulate_with(key, &random32(), &random32())
    }

    pub(crate) fn encapsulate_with(
        key: &TypedKey,
        m: &[u8; 32],
        ephemeral: &[u8; 32],
    ) -> Result<(Vec<u8>, [u8; 32])> {
        if key.algorithm != Algorithm::X25519MlKem768 {
            return Err(Error::crypto(
                "key encapsulation requires an x25519-mlkem768 public key",
            ));
        }
        let ek_bytes =
            <[u8; MLKEM_PUBLIC_LENGTH]>::try_from(&key.raw[..MLKEM_PUBLIC_LENGTH]).unwrap();
        let ek = EncapsulationKey::<MlKem768>::new(&ek_bytes.into())
            .map_err(|_| Error::crypto("invalid ML-KEM key"))?;
        let (ct, ss_m) = ek.encapsulate_deterministic(&(*m).into());
        let x_public: [u8; 32] = key.raw[MLKEM_PUBLIC_LENGTH..].try_into().unwrap();
        let ss_x = x25519(ephemeral, &x_public)?;
        let mut ciphertext = ct.to_vec();
        ciphertext.extend(x25519_dalek::x25519(*ephemeral, X25519_BASEPOINT));
        let secret = combine(&ss_m, &ss_x, &ciphertext, &key.raw);
        Ok((ciphertext, secret))
    }

    /// Decapsulates a ciphertext sent to this key pair.
    ///
    /// # Errors
    ///
    /// Fails when the ciphertext is not an X25519-MLKEM768 ciphertext.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<[u8; 32]> {
        if ciphertext.len() != Algorithm::X25519MlKem768.output_length() {
            return Err(Error::crypto("malformed key encapsulation ciphertext"));
        }
        let malformed = || Error::crypto("malformed key encapsulation ciphertext");
        let (ct, ephemeral) = ciphertext
            .split_first_chunk::<MLKEM_CIPHERTEXT_LENGTH>()
            .ok_or_else(malformed)?;
        let ss_m = self.mlkem.decapsulate(&(*ct).into());
        let ephemeral: [u8; 32] = ephemeral.try_into().map_err(|_| malformed())?;
        let ss_x = x25519(&self.x25519, &ephemeral)?;
        Ok(combine(&ss_m, &ss_x, ciphertext, &self.public.raw))
    }
}

impl fmt::Debug for KexKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KexKeyPair[{:?}]", self.public)
    }
}

fn x25519(private: &[u8; 32], public: &[u8; 32]) -> Result<[u8; 32]> {
    let secret = x25519_dalek::x25519(*private, *public);
    if secret == [0; 32] {
        return Err(Error::crypto("X25519 produced an all-zero shared secret"));
    }
    Ok(secret)
}

fn combine(ss_m: &[u8], ss_x: &[u8], ciphertext: &[u8], public: &[u8]) -> [u8; 32] {
    let ikm = [ss_m, ss_x].concat();
    derive_key(
        label::HYBRID_KEM,
        &LpWriter::new().lp(ciphertext).lp(public).finish(),
        &ikm,
    )
}

/// The algorithm of each role, in role order: sign, kex, kdf, aead, hash, mac, pbkdf.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct CryptoParams {
    pub sign: String,
    pub kex: String,
    pub kdf: String,
    pub aead: String,
    pub hash: String,
    pub mac: String,
    pub pbkdf: String,
}

impl Default for CryptoParams {
    fn default() -> Self {
        let [sign, kex, kdf, aead, hash, mac, pbkdf] = Algorithm::ALL.map(|a| a.name().to_owned());
        Self {
            sign,
            kex,
            kdf,
            aead,
            hash,
            mac,
            pbkdf,
        }
    }
}

impl CryptoParams {
    /// The role names with their algorithms, in role order.
    #[must_use]
    pub fn roles(&self) -> [(&'static str, &str); 7] {
        [
            ("sign", &self.sign),
            ("kex", &self.kex),
            ("kdf", &self.kdf),
            ("aead", &self.aead),
            ("hash", &self.hash),
            ("mac", &self.mac),
            ("pbkdf", &self.pbkdf),
        ]
    }

    /// Refuses any role whose algorithm this library does not implement.
    ///
    /// # Errors
    ///
    /// Fails with [`StandardError::UnsupportedAlgorithm`] naming the first role whose algorithm differs.
    pub fn require_supported(&self) -> Result<()> {
        let supported = Self::default();
        for ((role, algorithm), (_, expected)) in self.roles().into_iter().zip(supported.roles()) {
            if algorithm != expected {
                return Err(Error::protocol(
                    StandardError::UnsupportedAlgorithm,
                    format!("unsupported {role} algorithm '{algorithm}'"),
                ));
            }
        }
        Ok(())
    }

    /// Writes each role's algorithm as `str`.
    #[must_use]
    pub fn write_to(&self, mut writer: LpWriter) -> LpWriter {
        for (_, algorithm) in self.roles() {
            writer = writer.str(algorithm);
        }
        writer
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seq(start: u8) -> [u8; 32] {
        std::array::from_fn(|i| start + i as u8)
    }

    // Specification test vectors
    #[test]
    fn key_generation_vectors() {
        let signing = SigningKeyPair::from_seed(&seq(0));
        assert_eq!(
            hex::encode(hash(signing.public_key().raw())),
            "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9"
        );
        let message = b"SB content-signature";
        let signature = signing.sign(message);
        assert_eq!(signature.len(), 3309);
        assert!(signing.public_key().verify(message, &signature));
        assert!(!signing.public_key().verify(b"other", &signature));

        let kem = KexKeyPair::from_seed(&seq(32));
        assert_eq!(
            hex::encode(hash(kem.public_key().raw())),
            "844af4e4e0adac641effcaed7f15ba1b0163aea4c8685ba3b8e6c8265a39c87b"
        );
        let (ciphertext, secret) =
            KexKeyPair::encapsulate_with(kem.public_key(), &seq(64), &seq(96)).unwrap();
        assert_eq!(
            hex::encode(hash(&ciphertext)),
            "04c24a6e2d503ed4e173933691249e4673f2b0bca81c65a3fab9778035b0fdee"
        );
        assert_eq!(
            hex::encode(secret),
            "36d963ea753b126f20ed22850b8db547dc5a59763ce50dde480a5ac32f66eee0"
        );
        assert_eq!(
            hex::encode(kem.decapsulate(&ciphertext).unwrap()),
            hex::encode(secret)
        );
        // a changed ciphertext gives another secret instead of an error
        for (at, expected) in [
            (
                0,
                "904799b8b0726f58ef68c40efe8d17ca4ffb5b6d00f8499017ac9ee47f5f84f0",
            ),
            (
                1088,
                "754b57c5f4f335657bb1adfb9f67eecfdc8fa979a2007c2a63227c54cbe22cce",
            ),
        ] {
            let mut changed = ciphertext.clone();
            changed[at] ^= 1;
            assert_eq!(hex::encode(kem.decapsulate(&changed).unwrap()), expected);
        }
    }

    #[test]
    fn rfc7748_x25519() {
        let alice = <[u8; 32]>::try_from(
            hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            hex::encode(x25519_dalek::x25519(alice, X25519_BASEPOINT)),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
        let bob = <[u8; 32]>::try_from(
            hex::decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            hex::encode(x25519(&alice, &bob).unwrap()),
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        );
    }

    #[test]
    fn typed_keys_round_trip() {
        let pair = SigningKeyPair::generate();
        let text = pair.public_key().to_string();
        assert!(text.starts_with("ml-dsa-65:"));
        assert_eq!(&TypedKey::parse(&text).unwrap(), pair.public_key());
        assert!(TypedKey::parse("ml-dsa-65:AAAA").is_err());
        assert!(TypedKey::parse("ed25519:AAAA").is_err());
        let restored = SigningKeyPair::from_private_string(&pair.to_private_string()).unwrap();
        assert_eq!(restored.public_key(), pair.public_key());
        assert!(KexKeyPair::from_private_string(&pair.to_private_string()).is_err());
    }
}
