//! Key files (`.sbkey`): account identities, sessions, bots and hosts.

use super::container::{FileKey, SocialboxFile, read_header};
use super::write_atomically;
use crate::crypto::{CryptoParams, SigningKeyPair, TypedKey};
use crate::encoding::{Bytes, Value};
use crate::error::{Error, Result};
use crate::objects::{
    AccountLogEntry, AccountLogEntryType, AccountLogHead, AccountState, BotKey, HostKey,
    PeerAddress, RelationshipHead,
};
use crate::protocol::{TransportType, now_ms};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use std::collections::BTreeMap;
use std::path::Path;
use uuid::Uuid;

/// The mime type of key files (`.sbkey`).
pub const AUTHKEY: &str = "socialbox/authkey";

/// What a key file holds.
pub mod key_type {
    /// An account's identity: its address and account key.
    pub const ACCOUNT: &str = "account";
    /// A session's keys and state.
    pub const SESSION: &str = "session";
    /// A bot's key.
    pub const BOT: &str = "bot";
    /// A server's host key, which its operator signs in with.
    pub const HOST: &str = "host";
}

pub(super) fn locks(password: Option<&str>) -> Vec<FileKey> {
    password
        .map(|p| vec![FileKey::Password(p.to_owned())])
        .unwrap_or_default()
}

/// Encodes an `.sbkey` file.
///
/// # Errors
///
/// Fails as [`encode_key_file_with`] does.
pub fn encode_key_file<T: Serialize>(
    kind: &str,
    data: &T,
    password: Option<&str>,
) -> Result<Vec<u8>> {
    encode_key_file_with(kind, data, &locks(password))
}

/// Encodes an `.sbkey` file sealed under any keys (none: in the clear).
///
/// # Errors
///
/// Fails when the data does not encode, or a lock cannot seal the file.
pub fn encode_key_file_with<T: Serialize>(
    kind: &str,
    data: &T,
    locks: &[FileKey],
) -> Result<Vec<u8>> {
    SocialboxFile::of(AUTHKEY, vec![("type".into(), kind.into())], data)?.to_bytes(locks)
}

/// Decodes an `.sbkey` file of a kind.
///
/// # Errors
///
/// Fails as [`decode_key_file_with`] does.
pub fn decode_key_file<T: DeserializeOwned>(
    bytes: &[u8],
    kind: &str,
    password: Option<&str>,
) -> Result<T> {
    decode_key_file_with(bytes, kind, locks(password).first())
}

/// Whether a Socialbox file is sealed (so opening it needs a key or passphrase).
///
/// # Errors
///
/// Fails when the bytes do not start with a Socialbox file header.
pub fn key_file_is_locked(bytes: &[u8]) -> Result<bool> {
    Ok(read_header(bytes)?.is_encrypted())
}

/// Decodes an `.sbkey` file of a kind with any key.
///
/// # Errors
///
/// Fails when the bytes are not a key file, do not open with `key`, are of another kind, or do not hold `T`.
pub fn decode_key_file_with<T: DeserializeOwned>(
    bytes: &[u8],
    kind: &str,
    key: Option<&FileKey>,
) -> Result<T> {
    let file = SocialboxFile::from_bytes(bytes, key)?.require(AUTHKEY)?;
    match file.property("type").and_then(Value::as_str) {
        Some(k) if k == kind => file.object(),
        other => Err(Error::invalid(format!(
            "expected a {kind} key, got {}",
            other.unwrap_or("nothing")
        ))),
    }
}

/// A server's key file, which its operator signs in with as `host@domain`. It holds the host private key itself, so
/// whoever has it can act as the server anywhere.
#[derive(Debug, Clone)]
pub struct HostKeyFile {
    /// The server, `host@domain`.
    pub address: PeerAddress,
    /// The server's host key.
    pub host_key: SigningKeyPair,
    /// When the file was made, in milliseconds since the Unix epoch.
    pub created: i64,
}

#[derive(Serialize, Deserialize)]
struct HostKeyData {
    pub(super) address: PeerAddress,
    pub(super) host_key: String,
    pub(super) created: i64,
}

impl HostKeyFile {
    /// Encodes the file sealed under any keys.
    ///
    /// # Errors
    ///
    /// Fails as [`encode_key_file_with`] does.
    pub fn export_with(&self, locks: &[FileKey]) -> Result<Vec<u8>> {
        let data = HostKeyData {
            address: self.address.clone(),
            host_key: self.host_key.to_private_string(),
            created: self.created,
        };
        encode_key_file_with(key_type::HOST, &data, locks)
    }

    /// Decodes a file sealed under any key.
    ///
    /// # Errors
    ///
    /// Fails as [`decode_key_file_with`] does, or when the file names no server or holds no ML-DSA-65 seed.
    pub fn from_bytes_with(bytes: &[u8], key: Option<&FileKey>) -> Result<Self> {
        let d: HostKeyData = decode_key_file_with(bytes, key_type::HOST, key)?;
        if !d.address.is_host() {
            return Err(Error::invalid("the host key file names no server"));
        }
        Ok(Self {
            address: d.address,
            host_key: SigningKeyPair::from_private_string(&d.host_key)?,
            created: d.created,
        })
    }
}

/// A key file someone signs in with, whichever kind it is.
#[derive(Clone)]
pub enum AuthKey {
    /// An account's key file.
    Account(Box<IdentityFile>),
    /// A bot's key file.
    Bot(Box<BotKey>),
    /// A server's key file.
    Host(Box<HostKeyFile>),
}

impl std::fmt::Debug for AuthKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // a bot's key prints its secrets, so only the address
        write!(f, "AuthKey[{}]", self.address())
    }
}

impl AuthKey {
    /// Opens a key file and tells which kind it is.
    ///
    /// # Errors
    ///
    /// Fails as [`decode_key_file_with`] does, or when the file is no account, bot or host key (an exported session is
    /// restored with [`SocialboxClient::restore`](crate::SocialboxClient::restore) instead).
    pub fn from_bytes_with(bytes: &[u8], key: Option<&FileKey>) -> Result<Self> {
        let kind = read_header(bytes)?
            .properties
            .iter()
            .find(|(k, _)| k.as_str() == Some("type"))
            .and_then(|(_, v)| v.as_str().map(str::to_owned));
        match kind.as_deref() {
            Some(key_type::ACCOUNT) => {
                IdentityFile::from_bytes_with(bytes, key).map(|k| Self::Account(Box::new(k)))
            }
            Some(key_type::BOT) => {
                decode_key_file_with(bytes, key_type::BOT, key).map(|k| Self::Bot(Box::new(k)))
            }
            Some(key_type::HOST) => {
                HostKeyFile::from_bytes_with(bytes, key).map(|k| Self::Host(Box::new(k)))
            }
            other => Err(Error::invalid(format!(
                "expected an account, bot or host key, got {}",
                other.unwrap_or("nothing")
            ))),
        }
    }

    /// Who the key signs in as.
    #[must_use]
    pub fn address(&self) -> &PeerAddress {
        match self {
            Self::Account(key) => &key.address,
            Self::Bot(key) => &key.address,
            Self::Host(key) => &key.address,
        }
    }
}

/// An account key file.
#[derive(Clone)]
pub struct IdentityFile {
    /// The account's address.
    pub address: PeerAddress,
    /// The key that signs the account's log.
    pub account_key: SigningKeyPair,
    /// When it was created, in milliseconds since the Unix epoch.
    pub created: i64,
    /// Last rotation (0 if never).
    pub rotated: i64,
    /// The server's algorithms, once verified.
    pub crypto: Option<CryptoParams>,
    /// The server's host keys, once verified.
    pub host_keys: Vec<HostKey>,
    /// The account log head seen.
    pub log_head: Option<AccountLogHead>,
    /// The address the account was created with, which its key derivations bind; `None` when it never moved.
    pub origin: Option<PeerAddress>,
}

#[skip_serializing_none]
#[derive(Serialize, Deserialize)]
pub(super) struct IdentityData {
    pub(super) address: PeerAddress,
    pub(super) account_key: String,
    pub(super) created: i64,
    #[serde(default)]
    rotated: i64,
    pub(super) crypto: Option<CryptoParams>,
    #[serde(default)]
    host_keys: Vec<HostKey>,
    log_head: Option<AccountLogHead>,
    pub(super) origin: Option<PeerAddress>,
}

impl IdentityFile {
    /// A new account key for an address.
    #[must_use]
    pub fn generate(address: PeerAddress) -> Self {
        Self {
            address,
            account_key: SigningKeyPair::generate(),
            created: now_ms(),
            rotated: 0,
            crypto: None,
            host_keys: vec![],
            log_head: None,
            origin: None,
        }
    }

    /// Encodes the file.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::export_with`] does.
    pub fn export(&self, password: Option<&str>) -> Result<Vec<u8>> {
        self.export_with(&locks(password))
    }

    /// Encodes the file sealed under any keys.
    ///
    /// # Errors
    ///
    /// Fails as [`encode_key_file_with`] does.
    pub fn export_with(&self, locks: &[FileKey]) -> Result<Vec<u8>> {
        let data = IdentityData {
            address: self.address.clone(),
            account_key: self.account_key.to_private_string(),
            created: self.created,
            rotated: self.rotated,
            crypto: self.crypto.clone(),
            host_keys: self.host_keys.clone(),
            log_head: self.log_head.clone(),
            origin: self.origin.clone(),
        };
        encode_key_file_with(key_type::ACCOUNT, &data, locks)
    }

    /// Decodes a file.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::from_bytes_with`] does.
    pub fn from_bytes(bytes: &[u8], password: Option<&str>) -> Result<Self> {
        Self::from_bytes_with(bytes, locks(password).first())
    }

    /// Decodes a file sealed under any key.
    ///
    /// # Errors
    ///
    /// Fails as [`decode_key_file_with`] does, or when the stored key is not an ML-DSA-65 seed.
    pub fn from_bytes_with(bytes: &[u8], key: Option<&FileKey>) -> Result<Self> {
        let d: IdentityData = decode_key_file_with(bytes, key_type::ACCOUNT, key)?;
        Ok(Self {
            address: d.address,
            account_key: SigningKeyPair::from_private_string(&d.account_key)?,
            created: d.created,
            rotated: d.rotated,
            crypto: d.crypto,
            host_keys: d.host_keys,
            log_head: d.log_head,
            origin: d.origin,
        })
    }

    /// Saves the file.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::export`] and [`write_atomically`] do.
    pub fn save(&self, path: &Path, password: Option<&str>) -> Result<()> {
        write_atomically(path, &self.export(password)?)
    }

    /// Loads a file.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be read, or as [`Self::from_bytes`] does.
    pub fn load(path: &Path, password: Option<&str>) -> Result<Self> {
        Self::from_bytes(&std::fs::read(path)?, password)
    }

    /// With what was verified about the server and log.
    #[must_use]
    pub fn with_verification(
        mut self,
        crypto: CryptoParams,
        host_keys: Vec<HostKey>,
        log_head: AccountLogHead,
    ) -> Self {
        self.crypto = Some(crypto);
        self.host_keys = host_keys;
        self.log_head = Some(log_head);
        self
    }

    /// The next account key (for rotation).
    #[must_use]
    pub fn next(&self) -> Self {
        Self {
            account_key: SigningKeyPair::generate(),
            rotated: now_ms(),
            log_head: None,
            ..self.clone()
        }
    }

    /// The address the account was created with.
    #[must_use]
    pub fn origin(&self) -> &PeerAddress {
        self.origin.as_ref().unwrap_or(&self.address)
    }

    /// The identity after the account moved to `address`; the origin stays.
    #[must_use]
    pub fn moved_to(&self, address: PeerAddress) -> Self {
        Self {
            origin: Some(self.origin().clone()),
            address,
            crypto: None,
            host_keys: vec![],
            log_head: None,
            ..self.clone()
        }
    }

    /// The account kex key pair.
    #[must_use]
    pub fn account_kex_key(&self) -> crate::crypto::KexKeyPair {
        crate::crypto::sync::account_kex_key_pair(self.origin(), &self.account_key)
    }

    /// The genesis entry; for a moved account it names the origin, which asks the server to take the account in.
    #[must_use]
    pub fn genesis(&self) -> AccountLogEntry {
        AccountLogEntry::genesis(
            self.origin(),
            &self.account_key,
            self.account_kex_key().public_key().clone(),
        )
    }

    /// Signs a `session_add` entry for a session key.
    #[must_use]
    pub fn add_session(
        &self,
        head: &AccountState,
        signing_key: &TypedKey,
        kex_key: &TypedKey,
    ) -> AccountLogEntry {
        AccountLogEntry::create(
            Some(head),
            &self.address,
            AccountLogEntryType::SessionAdd,
            signing_key.clone(),
            Some(kex_key.clone()),
            vec![],
            None,
            None,
            &self.account_key,
        )
    }

    /// A `session_revoke` entry, saying whether the session was taken.
    #[must_use]
    pub fn revoke_session(
        &self,
        head: &AccountState,
        session: &TypedKey,
        blocks: Option<RelationshipHead>,
        revocations: Option<RelationshipHead>,
        taken: Option<Vec<Bytes>>,
    ) -> AccountLogEntry {
        AccountLogEntry::revoke(
            head,
            &self.address,
            session.clone(),
            blocks,
            revocations,
            taken,
            &self.account_key,
        )
    }

    /// An `account_key_rotate` entry to `next`.
    #[must_use]
    pub fn rotate_account_key(&self, head: &AccountState, next: &IdentityFile) -> AccountLogEntry {
        AccountLogEntry::create(
            Some(head),
            &self.address,
            AccountLogEntryType::AccountKeyRotate,
            next.account_key.public_key().clone(),
            Some(next.account_kex_key().public_key().clone()),
            vec![],
            None,
            None,
            &self.account_key,
        )
    }
}

impl std::fmt::Debug for IdentityFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityFile")
            .field("address", &self.address)
            .field("account_key", self.account_key.public_key())
            .finish_non_exhaustive()
    }
}

/// An exported session: everything needed to renew it with a new handshake. Transport keys are never written down.
#[skip_serializing_none]
#[derive(Clone, Serialize, Deserialize)]
pub struct SessionFile {
    /// Account (absent for an anonymous session).
    pub address: Option<PeerAddress>,
    /// The domain of the session's server.
    pub domain: String,
    /// The transport the session was opened over.
    pub transport: TransportType,
    /// The session's UUID.
    pub session_uuid: Uuid,
    /// Session signing key (private string).
    pub identity_key: Option<String>,
    /// Session kex key (private string).
    pub encryption_key: Option<String>,
    /// Root secrets, generation 1 first, empty for a void generation.
    #[serde(default, with = "voids")]
    pub root_secrets: Vec<Bytes>,
    /// Sync heads by collection.
    #[serde(default)]
    pub sync_heads: BTreeMap<String, i64>,
    /// What the session pinned of the account's own log.
    pub log_pins: Option<crate::objects::AccountPins>,
    /// The name the client software reports.
    pub client_name: Option<String>,
    /// The version the client software reports.
    pub client_version: Option<String>,
    /// The keys of the local history's archives, so a restored session can read them, empty where unknown.
    #[serde(default, with = "voids::optional")]
    pub archive_keys: Option<Vec<Bytes>>,
    /// The address the account was created with; `None` when it never moved.
    #[serde(default)]
    pub origin: Option<PeerAddress>,
    /// The private keys the session's key boxes are sealed to after `encryption_key`, oldest first.
    #[serde(default)]
    pub box_keys: Vec<String>,
    /// The vault secrets not deleted yet, by generation.
    #[serde(default, with = "generations")]
    pub vaults: BTreeMap<i64, Bytes>,
}

/// Secrets by generation, where one without a secret is empty in memory and nil in a session file.
mod voids {
    use super::Bytes;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(super) fn serialize<S: Serializer>(
        secrets: &[Bytes],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let held: Vec<Option<&Bytes>> = secrets
            .iter()
            .map(|s| Some(s).filter(|s| !s.0.is_empty()))
            .collect();
        held.serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Bytes>, D::Error> {
        Ok(optional::deserialize(deserializer)?.unwrap_or_default())
    }

    pub(super) mod optional {
        use super::{Bytes, Deserialize, Deserializer, Serializer};

        pub(in super::super) fn serialize<S: Serializer>(
            secrets: &Option<Vec<Bytes>>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match secrets {
                Some(secrets) => super::serialize(secrets, serializer),
                None => serializer.serialize_none(),
            }
        }

        pub(in super::super) fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<Vec<Bytes>>, D::Error> {
            let held = Option::<Vec<Option<Bytes>>>::deserialize(deserializer)?;
            Ok(held.map(|s| s.into_iter().map(Option::unwrap_or_default).collect()))
        }
    }
}

/// Generation numbers as the text a document's map keys must be.
mod generations {
    use super::{BTreeMap, Bytes};
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};

    pub(super) fn serialize<S: Serializer>(
        map: &BTreeMap<i64, Bytes>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let named: BTreeMap<String, &Bytes> = map.iter().map(|(g, v)| (g.to_string(), v)).collect();
        named.serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<i64, Bytes>, D::Error> {
        Option::<BTreeMap<String, Bytes>>::deserialize(deserializer)?
            .unwrap_or_default()
            .into_iter()
            .map(|(g, v)| Ok((g.parse().map_err(D::Error::custom)?, v)))
            .collect()
    }
}

impl SessionFile {
    /// Encodes the file.
    ///
    /// # Errors
    ///
    /// Fails as [`encode_key_file`] does.
    pub fn export(&self, password: Option<&str>) -> Result<Vec<u8>> {
        encode_key_file(key_type::SESSION, self, password)
    }

    /// Decodes a file.
    ///
    /// # Errors
    ///
    /// Fails as [`decode_key_file`] does.
    pub fn from_bytes(bytes: &[u8], password: Option<&str>) -> Result<Self> {
        decode_key_file(bytes, key_type::SESSION, password)
    }

    /// Encodes the file sealed under any keys.
    ///
    /// # Errors
    ///
    /// Fails as [`encode_key_file_with`] does.
    pub fn export_with(&self, locks: &[FileKey]) -> Result<Vec<u8>> {
        encode_key_file_with(key_type::SESSION, self, locks)
    }

    /// Decodes a file sealed under any key.
    ///
    /// # Errors
    ///
    /// Fails as [`decode_key_file_with`] does.
    pub fn from_bytes_with(bytes: &[u8], key: Option<&FileKey>) -> Result<Self> {
        decode_key_file_with(bytes, key_type::SESSION, key)
    }

    /// Saves the file.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::export`] and [`write_atomically`] do.
    pub fn save(&self, path: &Path, password: Option<&str>) -> Result<()> {
        write_atomically(path, &self.export(password)?)
    }

    /// Loads a file.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be read, or as [`Self::from_bytes`] does.
    pub fn load(path: &Path, password: Option<&str>) -> Result<Self> {
        Self::from_bytes(&std::fs::read(path)?, password)
    }
}

impl std::fmt::Debug for SessionFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionFile")
            .field("address", &self.address)
            .field("domain", &self.domain)
            .field("session_uuid", &self.session_uuid)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::{map_get, to_value};
    use crate::files::container::MAGIC;

    /// A host key file for `host@example.com`, written by a Socialbox server with a key made for this test.
    const HOST_KEY: &str = "53424f580d0a1a0a000100000011736f6369616c626f782f617574686b65790000002782a474797065a4686f73\
        74a966696c655f75756964c4101d142445f71cbe430fab0190783be10c01000000000000006b83a76164647265\
        7373b0686f7374406578616d706c652e636f6da8686f73745f6b6579d9356d6c2d6473612d36353a483331586c\
        32714c353147706b624a36384245576f4b52443737432d4b696e426c52767674766371495f6ba7637265617465\
        64cf000001a29739fc1800000000000000000b81a873656374696f6e7301";

    #[test]
    fn opens_every_kind_of_key_file() {
        let bytes = hex::decode(HOST_KEY).unwrap();
        let AuthKey::Host(host) = AuthKey::from_bytes_with(&bytes, None).unwrap() else {
            panic!("the host key file is of another kind");
        };
        assert_eq!(host.address.to_string(), "host@example.com");
        assert_eq!(
            host.host_key.to_private_string(),
            "ml-dsa-65:H31Xl2qL51GpkbJ68BEWoKRD77C-KinBlRvvtvcqI_k"
        );

        let lock = FileKey::Password("a passphrase".into());
        let sealed = host.export_with(std::slice::from_ref(&lock)).unwrap();
        assert!(AuthKey::from_bytes_with(&sealed, None).is_err());
        let opened = AuthKey::from_bytes_with(&sealed, Some(&lock)).unwrap();
        assert_eq!(opened.address(), &host.address);

        let alice = crate::objects::PeerAddress::parse("alice@coffee.com").unwrap();
        let identity = IdentityFile::generate(alice.clone());
        let opened = AuthKey::from_bytes_with(&identity.export(None).unwrap(), None).unwrap();
        assert!(matches!(opened, AuthKey::Account(k) if k.address == alice));
        // a host key file always names a server
        let odd = HostKeyFile {
            address: alice,
            ..*host
        };
        assert!(AuthKey::from_bytes_with(&odd.export_with(&[]).unwrap(), None).is_err());
        let session = encode_key_file(key_type::SESSION, &"keys", None).unwrap();
        assert!(AuthKey::from_bytes_with(&session, None).is_err());
    }

    #[test]
    fn session_files_hold_nil_for_a_void_generation() {
        let secrets = vec![Bytes(vec![1; 32]), Bytes::default(), Bytes(vec![3; 32])];
        let file = SessionFile {
            address: None,
            domain: "coffee.com".into(),
            transport: TransportType::Tcp,
            session_uuid: Uuid::nil(),
            identity_key: None,
            encryption_key: None,
            root_secrets: secrets.clone(),
            sync_heads: BTreeMap::new(),
            log_pins: None,
            client_name: None,
            client_version: None,
            archive_keys: Some(secrets.clone()),
            origin: None,
            box_keys: vec![],
            vaults: BTreeMap::new(),
        };
        let encoded = to_value(&file).unwrap();
        for name in ["root_secrets", "archive_keys"] {
            let Some(Value::Array(held)) = map_get(&encoded, name) else {
                panic!("{name} is missing");
            };
            assert!(held[0].is_bin() && held[1].is_nil() && held[2].is_bin());
        }
        let read = SessionFile::from_bytes(&file.export(None).unwrap(), None).unwrap();
        assert_eq!(read.root_secrets, secrets);
        assert_eq!(read.archive_keys, Some(secrets));
    }

    #[test]
    fn key_files_seal_under_any_key() {
        let address = crate::objects::PeerAddress::parse("alice@coffee.com").unwrap();
        let identity = IdentityFile::generate(address);
        let device = FileKey::Secret {
            id: "device:1".into(),
            key: vec![9; 32],
        };
        let sealed = identity.export_with(std::slice::from_ref(&device)).unwrap();
        assert!(key_file_is_locked(&sealed).unwrap());
        assert_eq!(
            IdentityFile::from_bytes_with(&sealed, Some(&device))
                .unwrap()
                .address,
            identity.address
        );
        let wrong = FileKey::Secret {
            id: "device:1".into(),
            key: vec![8; 32],
        };
        assert!(IdentityFile::from_bytes_with(&sealed, Some(&wrong)).is_err());
        let clear = identity.export_with(&[]).unwrap();
        assert!(!key_file_is_locked(&clear).unwrap());
        assert!(IdentityFile::from_bytes(&clear, None).is_ok());
    }

    #[test]
    fn key_files_round_trip() {
        let identity = IdentityFile::generate(PeerAddress::parse("alice@coffee.com").unwrap());
        let plain = identity.export(None).unwrap();
        assert_eq!(&plain[..8], &MAGIC);
        assert_eq!(
            IdentityFile::from_bytes(&plain, None)
                .unwrap()
                .account_key
                .public_key(),
            identity.account_key.public_key()
        );
        let secret = FileKey::Secret {
            id: "k".into(),
            key: vec![9; 32],
        };
        let file = SocialboxFile::of(AUTHKEY, vec![("type".into(), "bot".into())], &"x").unwrap();
        let mut sealed = file.to_bytes(std::slice::from_ref(&secret)).unwrap();
        assert_eq!(
            SocialboxFile::from_bytes(&sealed, Some(&secret)).unwrap(),
            file
        );
        assert!(
            SocialboxFile::from_bytes(
                &sealed,
                Some(&FileKey::Secret {
                    id: "k".into(),
                    key: vec![8; 32]
                })
            )
            .is_err()
        );
        let last = sealed.len() - 1;
        sealed[last] ^= 1;
        assert!(SocialboxFile::from_bytes(&sealed, Some(&secret)).is_err());
        assert!(decode_key_file::<IdentityData>(&plain, key_type::SESSION, None).is_err());
    }
}
