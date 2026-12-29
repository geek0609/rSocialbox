//! Discovery and server trust and the handshake hellos.

use super::{AccountLogEntry, PeerAddress, Picture, Signed};
use crate::StandardError;
use crate::crypto::{CryptoParams, HASH_LENGTH, SigningKeyPair, TypedKey, hash};
use crate::encoding::{Bytes, Encoding, LpWriter, Value, b64, decode_typed, encode_typed, unb64};
use crate::error::{Error, Result};
use crate::protocol::{
    DNS_VERSION, ServerProperty, TransportType, VERSION, WEBSOCKET_PATH, constant, label, now_ms,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_with::skip_serializing_none;
use std::collections::BTreeMap;
use uuid::Uuid;

fn is_expired(expires: i64, now_ms: i64) -> bool {
    expires != 0 && expires.saturating_mul(1000) <= now_ms
}

/// A published host key fingerprint with its expiry in seconds (0 = never), written `<base64url>/<expires>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HostKeyFingerprint {
    /// The 32 byte key fingerprint.
    pub fingerprint: [u8; 32],
    /// Expiry in seconds since the epoch; 0 never expires.
    pub expires: i64,
}

impl HostKeyFingerprint {
    /// Parses `<base64url>[/<expires>]`.
    ///
    /// # Errors
    ///
    /// Fails when the fingerprint is not canonical base64url of the right length, or the expiry is not a number.
    pub fn parse(value: &str) -> Result<Self> {
        let (fp, expires) = match value.rsplit_once('/') {
            Some((fp, e)) => (
                fp.trim(),
                e.trim()
                    .parse()
                    .map_err(|_| Error::crypto("malformed host key fingerprint"))?,
            ),
            None => (value.trim(), 0),
        };
        let fingerprint = unb64(fp)
            .ok()
            .and_then(|f| <[u8; 32]>::try_from(f).ok())
            .ok_or_else(|| Error::crypto("host key fingerprints are 32 bytes"))?;
        Ok(Self {
            fingerprint,
            expires,
        })
    }

    /// The fingerprint of a host key.
    #[must_use]
    pub fn of(key: &HostKey) -> Self {
        Self {
            fingerprint: key.key.fingerprint(),
            expires: key.expires,
        }
    }

    /// Whether it is a key's fingerprint.
    #[must_use]
    pub fn matches(&self, key: &TypedKey) -> bool {
        self.fingerprint == key.fingerprint()
    }

    /// Whether it expired.
    #[must_use]
    pub fn is_expired(&self, now_ms: i64) -> bool {
        is_expired(self.expires, now_ms)
    }
}

impl std::fmt::Display for HostKeyFingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", b64(&self.fingerprint), self.expires)
    }
}

impl Serialize for HostKeyFingerprint {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for HostKeyFingerprint {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Self::parse(&String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

/// A host key with its expiry in seconds (0 = never), written `<typed key>/<expires>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HostKey {
    /// The key.
    pub key: TypedKey,
    /// Expiry in seconds; 0 never expires.
    pub expires: i64,
}

impl HostKey {
    /// Whether it expired.
    #[must_use]
    pub fn is_expired(&self, now_ms: i64) -> bool {
        is_expired(self.expires, now_ms)
    }
}

impl Serialize for HostKey {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(&format_args!("{}/{}", self.key, self.expires))
    }
}

impl<'de> Deserialize<'de> for HostKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        let (key, expires) = match text.rsplit_once('/') {
            Some((k, e)) if !e.contains(':') => {
                (k, e.trim().parse().map_err(serde::de::Error::custom)?)
            }
            _ => (text.as_str(), 0),
        };
        Ok(HostKey {
            key: TypedKey::parse(key.trim()).map_err(serde::de::Error::custom)?,
            expires,
        })
    }
}

/// A domain's `_socialbox` TXT record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    /// The server host.
    pub host: String,
    /// The port.
    pub port: u16,
    /// Whether connections use TLS.
    pub tls: bool,
    /// The algorithms of each role.
    pub crypto: CryptoParams,
    /// Published host key fingerprints (1 to 4).
    pub keys: Vec<HostKeyFingerprint>,
}

impl DnsRecord {
    /// Parses a record (strings already concatenated).
    ///
    /// # Errors
    ///
    /// Fails with [`StandardError::ServerUnavailable`](crate::StandardError::ServerUnavailable) when the record is not
    /// a well-formed Socialbox record.
    pub fn parse(txt: &str) -> Result<Self> {
        let bad = |m: &str| {
            Error::protocol(
                StandardError::ServerUnavailable,
                format!("malformed DNS record: {m}"),
            )
        };
        let mut params: BTreeMap<String, String> = BTreeMap::new();
        for part in txt.replace('"', "").split(';') {
            if let Some((k, v)) = part.split_once('=') {
                let k = k.trim().to_lowercase();
                if !k.is_empty() {
                    params.entry(k).or_insert_with(|| v.trim().to_owned());
                }
            }
        }
        if params.get("v").map(String::as_str) != Some(DNS_VERSION) {
            return Err(bad("not a Socialbox SB record"));
        }
        let host_value = params
            .get("host")
            .filter(|h| !h.is_empty())
            .ok_or_else(|| bad("no host"))?;
        let tls = params
            .get("tls")
            .is_some_and(|t| t == "1" || t.eq_ignore_ascii_case("true"));
        let (host, port) = match host_value.rsplit_once(':') {
            Some((h, p)) if !h.is_empty() => (
                h.to_owned(),
                p.parse::<u16>()
                    .ok()
                    .filter(|p| *p > 0)
                    .ok_or_else(|| bad("invalid port"))?,
            ),
            _ => (host_value.clone(), if tls { 443 } else { 80 }),
        };
        let valid_host = !host.is_empty()
            && host.len() <= 253
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            && host.as_bytes()[0].is_ascii_alphanumeric()
            && host.as_bytes()[host.len() - 1].is_ascii_alphanumeric();
        if !valid_host {
            return Err(bad("invalid host"));
        }
        let role = |name: &str| {
            params
                .get(name)
                .filter(|v| !v.is_empty())
                .cloned()
                .ok_or_else(|| bad(&format!("no '{name}' algorithm")))
        };
        let crypto = CryptoParams {
            sign: role("sign")?,
            kex: role("kex")?,
            kdf: role("kdf")?,
            aead: role("aead")?,
            hash: role("hash")?,
            mac: role("mac")?,
            pbkdf: role("pbkdf")?,
        };
        let keys = params
            .get("keys")
            .ok_or_else(|| bad("no host keys"))?
            .split(',')
            .filter(|k| !k.trim().is_empty())
            .map(HostKeyFingerprint::parse)
            .collect::<Result<Vec<_>>>()
            .map_err(|_| bad("malformed host key"))?;
        if keys.is_empty() || keys.len() > 4 {
            return Err(bad("records publish 1 to 4 host keys"));
        }
        Ok(Self {
            host,
            port,
            tls,
            crypto,
            keys,
        })
    }

    /// The endpoint of a transport.
    #[must_use]
    pub fn endpoint(&self, transport: TransportType) -> String {
        let address = format!("{}:{}", self.host, self.port);
        match transport {
            TransportType::Tcp => {
                format!("{}{address}", if self.tls { "tls://" } else { "tcp://" })
            }
            TransportType::WebSocket => format!(
                "{}{address}{WEBSOCKET_PATH}",
                if self.tls { "wss://" } else { "ws://" }
            ),
            TransportType::Http => {
                format!("{}{address}", if self.tls { "https://" } else { "http://" })
            }
            TransportType::Http3 => format!("https://{address}"),
        }
    }

    /// The unexpired keys.
    #[must_use]
    pub fn active_keys(&self, now_ms: i64) -> Vec<HostKeyFingerprint> {
        self.keys
            .iter()
            .filter(|k| !k.is_expired(now_ms))
            .cloned()
            .collect()
    }

    /// The unexpired published fingerprint of a key.
    #[must_use]
    pub fn active_key(&self, key: &TypedKey, now_ms: i64) -> Option<HostKeyFingerprint> {
        self.active_keys(now_ms)
            .into_iter()
            .find(|k| k.matches(key))
    }

    /// Whether host keys are exactly the published ones, expiries included.
    pub fn publishes_exactly(&self, keys: &[HostKey]) -> bool {
        let mut a: Vec<_> = self.keys.clone();
        let mut b: Vec<_> = keys.iter().map(HostKeyFingerprint::of).collect();
        a.sort_by_key(|k| (k.fingerprint, k.expires));
        b.sort_by_key(|k| (k.fingerprint, k.expires));
        a.dedup();
        b.dedup();
        a == b
    }
}

named_enum! {
    /// What an endorsed host key is to the server.
    pub enum EndorsementRole { Successor = "successor", Former = "former" }
}

/// One host key vouching for another of the same server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostKeyEndorsement {
    /// The server.
    pub domain: String,
    /// The endorsed key.
    pub key: TypedKey,
    /// Whether it comes after or came before the endorser.
    pub role: EndorsementRole,
    /// Until when a former key signed, in milliseconds since the Unix epoch, 0 for a successor.
    #[serde(default)]
    pub until: i64,
    /// When the endorsement was made, in milliseconds since the Unix epoch.
    pub issued: i64,
    /// The key that vouches.
    pub endorser: TypedKey,
    /// Its signature.
    pub signature: Bytes,
}

impl HostKeyEndorsement {
    /// Endorses the key that follows this one.
    #[must_use]
    pub fn successor(domain: &str, key: &TypedKey, issued: i64, endorser: &SigningKeyPair) -> Self {
        Self::create(domain, key, EndorsementRole::Successor, 0, issued, endorser)
    }

    /// Endorses a key that signed for this server until a time.
    #[must_use]
    pub fn former(domain: &str, key: &TypedKey, until: i64, endorser: &SigningKeyPair) -> Self {
        Self::create(
            domain,
            key,
            EndorsementRole::Former,
            until,
            now_ms(),
            endorser,
        )
    }

    fn create(
        domain: &str,
        key: &TypedKey,
        role: EndorsementRole,
        until: i64,
        issued: i64,
        endorser: &SigningKeyPair,
    ) -> Self {
        let mut endorsement = Self {
            domain: domain.into(),
            key: key.clone(),
            role,
            until,
            issued,
            endorser: endorser.public_key().clone(),
            signature: Bytes::default(),
        };
        endorsement.signature = Bytes(endorser.sign(&endorsement.tbs()));
        endorsement
    }
}

impl Signed for HostKeyEndorsement {
    fn tbs(&self) -> Vec<u8> {
        LpWriter::label(label::HOST_KEY_ENDORSEMENT)
            .str(&self.domain)
            .key(Some(&self.key))
            .str(self.role.name())
            .int(self.until)
            .int(self.issued)
            .key(Some(&self.endorser))
            .finish()
    }

    fn signer(&self) -> Option<&TypedKey> {
        Some(&self.endorser)
    }

    fn signature(&self) -> &[u8] {
        &self.signature
    }

    fn is_well_formed(&self) -> bool {
        match self.role {
            EndorsementRole::Former => self.until > 0,
            EndorsementRole::Successor => self.until == 0,
        }
    }
}

/// Signed server information.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerInfo {
    /// The domain.
    pub domain: String,
    /// The protocol version, `major.minor`.
    pub protocol: String,
    /// The required algorithms.
    pub crypto: CryptoParams,
    /// The published host keys.
    pub keys: Vec<HostKey>,
    /// The offered transports.
    #[serde(default)]
    pub transports: Vec<String>,
    /// The capabilities, the names of the function sets offered, sorted.
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// Properties (numbers or booleans).
    #[serde(default)]
    pub properties: BTreeMap<String, Value>,
    /// The server's display picture, `None` if none.
    pub picture: Option<Picture>,
    /// When it was signed, in milliseconds since the Unix epoch.
    pub issued: i64,
    /// The host key that signed it, one of the server's published keys.
    pub host_key: TypedKey,
    /// The signature over its signing bytes.
    pub signature: Bytes,
    /// Endorsements of newer keys.
    #[serde(default)]
    pub endorsements: Vec<HostKeyEndorsement>,
}

impl Signed for ServerInfo {
    fn tbs(&self) -> Vec<u8> {
        let mut w = self.crypto.write_to(
            LpWriter::label(label::SERVER_INFORMATION)
                .str(&self.domain)
                .str(&self.protocol),
        );
        w = w.int(self.keys.len() as i64);
        for key in &self.keys {
            w = w.key(Some(&key.key)).int(key.expires);
        }
        w = w.int(self.transports.len() as i64);
        for t in &self.transports {
            w = w.str(t);
        }
        let mut capabilities = self.capabilities.clone();
        capabilities.sort();
        capabilities.dedup();
        w = w.int(capabilities.len() as i64);
        for c in &capabilities {
            w = w.str(c);
        }
        w = w.int(self.properties.len() as i64);
        for (name, value) in &self.properties {
            w = w.str(name);
            w = match value {
                Value::Boolean(b) => w.str("bool").bool(*b),
                other => w.str("int").int(other.as_i64().unwrap_or(0)),
            };
        }
        w = Picture::write_optional(w, self.picture.as_ref());
        w.int(self.issued).key(Some(&self.host_key)).finish()
    }
    fn signer(&self) -> Option<&TypedKey> {
        Some(&self.host_key)
    }
    fn signature(&self) -> &[u8] {
        &self.signature
    }
}

/// What a server says about itself in [`ServerInfo`], before it is signed.
#[derive(Debug, Clone, Default)]
pub struct ServerDescription<'a> {
    /// The server's domain.
    pub domain: &'a str,
    /// Its published host keys; the signing key must be among them.
    pub keys: Vec<HostKey>,
    /// The transports it accepts.
    pub transports: &'a [TransportType],
    /// The function sets it runs, by name; `core` is implied and dropped, and duplicates are removed.
    pub capabilities: &'a [&'a str],
    /// Its server properties, by name; an absent property has its default.
    pub properties: BTreeMap<String, Value>,
    /// Its picture, if any.
    pub picture: Option<Picture>,
    /// Endorsements of its host keys by their predecessors.
    pub endorsements: Vec<HostKeyEndorsement>,
}

impl ServerInfo {
    /// Signs `description` now with `host`, one of the keys it lists, into the information served at `GET /info`.
    #[must_use]
    pub fn create(description: ServerDescription<'_>, host: &SigningKeyPair) -> Self {
        let ServerDescription {
            domain,
            keys,
            transports,
            capabilities,
            properties,
            picture,
            endorsements,
        } = description;
        let mut capabilities: Vec<String> = capabilities
            .iter()
            .filter(|c| **c != "core")
            .map(|c| c.to_string())
            .collect();
        capabilities.sort();
        capabilities.dedup();
        let mut info = Self {
            domain: domain.into(),
            protocol: VERSION.into(),
            crypto: CryptoParams::default(),
            keys,
            transports: transports.iter().map(|t| t.name().to_owned()).collect(),
            capabilities,
            properties,
            picture,
            issued: now_ms(),
            host_key: host.public_key().clone(),
            signature: Bytes::default(),
            endorsements,
        };
        info.signature = Bytes(host.sign(&info.tbs()));
        info
    }

    /// A property's value, its default when absent; booleans are 0 or 1.
    #[must_use]
    pub fn property(&self, property: ServerProperty) -> i64 {
        match self.properties.get(property.name) {
            Some(Value::Boolean(b)) => *b as i64,
            Some(v) => v
                .as_i64()
                .map_or(property.default, |n| n.clamp(property.min, property.max)),
            None => property.default,
        }
    }

    /// A boolean property.
    #[must_use]
    pub fn flag(&self, property: ServerProperty) -> bool {
        self.property(property) != 0
    }

    /// Whether every known property has the right type and is within bounds.
    #[must_use]
    pub fn has_properties_within_bounds(&self) -> bool {
        ServerProperty::ALL
            .iter()
            .all(|p| match self.properties.get(p.name) {
                None => true,
                Some(Value::Boolean(_)) => p.boolean,
                Some(v) => !p.boolean && v.as_i64().is_some_and(|n| (p.min..=p.max).contains(&n)),
            })
    }

    /// Whether the server runs a function set (`core` always).
    #[must_use]
    pub fn supports(&self, function_set: &str) -> bool {
        function_set.eq_ignore_ascii_case("core")
            || self
                .capabilities
                .iter()
                .any(|c| c.eq_ignore_ascii_case(function_set))
    }
}

/// A home server's signed statement of who makes one request it tunnels to another server (the `Socialbox-Peer` header),
/// so the target can count its limits per user rather than per proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerAttestation {
    /// The attesting server's domain.
    pub domain: String,
    /// The server the request goes to.
    pub target: String,
    /// An opaque name of the user, stable for the target.
    pub client: String,
    /// The HTTP method.
    pub method: String,
    /// The path.
    pub path: String,
    /// SHA-256 of the body.
    pub body_hash: Bytes,
    /// When it was signed, in milliseconds since the Unix epoch.
    pub issued: i64,
    /// When it expires, in milliseconds since the Unix epoch.
    pub expires: i64,
    /// The host key that signed it, one of the server's published keys.
    pub host_key: TypedKey,
    /// The signature over its signing bytes.
    pub signature: Bytes,
}

/// The request a [`PeerAttestation`] vouches for.
#[derive(Debug, Clone, Copy)]
pub struct AttestedRequest<'a> {
    /// The domain of the server the request goes to.
    pub target: &'a str,
    /// The HTTP method.
    pub method: &'a str,
    /// The request path.
    pub path: &'a str,
    /// The request body; the attestation holds its hash.
    pub body: &'a [u8],
}

impl PeerAttestation {
    /// The longest lifetime of an attestation, in milliseconds.
    pub const MAX_LIFETIME_MS: i64 = 120_000;
    /// The longest `client` value, in characters.
    pub const MAX_CLIENT: usize = 64;
    /// The longest header value, in bytes.
    pub const MAX_HEADER_LENGTH: usize = 10_240;

    /// An attestation, signed now by `host`, that `client` of `domain` sends `request`. It lasts `lifetime_ms`, at
    /// most [`Self::MAX_LIFETIME_MS`].
    #[must_use]
    pub fn create(
        domain: &str,
        client: &str,
        request: &AttestedRequest<'_>,
        lifetime_ms: i64,
        host: &SigningKeyPair,
    ) -> Self {
        let issued = now_ms();
        let mut attestation = Self {
            domain: domain.into(),
            target: request.target.into(),
            client: client.into(),
            method: request.method.into(),
            path: request.path.into(),
            body_hash: Bytes(hash(request.body).to_vec()),
            issued,
            expires: issued + lifetime_ms.min(Self::MAX_LIFETIME_MS),
            host_key: host.public_key().clone(),
            signature: Bytes::default(),
        };
        attestation.signature = Bytes(host.sign(&attestation.tbs()));
        attestation
    }

    /// Whether it is current at `now` (milliseconds since the Unix epoch), about `request`, and signed by its host
    /// key. Whether that key is the domain's is checked separately, against the domain's published keys.
    #[must_use]
    pub fn verify(&self, request: &AttestedRequest<'_>, now: i64) -> bool {
        self.target.eq_ignore_ascii_case(request.target)
            && self.method.eq_ignore_ascii_case(request.method)
            && self.path == request.path
            && self.issued <= now.saturating_add(constant::MAX_CLOCK_SKEW_MS)
            && self.expires.saturating_add(constant::MAX_CLOCK_SKEW_MS) > now
            && self.body_hash.as_slice() == hash(request.body)
            && self.verify_signature()
    }

    /// The header's value.
    ///
    /// # Errors
    ///
    /// Fails when the attestation does not encode.
    pub fn to_header(&self) -> Result<String> {
        Ok(b64(&encode_typed(Encoding::Msgpack, self)?))
    }

    /// The attestation of a header's value.
    ///
    /// # Errors
    ///
    /// Fails when the value is longer than [`Self::MAX_HEADER_LENGTH`], not base64url, or not an attestation.
    pub fn from_header(value: &str) -> Result<Self> {
        if value.len() > Self::MAX_HEADER_LENGTH {
            return Err(Error::encoding("the peer attestation is too long"));
        }
        decode_typed(Encoding::Msgpack, &unb64(value.trim())?)
    }
}

impl Signed for PeerAttestation {
    fn tbs(&self) -> Vec<u8> {
        LpWriter::label(label::PEER_ATTESTATION)
            .str(&self.domain)
            .str(&self.target)
            .str(&self.client)
            .str(&self.method)
            .str(&self.path)
            .lp(&self.body_hash)
            .int(self.issued)
            .int(self.expires)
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
        super::is_valid_domain(&self.domain)
            && self.client.len() <= Self::MAX_CLIENT
            && self.body_hash.len() == HASH_LENGTH
            && self.expires > self.issued
            && self
                .expires
                .checked_sub(self.issued)
                .is_some_and(|l| l <= Self::MAX_LIFETIME_MS)
    }
}

/// The first message of a handshake, which names nobody.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientHello {
    /// The protocol version.
    pub version: String,
    /// The algorithms.
    pub crypto: CryptoParams,
    /// The client's ephemeral key exchange key.
    pub ephemeral_key: TypedKey,
    /// The server the client means to reach.
    pub server_domain: String,
}

/// The server's handshake answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerHello {
    /// The protocol version.
    pub version: String,
    /// The session identifier.
    pub session_uuid: Uuid,
    /// KEM ciphertext to the client's ephemeral key.
    pub encapsulation: Bytes,
    /// The host key that signed it, one of the server's published keys.
    pub host_key: TypedKey,
    /// Signature over the transcript.
    pub signature: Bytes,
}

/// The transcript hash `T` both sides sign.
#[must_use]
pub fn transcript(client: &ClientHello, server: &ServerHello) -> [u8; 32] {
    let w = client
        .crypto
        .write_to(LpWriter::label(label::TRANSCRIPT).str(&client.version));
    hash(
        &w.key(Some(&client.ephemeral_key))
            .str(&client.server_domain)
            .uuid(Some(&server.session_uuid))
            .lp(&server.encapsulation)
            .key(Some(&server.host_key))
            .finish(),
    )
}

/// What a session of an account says to a server it visits, so the account's home does not answer about visits it did
/// not make.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Visit {
    /// The visiting account.
    pub address: PeerAddress,
    /// The server visited.
    pub domain: String,
    /// When, in milliseconds since the Unix epoch.
    pub time: i64,
    /// The session's signing key.
    pub signer: TypedKey,
    /// Its signature.
    pub signature: Bytes,
}

impl Visit {
    /// Signs a visit made now.
    #[must_use]
    pub fn create(address: &PeerAddress, domain: &str, session: &SigningKeyPair) -> Self {
        let mut visit = Self {
            address: address.clone(),
            domain: domain.to_owned(),
            time: now_ms(),
            signer: session.public_key().clone(),
            signature: Bytes::default(),
        };
        visit.signature = Bytes(session.sign(&visit.tbs()));
        visit
    }

    fn is_current(&self, now: i64) -> bool {
        self.time <= now + constant::MAX_CLOCK_SKEW_MS
            && now.saturating_sub(self.time) < constant::VISIT_LIFETIME_MS
    }

    /// Whether a server still takes the visit while clocks differ.
    #[must_use]
    pub fn is_usable(&self, now: i64) -> bool {
        self.is_current(now + constant::MAX_CLOCK_SKEW_MS)
    }

    /// Whether the visit lets a server ask about an account's session.
    #[must_use]
    pub fn admits(
        &self,
        account: &PeerAddress,
        session_key: &TypedKey,
        visited: &str,
        now: i64,
    ) -> bool {
        &self.address == account
            && self.domain == visited
            && &self.signer == session_key
            && self.is_current(now)
            && self.verify_signature()
    }
}

impl Signed for Visit {
    fn tbs(&self) -> Vec<u8> {
        LpWriter::label(label::VISIT)
            .str(&self.address.to_string())
            .str(&self.domain)
            .int(self.time)
            .key(Some(&self.signer))
            .finish()
    }

    fn signer(&self) -> Option<&TypedKey> {
        Some(&self.signer)
    }

    fn signature(&self) -> &[u8] {
        &self.signature
    }
}

/// The second message of a handshake, sealed, which says who the client is.
#[skip_serializing_none]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClientFinish {
    /// The account the session is for, none for an anonymous one.
    pub identify_as: Option<PeerAddress>,
    /// The session's signing key.
    pub identity_key: Option<TypedKey>,
    /// The first entry of the account to register.
    pub genesis: Option<AccountLogEntry>,
    /// The session this one takes the place of.
    pub renews: Option<Uuid>,
    /// The visit, at a server that is not the account's home.
    pub visit: Option<Visit>,
    /// The client's name.
    pub client_name: String,
    /// The client's version.
    pub client_version: String,
    /// The session key's signature.
    #[serde(default)]
    pub signature: Option<Bytes>,
    /// The account key's signature, when registering or proving the account.
    #[serde(default)]
    pub account_proof: Option<Bytes>,
}

impl ClientFinish {
    /// The hash `I` of who the client says it is.
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        let address = self.identify_as.as_ref().map(ToString::to_string);
        let genesis = self.genesis.as_ref().map(Signed::hash);
        let w = LpWriter::new()
            .str(&address.unwrap_or_default())
            .key(self.identity_key.as_ref())
            .lp(genesis.as_ref().map_or(&[], |g| g.as_slice()));
        let w = match &self.renews {
            Some(uuid) => w.uuid(Some(uuid)),
            None => w.lp(&[]),
        };
        hash(&w.str(&self.client_name).str(&self.client_version).finish())
    }

    fn input(&self, name: &str, transcript: &[u8]) -> Vec<u8> {
        LpWriter::label(name)
            .lp(transcript)
            .lp(&self.hash())
            .finish()
    }

    /// What the session key signs.
    #[must_use]
    pub fn signature_input(&self, transcript: &[u8]) -> Vec<u8> {
        self.input(label::CLIENT_FINISH, transcript)
    }

    /// What the account key signs.
    #[must_use]
    pub fn account_proof_input(&self, transcript: &[u8]) -> Vec<u8> {
        self.input(label::ACCOUNT_PROOF, transcript)
    }
}

/// The answer to a finish, sealed: the session, or why there is none.
#[skip_serializing_none]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FinishResult {
    /// The session.
    pub session: Option<super::SessionInfo>,
    /// Why the server refused.
    pub error: Option<FinishFailure>,
}

/// Why a server refused a finish.
#[skip_serializing_none]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinishFailure {
    /// The error code.
    pub code: i32,
    /// The message.
    #[serde(default)]
    pub message: Option<String>,
    /// What belongs to the code.
    pub data: Option<Value>,
}

/// A server document (terms of service, privacy policy, community guidelines).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerDocument {
    /// Which document it is.
    #[serde(rename = "type")]
    pub kind: String,
    /// The document's title.
    pub title: String,
    /// The MIME type of the content.
    pub content_type: String,
    /// The document's text.
    pub content: String,
    /// When it last changed, in milliseconds since the Unix epoch.
    pub updated: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dns_records() {
        let fp = b64(&[7u8; 32]);
        let txt = format!(
            "v=sb; host=socialbox.example.com; tls=1; sign=ml-dsa-65; kex=x25519-mlkem768; kdf=hkdf-sha256; \
             aead=chacha20-poly1305; hash=sha256; mac=hmac-sha256; pbkdf=argon2id; keys={fp}/0,{fp}/1700000000; host=ignored"
        );
        let record = DnsRecord::parse(&txt).unwrap();
        assert_eq!(record.host, "socialbox.example.com");
        assert_eq!(record.port, 443);
        assert_eq!(record.keys.len(), 2);
        assert_eq!(record.crypto, CryptoParams::default());
        assert_eq!(
            record.endpoint(TransportType::WebSocket),
            "wss://socialbox.example.com:443/ws"
        );
        assert_eq!(
            record.endpoint(TransportType::Http3),
            "https://socialbox.example.com:443"
        );
        assert!(record.keys[1].is_expired(crate::protocol::now_ms()));
        assert!(DnsRecord::parse("v=spf1").is_err());
        assert!(
            DnsRecord::parse(&txt.replace("host=socialbox.example.com", "host=x:99999")).is_err()
        );
    }

    #[test]
    fn handshake_hashes_follow_the_spec() {
        // Specification test vectors
        let zero = |algorithm: crate::crypto::Algorithm| {
            TypedKey::new(algorithm, vec![0; algorithm.public_key_length()]).unwrap()
        };
        let signing = zero(crate::crypto::Algorithm::MlDsa65);
        let hello = ClientHello {
            version: "1.0".into(),
            crypto: CryptoParams::default(),
            ephemeral_key: zero(crate::crypto::Algorithm::X25519MlKem768),
            server_domain: "example.com".into(),
        };
        let answer = ServerHello {
            version: "1.0".into(),
            session_uuid: Uuid::from_bytes(std::array::from_fn(|i| i as u8)),
            encapsulation: Bytes(vec![0; 1120]),
            host_key: signing.clone(),
            signature: Bytes::default(),
        };
        assert_eq!(
            hex::encode(transcript(&hello, &answer)),
            "aba2a9390773786b627f59c26df419840ebb01c095f689472db59283c1e72cf2"
        );
        let finish = ClientFinish {
            identify_as: Some(PeerAddress::parse("alice@example.com").unwrap()),
            identity_key: Some(signing),
            genesis: None,
            renews: None,
            visit: None,
            client_name: "test".into(),
            client_version: "1.0".into(),
            signature: None,
            account_proof: None,
        };
        assert_eq!(
            hex::encode(finish.hash()),
            "0195a400e2fecdb67fa552ee230879d13b73fe08fa2788bb911308c18290d997"
        );
    }

    #[test]
    fn visits_count_only_where_and_while_they_are_made() {
        let (key, now) = (SigningKeyPair::generate(), now_ms());
        let alice = PeerAddress::parse("alice@example.com").unwrap();
        let visit = Visit::create(&alice, "milk.com", &key);
        let session = key.public_key();
        assert!(visit.admits(&alice, session, "milk.com", now) && visit.is_usable(now));
        assert!(!visit.admits(&alice, session, "coffee.com", now));
        assert!(!visit.admits(
            &alice,
            session,
            "milk.com",
            now + constant::VISIT_LIFETIME_MS + 1
        ));
        assert!(!visit.is_usable(now + constant::VISIT_LIFETIME_MS));
        let moved = Visit {
            domain: "coffee.com".into(),
            ..visit
        };
        assert!(!moved.admits(&alice, session, "coffee.com", now));
    }

    #[test]
    fn what_servers_sign_verifies_until_tampered_with() {
        use super::super::*;
        let (host, other) = (SigningKeyPair::generate(), SigningKeyPair::generate());
        let now = now_ms();
        let key = HostKey {
            key: host.public_key().clone(),
            expires: 0,
        };
        let properties = BTreeMap::from([
            ("registration".to_owned(), Value::Boolean(true)),
            ("max_page".to_owned(), Value::from(100)),
        ]);
        let description = ServerDescription {
            domain: "coffee.com",
            keys: vec![key],
            transports: &[TransportType::Http3, TransportType::Tcp],
            capabilities: &["inbox", "core", "chats", "chats"],
            properties,
            ..ServerDescription::default()
        };
        let mut info = ServerInfo::create(description, &host);
        assert_eq!(
            (info.capabilities.clone(), info.transports.clone()),
            (
                vec!["chats".to_owned(), "inbox".into()],
                vec!["h3".to_owned(), "tcp".into()]
            )
        );
        assert!(info.verify_signature() && info.has_properties_within_bounds());
        info.properties.insert("max_page".into(), Value::from(101));
        assert!(!info.verify_signature());

        let mut endorsement =
            HostKeyEndorsement::successor("coffee.com", other.public_key(), now, &host);
        assert!(endorsement.verify_signature());
        endorsement.domain = "teapot.com".into();
        assert!(!endorsement.verify_signature());

        let john = PeerAddress::parse("john@coffee.com").unwrap();
        let mut standing = Standing::create(
            &john,
            None,
            StandingStatus::Active,
            (3, &[1; 32]),
            i64::MAX,
            &host,
        );
        assert!(
            standing.verify(now)
                && standing.expires - standing.issued == constant::MAX_STANDING_LIFETIME_MS
        );
        standing.log_seq = 4;
        assert!(!standing.verify(now));

        let mut head = TransparencyHead::create("coffee.com", 1, &[1; 32], &[2; 32], &host);
        assert!(head.verify_signature());
        head.size = 2;
        assert!(!head.verify_signature());

        for count in [1, 2, 5] {
            let deliveries: Vec<_> = (0..count)
                .map(|_| (john.clone(), crate::crypto::uuid_v7()))
                .collect();
            for mut receipt in InboxReceipt::create(&deliveries, now, &host) {
                assert!(receipt.verify_signature());
                receipt.received += 1;
                assert!(!receipt.verify_signature());
            }
        }
        assert!(InboxReceipt::create(&[], now, &host).is_empty());

        let chat = SpaceAddress::chat("beans", "coffee.com").unwrap();
        let joined = ChatRosterChange::create(&chat, ChatRosterEventType::Join, &john, &other);
        let mut batch = ChatRosterBatch::create(&chat, 1, vec![joined], &host);
        assert!(batch.verify_signature());
        batch.modseq = 2;
        assert!(!batch.verify_signature());

        let request = |target, method, body| AttestedRequest {
            target,
            method,
            path: "/",
            body,
        };
        let attestation = PeerAttestation::create(
            "coffee.com",
            "u1",
            &request("teapot.com", "POST", b"body"),
            i64::MAX,
            &host,
        );
        let read = PeerAttestation::from_header(&attestation.to_header().unwrap()).unwrap();
        assert_eq!(read, attestation);
        assert!(read.verify(&request("Teapot.com", "post", b"body"), now));
        assert!(!read.verify(&request("teapot.com", "POST", b"other"), now));
        assert!(!read.verify(&request("milk.com", "POST", b"body"), now));
        assert!(!read.verify(&request("teapot.com", "POST", b"body"), now + 10 * 60_000));
    }
}
