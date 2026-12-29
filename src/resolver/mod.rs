//! Server discovery and trust: DNS TXT records, the server information cross-check and host key pinning.

use crate::BoxFuture;

use crate::crypto::TypedKey;
use crate::error::{Error, Result, StandardError, VerificationReason};
use crate::locks::Lock;
use crate::objects::{
    DnsRecord, EndorsementRole, HostKeyEndorsement, HostKeyFingerprint, ServerInfo, Signed,
    is_valid_domain,
};
use crate::protocol::{DNS_PREFIX, DNS_VERSION, constant, is_compatible, now_ms};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// The environment variable naming a DNS server (`ip` or `ip:port`) to ask instead of the system's.
pub const DNS_SERVER_ENVIRONMENT: &str = "SOCIALBOX_DNS_SERVER";
const CACHE_TTL_MS: i64 = 600_000;

/// Most endorsements a server's information carries.
const MAX_ENDORSEMENTS: usize = 16;

/// What DNSSEC says of a domain's record on first contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsSecurity {
    /// The record is what the domain signed.
    Signed,
    /// The domain does not use DNSSEC, which the signed zone above it proves.
    Unsigned,
    /// The network's DNS server leaves signatures out or did not answer.
    Unchecked,
    /// The domain is signed and the record is not what it signed.
    Bogus,
}

/// Host keys that changed without an endorsement, which only the user can accept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyChange {
    /// The pinned keys.
    pub pinned: Vec<HostKeyFingerprint>,
    /// The keys the domain publishes now.
    pub published: Vec<HostKeyFingerprint>,
    /// Whether every pinned key expired.
    pub expired: bool,
}

/// Looks up TXT records.
pub trait DnsResolver: Send + Sync {
    /// The TXT strings of a name (each record's strings concatenated).
    fn resolve_txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<String>>>;

    /// The TXT records of a name with what DNSSEC says of them, asked before a domain is pinned.
    fn resolve_signed<'a>(
        &'a self,
        name: &'a str,
    ) -> BoxFuture<'a, Result<(Vec<String>, DnsSecurity)>> {
        Box::pin(async move { Ok((self.resolve_txt(name).await?, DnsSecurity::Unchecked)) })
    }
}

/// Where pinned host keys are kept.
pub trait HostKeyStore: Send + Sync {
    /// The pins of a domain.
    fn pinned_keys(&self, domain: &str) -> Vec<HostKeyFingerprint>;
    /// Replaces the pins of a domain.
    ///
    /// # Errors
    ///
    /// Fails when the pins cannot be stored; the domain keeps its previous pins then.
    fn set_pinned_keys(&self, domain: &str, keys: Vec<HostKeyFingerprint>) -> Result<()>;
}

/// Pins kept in memory.
#[derive(Debug, Default)]
pub struct MemoryHostKeyStore(Mutex<HashMap<String, Vec<HostKeyFingerprint>>>);

impl HostKeyStore for MemoryHostKeyStore {
    fn pinned_keys(&self, domain: &str) -> Vec<HostKeyFingerprint> {
        self.0.locked().get(domain).cloned().unwrap_or_default()
    }
    fn set_pinned_keys(&self, domain: &str, keys: Vec<HostKeyFingerprint>) -> Result<()> {
        self.0.locked().insert(domain.to_owned(), keys);
        Ok(())
    }
}

/// Pins kept in a JSON file `{domain: ["<fingerprint>/<expires>", …]}`.
#[derive(Debug)]
pub struct FileHostKeyStore {
    path: PathBuf,
    pins: Mutex<BTreeMap<String, Vec<HostKeyFingerprint>>>,
}

impl FileHostKeyStore {
    /// Opens (or starts) a pin file.
    ///
    /// # Errors
    ///
    /// Fails when the file exists but cannot be read or is not a pin file.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let pins = if path.is_file() {
            serde_json::from_slice(&std::fs::read(&path)?)
                .map_err(|e| Error::encoding(e.to_string()))?
        } else {
            BTreeMap::new()
        };
        Ok(Self {
            path,
            pins: Mutex::new(pins),
        })
    }
}

impl HostKeyStore for FileHostKeyStore {
    fn pinned_keys(&self, domain: &str) -> Vec<HostKeyFingerprint> {
        self.pins.locked().get(domain).cloned().unwrap_or_default()
    }
    fn set_pinned_keys(&self, domain: &str, keys: Vec<HostKeyFingerprint>) -> Result<()> {
        let mut pins = self.pins.locked();
        pins.insert(domain.to_owned(), keys);
        let json = serde_json::to_vec(&*pins).map_err(|e| Error::encoding(e.to_string()))?;
        crate::files::write_atomically(&self.path, &json)
    }
}

/// The system resolver, or the server in `SOCIALBOX_DNS_SERVER`.
#[cfg(feature = "dns")]
#[derive(Debug)]
pub struct SystemDnsResolver {
    nameserver: Option<String>,
}

#[cfg(feature = "dns")]
impl SystemDnsResolver {
    /// The system's resolver, or `nameserver` (`ip` or `ip:port`) when given.
    ///
    /// # Errors
    ///
    /// Fails with [`StandardError::ServerUnavailable`] when `nameserver` is not an address, or the system's resolver
    /// configuration cannot be read.
    pub fn new(nameserver: Option<&str>) -> Result<Self> {
        let nameserver = nameserver.map(str::trim).filter(|n| !n.is_empty());
        let dns = Self {
            nameserver: nameserver.map(str::to_owned),
        };
        dns.resolver(false)?;
        Ok(dns)
    }

    /// Set up for each lookup, as the system's name servers change with its network.
    fn resolver(&self, validate: bool) -> Result<hickory_resolver::TokioResolver> {
        use hickory_resolver::config::{NameServerConfig, ResolverConfig};
        use hickory_resolver::net::runtime::TokioRuntimeProvider;
        let fail = |e: &dyn std::fmt::Display| {
            Error::protocol(
                StandardError::ServerUnavailable,
                format!("failed to set up DNS: {e}"),
            )
        };
        let mut builder = match &self.nameserver {
            Some(ns) => {
                let address: std::net::SocketAddr = ns
                    .parse()
                    .or_else(|_| ns.parse::<std::net::IpAddr>().map(|ip| (ip, 53).into()))
                    .map_err(|e| fail(&e))?;
                let mut server = NameServerConfig::udp_and_tcp(address.ip());
                for connection in &mut server.connections {
                    connection.port = address.port();
                }
                hickory_resolver::Resolver::builder_with_config(
                    ResolverConfig::from_name_servers(vec![server]),
                    TokioRuntimeProvider::default(),
                )
            }
            None => hickory_resolver::Resolver::builder_tokio().map_err(|e| fail(&e))?,
        };
        if validate {
            builder.options_mut().validate = true;
        }
        builder.build().map_err(|e| fail(&e))
    }
}

#[cfg(feature = "dns")]
impl DnsResolver for SystemDnsResolver {
    fn resolve_txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<String>>> {
        Box::pin(async move {
            let lookup = match self.resolver(false)?.txt_lookup(format!("{name}.")).await {
                Ok(l) => l,
                Err(e) if e.is_no_records_found() => return Ok(vec![]),
                Err(e) => {
                    return Err(Error::protocol(
                        StandardError::ServerUnavailable,
                        format!("DNS lookup of {name} failed: {e}"),
                    ));
                }
            };
            Ok(texts(lookup.answers()))
        })
    }

    fn resolve_signed<'a>(
        &'a self,
        name: &'a str,
    ) -> BoxFuture<'a, Result<(Vec<String>, DnsSecurity)>> {
        use hickory_resolver::proto::{dnssec::Proof, rr::RecordType};
        Box::pin(async move {
            let validating = self.resolver(true)?;
            if let Ok(lookup) = validating.txt_lookup(format!("{name}.")).await
                && !lookup.answers().is_empty()
            {
                let every = |p: Proof| lookup.answers().iter().all(|r| r.proof == p);
                if every(Proof::Secure) {
                    return Ok((texts(lookup.answers()), DnsSecurity::Signed));
                }
                if every(Proof::Insecure) {
                    return Ok((texts(lookup.answers()), DnsSecurity::Unsigned));
                }
            }
            // a record that does not hold is the domain's fault only when the root's own keys can be checked here
            let records = self.resolve_txt(name).await?;
            let root = validating.lookup(".", RecordType::DNSKEY).await;
            let checks = !records.is_empty()
                && root.is_ok_and(|keys| {
                    !keys.answers().is_empty() && keys.answers().iter().all(|r| r.proof.is_secure())
                })
                && matches!(
                    validating.txt_lookup(format!("{name}.")).await,
                    Err(e) if is_bogus(&e)
                );
            let security = if checks {
                DnsSecurity::Bogus
            } else {
                DnsSecurity::Unchecked
            };
            Ok((records, security))
        })
    }
}

#[cfg(feature = "dns")]
fn is_bogus(error: &hickory_resolver::net::NetError) -> bool {
    use hickory_resolver::net::{DnsError, NetError};
    matches!(
        error,
        NetError::Dns(DnsError::DnssecBogus | DnsError::Nsec { .. })
    )
}

#[cfg(feature = "dns")]
fn texts(answers: &[hickory_resolver::proto::rr::Record]) -> Vec<String> {
    answers
        .iter()
        .filter_map(|r| match &r.data {
            hickory_resolver::proto::rr::RData::TXT(txt) => Some(
                txt.txt_data
                    .iter()
                    .map(|s| String::from_utf8_lossy(s))
                    .collect::<String>(),
            ),
            _ => None,
        })
        .collect()
}

/// Resolves domains to their DNS records and decides which host keys to trust.
pub struct ServerResolver {
    dns: Option<Arc<dyn DnsResolver>>,
    mocks: Mutex<HashMap<String, String>>,
    cache: Mutex<HashMap<String, (DnsRecord, i64)>>,
    pins: Arc<dyn HostKeyStore>,
    security: Mutex<HashMap<String, DnsSecurity>>,
    former: Mutex<HashMap<String, Vec<HostKeyEndorsement>>>,
    accepted: Mutex<HashMap<String, Vec<HostKeyFingerprint>>>,
    changes: Mutex<HashMap<String, HostKeyChange>>,
    strict: AtomicBool,
    pin_lock: Mutex<()>,
}

impl std::fmt::Debug for ServerResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerResolver").finish_non_exhaustive()
    }
}

fn mismatch(message: String) -> Error {
    Error::verification(VerificationReason::DnsMismatch, message)
}

impl ServerResolver {
    /// A resolver asking `dns` (none: only mocks resolve) and pinning in `pins`.
    pub fn new(dns: Option<Arc<dyn DnsResolver>>, pins: Arc<dyn HostKeyStore>) -> Self {
        Self {
            dns,
            mocks: Mutex::default(),
            cache: Mutex::default(),
            pins,
            security: Mutex::default(),
            former: Mutex::default(),
            accepted: Mutex::default(),
            changes: Mutex::default(),
            strict: AtomicBool::new(false),
            pin_lock: Mutex::new(()),
        }
    }

    /// The system resolver (or `SOCIALBOX_DNS_SERVER`) with pins in memory.
    ///
    /// # Errors
    ///
    /// Fails as [`SystemDnsResolver::new`] does.
    #[cfg(feature = "dns")]
    pub fn system() -> Result<Self> {
        let dns = SystemDnsResolver::new(std::env::var(DNS_SERVER_ENVIRONMENT).ok().as_deref())?;
        Ok(Self::new(
            Some(Arc::new(dns)),
            Arc::new(MemoryHostKeyStore::default()),
        ))
    }

    /// Where pinned host keys are kept.
    pub fn host_key_store(&self) -> &Arc<dyn HostKeyStore> {
        &self.pins
    }

    /// Answers a domain with a fixed record instead of DNS.
    pub fn add_mock(&self, domain: &str, txt: &str) {
        let key = domain.to_lowercase();
        self.cache.locked().remove(&key);
        self.mocks.locked().insert(key, txt.to_owned());
    }

    /// Loads `<domain> <TXT record>` lines (`#` comments); returns how many loaded.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be read, or a line is not a domain followed by a valid record.
    pub fn load_mocks(&self, path: &Path) -> Result<usize> {
        let text = std::fs::read_to_string(path)?;
        let mut loaded = 0;
        for line in text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            let (domain, txt) = line.split_once(' ').ok_or_else(|| {
                Error::invalid(format!(
                    "malformed DNS mock line in {}: {line}",
                    path.display()
                ))
            })?;
            self.add_mock(domain, txt.trim());
            loaded += 1;
        }
        Ok(loaded)
    }

    /// Forgets the cached DNS records, so the next lookup asks again.
    pub fn clear_cache(&self) {
        self.cache.locked().clear();
    }

    /// Forgets a domain's cached record.
    pub fn invalidate(&self, domain: &str) {
        self.cache.locked().remove(&domain.to_lowercase());
    }

    /// A domain's record (mocked, cached for ten minutes, or looked up).
    ///
    /// # Errors
    ///
    /// Fails with [`StandardError::ServerUnavailable`] when the domain is not valid, has no Socialbox record, or the
    /// lookup fails.
    pub async fn resolve_record(&self, domain: &str) -> Result<DnsRecord> {
        self.resolve_record_of(domain, !self.pins.pinned_keys(domain).is_empty())
            .await
    }

    async fn resolve_record_of(&self, domain: &str, known: bool) -> Result<DnsRecord> {
        let unavailable = |m: String| Error::protocol(StandardError::ServerUnavailable, m);
        if !is_valid_domain(domain) {
            return Err(unavailable(format!("invalid domain '{domain}'")));
        }
        let parse = |txt: &str| {
            DnsRecord::parse(txt)
                .map_err(|e| unavailable(format!("the DNS record of {domain} is malformed: {e}")))
        };
        if let Some(mock) = self.mocks.locked().get(domain).cloned() {
            return parse(&mock);
        }
        if let Some((record, expires)) = self.cache.locked().get(domain).cloned()
            && expires > now_ms()
        {
            return Ok(record);
        }
        let dns = self.dns.as_ref().ok_or_else(|| {
            unavailable(format!("{domain} is not mocked and DNS lookups are off"))
        })?;
        let name = format!("{DNS_PREFIX}{domain}");
        let found = if known {
            dns.resolve_txt(&name).await?
        } else {
            let (records, security) = dns.resolve_signed(&name).await?;
            self.security.locked().insert(domain.into(), security);
            if security == DnsSecurity::Bogus {
                return Err(mismatch(format!(
                    "the DNS answer for {domain} is not what the domain signed"
                )));
            }
            // a domain without a record has nothing to confirm
            if !records.is_empty()
                && security != DnsSecurity::Signed
                && self.strict.load(Ordering::SeqCst)
            {
                return Err(mismatch(format!(
                    "nothing confirms the DNS record of the new domain {domain}"
                )));
            }
            records
        };
        let mut records: Vec<String> = found
            .into_iter()
            .map(|t| t.trim().to_owned())
            .filter(|t| t.replace(' ', "").starts_with(&format!("v={DNS_VERSION};")))
            .collect();
        records.sort();
        records.dedup();
        let txt = match records.as_slice() {
            [] => {
                return Err(unavailable(format!(
                    "{domain} does not publish a Socialbox DNS record"
                )));
            }
            [one] => one,
            _ => {
                return Err(unavailable(format!(
                    "{domain} publishes more than one Socialbox DNS record"
                )));
            }
        };
        let record = parse(txt)?;
        self.cache
            .locked()
            .insert(domain.to_owned(), (record.clone(), now_ms() + CACHE_TTL_MS));
        Ok(record)
    }

    /// Cross-checks a server's information against its record and the pins.
    ///
    /// # Errors
    ///
    /// Fails when the information names another domain, other crypto parameters than the record, or a host key that is
    /// neither published nor endorsed, or when it does not verify.
    pub fn verify(&self, domain: &str, record: &DnsRecord, info: &ServerInfo) -> Result<()> {
        if domain != info.domain {
            return Err(mismatch(format!(
                "the server at the address of {domain} claims to serve {}",
                info.domain
            )));
        }
        if !is_compatible(&info.protocol) {
            return Err(mismatch(format!(
                "the server of {domain} speaks protocol version {}",
                info.protocol
            )));
        }
        if record.crypto != info.crypto {
            return Err(mismatch(format!(
                "the algorithms the server of {domain} requires differ from its DNS record"
            )));
        }
        if !record.publishes_exactly(&info.keys) {
            return Err(mismatch(format!(
                "the host keys the server of {domain} presents differ from its DNS record"
            )));
        }
        if record.active_key(&info.host_key, now_ms()).is_none() {
            return Err(mismatch(format!(
                "the server information of {domain} is not signed by a key published in DNS"
            )));
        }
        if !info.verify_signature() {
            return Err(mismatch(format!(
                "the server information of {domain} has an invalid signature"
            )));
        }
        if !info.has_properties_within_bounds() {
            return Err(Error::invalid(format!(
                "the server of {domain} publishes properties outside the protocol's bounds"
            )));
        }
        if info.issued > now_ms() + constant::MAX_CLOCK_SKEW_MS {
            return Err(Error::invalid(format!(
                "the server information of {domain} is issued in the future"
            )));
        }
        // an old signed copy replayed over a plain connection could hold back properties or capabilities
        if now_ms() - info.issued > constant::SERVER_INFO_MAX_AGE_MS {
            return Err(Error::invalid(format!(
                "the server information of {domain} is older than the protocol allows"
            )));
        }
        // each endorsement costs a signature check
        if info.endorsements.len() > MAX_ENDORSEMENTS {
            return Err(Error::invalid(format!(
                "the server information of {domain} carries too many endorsements"
            )));
        }
        if !self.is_trusted(domain, record, &info.host_key, &info.endorsements)? {
            let now = now_ms();
            let pinned = self.pins.pinned_keys(domain);
            self.changes.locked().insert(
                domain.into(),
                HostKeyChange {
                    expired: pinned.iter().all(|p| p.is_expired(now)),
                    pinned,
                    published: record.active_keys(now),
                },
            );
            return Err(Error::verification(
                VerificationReason::HostKeyChanged,
                format!("the host keys of {domain} changed without an endorsement by a pinned key"),
            ));
        }
        self.changes.locked().remove(domain);
        let former = info
            .endorsements
            .iter()
            .filter(|e| {
                e.domain == domain
                    && e.role == EndorsementRole::Former
                    && e.endorser == info.host_key
            })
            .cloned()
            .collect();
        self.former.locked().insert(domain.into(), former);
        Ok(())
    }

    /// Whether a host key is published and pinned (pinning on first contact, or accepting an endorsed key).
    ///
    /// # Errors
    ///
    /// Fails when the pin store cannot be written.
    pub fn is_trusted(
        &self,
        domain: &str,
        record: &DnsRecord,
        key: &TypedKey,
        endorsements: &[HostKeyEndorsement],
    ) -> Result<bool> {
        let now = now_ms();
        if record.active_key(key, now).is_none() {
            return Ok(false);
        }
        let _guard = self.pin_lock.locked();
        let mut pinned = self.pins.pinned_keys(domain);
        if pinned.is_empty() {
            self.pins.set_pinned_keys(domain, record.active_keys(now))?;
            return Ok(true);
        }
        let holds =
            |pins: &[HostKeyFingerprint], key: &TypedKey| pins.iter().any(|p| p.matches(key));
        if holds(&pinned, key) {
            return Ok(true);
        }
        while !holds(&pinned, key) {
            let next = endorsements.iter().find_map(|e| {
                let published = record.active_key(&e.key, now)?;
                (e.role == EndorsementRole::Successor
                    && e.domain == domain
                    && !holds(&pinned, &e.key)
                    && pinned
                        .iter()
                        .any(|p| p.matches(&e.endorser) && !p.is_expired(e.issued))
                    && e.verify_signature())
                .then_some(published)
            });
            let Some(next) = next else { break };
            pinned.push(next);
        }
        if holds(&pinned, key) {
            self.pins.set_pinned_keys(domain, pinned)?;
            return Ok(true);
        }
        let decided = self.accepted.locked().get(domain).cloned();
        let Some(decided) = decided.filter(|d| holds(d, key)) else {
            return Ok(false);
        };
        self.pins.set_pinned_keys(domain, decided)?;
        Ok(true)
    }

    /// Refuses new domains whose DNS record nothing confirms; off by default.
    pub fn set_strict_first_contact(&self, strict: bool) {
        self.strict.store(strict, Ordering::SeqCst);
    }

    /// What DNSSEC said of a domain's record when it was last checked, `None` for one that was pinned already.
    #[must_use]
    pub fn dns_security(&self, domain: &str) -> Option<DnsSecurity> {
        self.security.locked().get(&domain.to_lowercase()).copied()
    }

    /// Looks a domain's record up again and says what DNSSEC makes of it, `None` when it cannot be asked.
    pub async fn check_dns(&self, domain: &str) -> Option<DnsSecurity> {
        let domain = domain.to_lowercase();
        self.invalidate(&domain);
        self.security.locked().remove(&domain);
        // a forged or unsigned record fails the lookup, and the verdict is kept either way
        let _ = self.resolve_record_of(&domain, false).await;
        self.dns_security(&domain)
    }

    /// The host keys that changed at a domain refused with [`VerificationReason::HostKeyChanged`].
    #[must_use]
    pub fn host_key_change(&self, domain: &str) -> Option<HostKeyChange> {
        self.changes.locked().get(&domain.to_lowercase()).cloned()
    }

    /// The domains whose changed host keys wait for the user's decision, sorted.
    #[must_use]
    pub fn changed_domains(&self) -> Vec<String> {
        let mut domains: Vec<String> = self.changes.locked().keys().cloned().collect();
        domains.sort();
        domains
    }

    /// Pins the keys of a domain that started over, which the user accepted.
    ///
    /// # Errors
    ///
    /// Fails when the domain publishes other keys than the ones accepted.
    pub async fn accept_host_keys(&self, domain: &str, keys: &[HostKeyFingerprint]) -> Result<()> {
        self.invalidate(domain);
        let published = self
            .resolve_record_of(domain, false)
            .await?
            .active_keys(now_ms());
        if published.is_empty()
            || published.len() != keys.len()
            || !published.iter().all(|k| keys.contains(k))
        {
            return Err(mismatch(format!(
                "{domain} publishes other host keys than the ones accepted"
            )));
        }
        let _guard = self.pin_lock.locked();
        self.pins.set_pinned_keys(domain, published)?;
        self.former.locked().remove(domain);
        self.changes.locked().remove(domain);
        Ok(())
    }

    /// Takes keys another device of the account accepted, followed once the domain publishes them.
    pub fn add_accepted(&self, domain: &str, keys: Vec<HostKeyFingerprint>) {
        self.accepted.locked().insert(domain.into(), keys);
    }

    /// Whether a key was a domain's host key when it signed something at `issued` (ms): a trusted one, or a former one
    /// the server still vouches for.
    ///
    /// # Errors
    ///
    /// Fails as [`resolve_record`](Self::resolve_record) does.
    pub async fn was_trusted_key(&self, domain: &str, key: &TypedKey, issued: i64) -> Result<bool> {
        if self.is_trusted_key(domain, key).await? {
            return Ok(true);
        }
        let former = self
            .former
            .locked()
            .get(domain)
            .cloned()
            .unwrap_or_default();
        for e in former.iter().filter(|e| issued <= e.until && &e.key == key) {
            if self.is_trusted_key(domain, &e.endorser).await? && e.verify_signature() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether a key is a trusted host key of a domain.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::resolve_record`] and [`Self::is_trusted`] do.
    pub async fn is_trusted_key(&self, domain: &str, key: &TypedKey) -> Result<bool> {
        let record = self.resolve_record(domain).await?;
        self.is_trusted(domain, &record, key, &[])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SigningKeyPair;
    use crate::encoding::b64;

    fn txt(key: &SigningKeyPair) -> String {
        format!(
            "v=sb;host=127.0.0.1:8086;sign=ml-dsa-65;kex=x25519-mlkem768;kdf=hkdf-sha256;aead=chacha20-poly1305;hash=sha256;mac=hmac-sha256;pbkdf=argon2id;keys={}/0",
            b64(&key.public_key().fingerprint())
        )
    }

    fn info(
        record: &DnsRecord,
        host: &SigningKeyPair,
        endorsements: Vec<HostKeyEndorsement>,
    ) -> ServerInfo {
        let mut info = ServerInfo {
            domain: "coffee.com".into(),
            protocol: crate::protocol::VERSION.into(),
            crypto: record.crypto.clone(),
            keys: vec![crate::objects::HostKey {
                key: host.public_key().clone(),
                expires: 0,
            }],
            transports: vec![],
            capabilities: vec![],
            properties: BTreeMap::new(),
            picture: None,
            issued: now_ms(),
            host_key: host.public_key().clone(),
            signature: crate::encoding::Bytes::default(),
            endorsements,
        };
        info.signature = crate::encoding::Bytes(host.sign(&info.tbs()));
        info
    }

    #[tokio::test]
    async fn former_keys_vouch_for_old_statements_only() {
        let domain = "coffee.com";
        let [old, new, stranger] = [0; 3].map(|_| SigningKeyPair::generate());
        let resolver = ServerResolver::new(None, Arc::new(MemoryHostKeyStore::default()));
        resolver.add_mock(domain, &txt(&new));
        let record = resolver.resolve_record(domain).await.unwrap();
        let replaced = now_ms() - 60_000;
        let former = |domain: &str, key: &SigningKeyPair, by: &SigningKeyPair| {
            HostKeyEndorsement::former(domain, key.public_key(), replaced, by)
        };
        let endorsements = vec![
            former(domain, &old, &new),
            former(domain, &stranger, &stranger),
            former("tea.com", &stranger, &new),
        ];
        resolver
            .verify(domain, &record, &info(&record, &new, endorsements))
            .unwrap();
        let was = async |key: &SigningKeyPair, at| {
            resolver
                .was_trusted_key(domain, key.public_key(), at)
                .await
                .unwrap()
        };
        assert!(was(&new, now_ms()).await);
        assert!(was(&old, 1).await);
        assert!(
            !was(&old, replaced + 1).await,
            "a stolen key dates what it signs as it likes"
        );
        assert!(!was(&stranger, 1).await);
        assert!(
            !resolver
                .is_trusted_key(domain, old.public_key())
                .await
                .unwrap()
        );
        assert!(
            resolver
                .verify(domain, &record, &info(&record, &old, vec![]))
                .is_err()
        );
        resolver
            .verify(domain, &record, &info(&record, &new, vec![]))
            .unwrap();
        assert!(!was(&old, 1).await);
    }

    #[tokio::test]
    async fn another_devices_decision_waits_for_the_domain() {
        let domain = "coffee.com";
        let [old, new, other] = [0; 3].map(|_| SigningKeyPair::generate());
        let resolver = ServerResolver::new(None, Arc::new(MemoryHostKeyStore::default()));
        resolver.add_mock(domain, &txt(&old));
        let first = resolver.resolve_record(domain).await.unwrap();
        resolver
            .verify(domain, &first, &info(&first, &old, vec![]))
            .unwrap();
        let renewed = DnsRecord::parse(&txt(&new)).unwrap();
        let present = || resolver.verify(domain, &renewed, &info(&renewed, &new, vec![]));
        let keys = |record: &DnsRecord| record.active_keys(now_ms());
        let pins = || resolver.host_key_store().pinned_keys(domain);
        resolver.add_accepted(domain, keys(&DnsRecord::parse(&txt(&other)).unwrap()));
        assert!(present().is_err());
        let change = resolver.host_key_change(domain).unwrap();
        assert_eq!(
            (change.pinned, change.published),
            (keys(&first), keys(&renewed))
        );
        resolver.add_accepted(domain, keys(&renewed));
        assert_eq!(
            pins(),
            keys(&first),
            "nothing changes until the domain presents them"
        );
        resolver
            .verify(domain, &first, &info(&first, &old, vec![]))
            .unwrap();
        present().unwrap();
        assert_eq!(pins(), keys(&renewed));
    }

    #[tokio::test]
    async fn pins_and_endorsements() {
        let old = SigningKeyPair::generate();
        let new = SigningKeyPair::generate();
        let resolver = ServerResolver::new(None, Arc::new(MemoryHostKeyStore::default()));
        let record = |keys: &[&SigningKeyPair]| {
            let keys: Vec<_> = keys
                .iter()
                .map(|k| format!("{}/0", b64(&k.public_key().fingerprint())))
                .collect();
            format!(
                "v=sb;host=127.0.0.1:8086;sign=ml-dsa-65;kex=x25519-mlkem768;kdf=hkdf-sha256;aead=chacha20-poly1305;hash=sha256;mac=hmac-sha256;pbkdf=argon2id;keys={}",
                keys.join(",")
            )
        };
        resolver.add_mock("coffee.com", &record(&[&old]));
        assert!(
            resolver
                .is_trusted_key("coffee.com", old.public_key())
                .await
                .unwrap()
        );
        resolver.add_mock("coffee.com", &record(&[&new]));
        let rec = resolver.resolve_record("coffee.com").await.unwrap();
        assert!(
            !resolver
                .is_trusted("coffee.com", &rec, new.public_key(), &[])
                .unwrap()
        );
        let expired = now_ms() - 1;
        let former = HostKeyEndorsement::former("coffee.com", new.public_key(), expired, &old);
        assert!(
            !resolver
                .is_trusted("coffee.com", &rec, new.public_key(), &[former])
                .unwrap(),
            "a former key succeeds nobody"
        );
        let endorsement =
            HostKeyEndorsement::successor("coffee.com", new.public_key(), now_ms(), &old);
        assert!(
            resolver
                .is_trusted("coffee.com", &rec, new.public_key(), &[endorsement])
                .unwrap()
        );
        assert!(
            resolver
                .is_trusted("coffee.com", &rec, new.public_key(), &[])
                .unwrap()
        );
        assert!(resolver.resolve_record("tea.com").await.is_err());

        let other = SigningKeyPair::generate();
        resolver.add_mock("coffee.com", &record(&[&other]));
        let rec = resolver.resolve_record("coffee.com").await.unwrap();
        let trusted = |r: &DnsRecord| r.active_keys(now_ms());
        assert!(
            !resolver
                .is_trusted("coffee.com", &rec, other.public_key(), &[])
                .unwrap()
        );
        assert!(
            resolver
                .accept_host_keys(
                    "coffee.com",
                    &[HostKeyFingerprint::parse(&format!(
                        "{}/0",
                        b64(&new.public_key().fingerprint())
                    ))
                    .unwrap()]
                )
                .await
                .is_err(),
            "only the published keys can be accepted"
        );
        resolver
            .accept_host_keys("coffee.com", &trusted(&rec))
            .await
            .unwrap();
        assert!(
            resolver
                .is_trusted_key("coffee.com", other.public_key())
                .await
                .unwrap()
        );
    }
}
