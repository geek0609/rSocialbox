//! The data directory: the sealed account list and connection settings (`accounts.sbx`), and per account its saved
//! session and kept account key (`accounts/<address>/{session,identity}.sbkey`), all sealed under the device key.
//! Local history goes next to them in `accounts/<address>/history`.

use super::api::{AccountEntry, ConnectionSettings, DeviceKey};
use crate::files::{FileKey, IdentityFile, SessionFile, SocialboxFile, write_atomically};
use crate::locks::Lock;
use crate::objects::PeerAddress;
use crate::resolver::{FileHostKeyStore, ServerResolver};
use crate::{Builder, Error, Result, SocialboxClient};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const REGISTRY: &str = "accounts.sbx";
const REGISTRY_MIME: &str = "application/x-socialbox-accounts";
const PINS: &str = "pins.json";
const DEVICE_KEY_ID: &str = "device:1";
const SESSION: &str = "session.sbkey";
const IDENTITY: &str = "identity.sbkey";
const HISTORY: &str = "history";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Registry {
    accounts: Vec<AccountEntry>,
    connection: ConnectionSettings,
}

/// One open data directory, shared by every client that uses it.
pub(crate) struct Store {
    directory: PathBuf,
    key: FileKey,
    registry: Mutex<Registry>,
}

impl Store {
    /// Opens the directory, creating it the first time. Fails when the key doesn't open it.
    pub(crate) fn open(directory: &Path, key: &DeviceKey) -> Result<Store> {
        let key = match key {
            DeviceKey::Secret { key } => FileKey::Secret {
                id: DEVICE_KEY_ID.into(),
                key: key.0.clone(),
            },
            DeviceKey::Passphrase { passphrase } => FileKey::Password(passphrase.clone()),
        };
        std::fs::create_dir_all(directory)?;
        let path = directory.join(REGISTRY);
        let exists = path.is_file();
        let registry = if exists {
            let file = SocialboxFile::from_bytes(&std::fs::read(&path)?, Some(&key))
                .map_err(|_| Error::invalid("the device key doesn't open this data directory"))?;
            file.require(REGISTRY_MIME)?.object()?
        } else {
            Registry::default()
        };
        let store = Store {
            directory: directory.to_owned(),
            key,
            registry: Mutex::new(registry),
        };
        if !exists {
            store.save(&store.registry.locked())?;
        }
        Ok(store)
    }

    // the lock is held while writing, so an older list never overwrites a newer one
    fn save(&self, registry: &Registry) -> Result<()> {
        let bytes = SocialboxFile::of(REGISTRY_MIME, vec![], registry)?
            .to_bytes(std::slice::from_ref(&self.key))?;
        write_atomically(&self.directory.join(REGISTRY), &bytes)
    }

    fn update(&self, change: impl FnOnce(&mut Registry)) -> Result<()> {
        let mut registry = self.registry.locked();
        change(&mut registry);
        self.save(&registry)
    }

    pub(crate) fn accounts(&self) -> Vec<AccountEntry> {
        let mut accounts = self.registry.locked().accounts.clone();
        accounts.sort_by_key(|a| std::cmp::Reverse(a.last_used));
        accounts
    }

    pub(crate) fn connection(&self) -> ConnectionSettings {
        self.registry.locked().connection.clone()
    }

    pub(crate) fn set_connection(&self, settings: ConnectionSettings) -> Result<()> {
        self.update(|r| r.connection = settings)
    }

    /// The resolver with the connection's DNS settings and the directory's pinned host keys.
    pub(crate) fn resolver(&self) -> Result<Arc<ServerResolver>> {
        let connection = self.connection();
        let keys = Arc::new(FileHostKeyStore::open(self.directory.join(PINS))?);
        #[cfg(feature = "dns")]
        let dns: Option<Arc<dyn crate::resolver::DnsResolver>> =
            Some(Arc::new(crate::resolver::SystemDnsResolver::new(
                connection
                    .nameserver
                    .as_deref()
                    .map(str::trim)
                    .filter(|n| !n.is_empty()),
            )?));
        #[cfg(not(feature = "dns"))]
        let dns = None;
        let resolver = ServerResolver::new(dns, keys);
        if let Some(overrides) = &connection.dns_overrides {
            resolver.load_mocks(overrides)?;
        }
        Ok(Arc::new(resolver))
    }

    /// A client builder with the connection settings.
    pub(crate) fn builder(&self, client_name: &str, client_version: &str) -> Result<Builder> {
        let connection = self.connection();
        let mut builder = SocialboxClient::builder()
            .resolver(self.resolver()?)
            .client(client_name, client_version)
            .timeout(Duration::from_secs(
                connection.timeout_seconds.clamp(5, 300),
            ));
        if !connection.transports.is_empty() {
            builder = builder.transports(connection.transports);
        }
        Ok(builder)
    }

    pub(crate) fn has_session(&self, address: &PeerAddress) -> bool {
        self.account_directory(address).join(SESSION).is_file()
    }

    /// Resumes the account's saved session.
    pub(crate) async fn resume(&self, address: &PeerAddress) -> Result<SocialboxClient> {
        let file = std::fs::read(self.account_directory(address).join(SESSION))?;
        let session = SessionFile::from_bytes_with(&file, Some(&self.key))?;
        SocialboxClient::restore(session, Some(self.resolver()?)).await
    }

    /// Seals and saves a signed-in client's session, and lists the account as just used.
    pub(crate) fn save_session(
        &self,
        client: &SocialboxClient,
        display_name: Option<String>,
    ) -> Result<()> {
        let address = client
            .address()
            .ok_or_else(|| Error::invalid("the session isn't signed in"))?
            .clone();
        self.update_session(client)?;
        self.update(|r| {
            let display_name = display_name.or_else(|| {
                r.accounts
                    .iter()
                    .find(|a| a.address == address)
                    .and_then(|a| a.display_name.clone())
            });
            r.accounts.retain(|a| a.address != address);
            r.accounts.push(AccountEntry {
                address,
                display_name,
                last_used: crate::protocol::now_ms(),
            });
        })
    }

    /// Saves only the session state (sequence counter, sync heads).
    pub(crate) fn update_session(&self, client: &SocialboxClient) -> Result<()> {
        let address = client
            .address()
            .ok_or_else(|| Error::invalid("the session isn't signed in"))?;
        let directory = self.account_directory(address);
        std::fs::create_dir_all(&directory)?;
        let session = client
            .export_session(true)?
            .export_with(std::slice::from_ref(&self.key))?;
        write_atomically(&directory.join(SESSION), &session)
    }

    pub(crate) fn forget_session(&self, address: &PeerAddress) -> Result<()> {
        let path = self.account_directory(address).join(SESSION);
        if path.is_file() {
            std::fs::remove_file(path)?;
        }
        Ok(())
    }

    /// Keeps a sealed copy of the account key.
    pub(crate) fn keep_identity(&self, identity: &IdentityFile) -> Result<()> {
        let directory = self.account_directory(&identity.address);
        std::fs::create_dir_all(&directory)?;
        write_atomically(
            &directory.join(IDENTITY),
            &identity.export_with(std::slice::from_ref(&self.key))?,
        )
    }

    /// The kept account key, if any.
    pub(crate) fn kept_identity(&self, address: &PeerAddress) -> Result<Option<IdentityFile>> {
        let path = self.account_directory(address).join(IDENTITY);
        if !path.is_file() {
            return Ok(None);
        }
        Ok(Some(IdentityFile::from_bytes_with(
            &std::fs::read(path)?,
            Some(&self.key),
        )?))
    }

    pub(crate) fn has_identity(&self, address: &PeerAddress) -> bool {
        self.account_directory(address).join(IDENTITY).is_file()
    }

    /// Removes the account's directory and its place in the list.
    pub(crate) fn forget(&self, address: &PeerAddress) -> Result<()> {
        let directory = self.account_directory(address);
        if directory.exists() {
            std::fs::remove_dir_all(&directory)?;
        }
        self.update(|r| r.accounts.retain(|a| &a.address != address))
    }

    /// Where an account's local history is kept.
    pub(crate) fn history_directory(&self, address: &PeerAddress) -> PathBuf {
        self.account_directory(address).join(HISTORY)
    }

    fn account_directory(&self, address: &PeerAddress) -> PathBuf {
        self.directory
            .join("accounts")
            .join(crate::client::history::file_name(&address.to_string()))
    }
}
