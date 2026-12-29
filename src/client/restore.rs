//! Opening a client from a saved session, or from what its history kept.

use super::builder::default_resolver;
use super::state::Setup;
use super::{
    DEFAULT_CLIENT_NAME, DEFAULT_CLIENT_VERSION, DEFAULT_TIMEOUT, SessionIdentity, SocialboxClient,
};
use crate::client::history::LocalHistory;
use crate::crypto::sync::KeyRing;
use crate::crypto::{KexKeyPair, SigningKeyPair};
use crate::error::{Error, Result};
use crate::files::{IdentityFile, SessionFile};
use crate::locks::Lock;
use crate::objects::{AccountPins, AccountState};
use crate::protocol::{TransportType, now_ms};
use crate::resolver::ServerResolver;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

impl SocialboxClient {
    /// Renews an exported session with a new handshake.
    ///
    /// # Errors
    ///
    /// Fails when the file's keys are malformed, the server cannot be resolved or reached, or the server no longer
    /// knows the session.
    pub async fn restore(file: SessionFile, resolver: Option<Arc<ServerResolver>>) -> Result<Self> {
        let transports = vec![file.transport];
        Self::restore_over(file, resolver, transports, DEFAULT_TIMEOUT).await
    }

    pub(crate) async fn restore_over(
        file: SessionFile,
        resolver: Option<Arc<ServerResolver>>,
        transports: Vec<TransportType>,
        timeout: Duration,
    ) -> Result<Self> {
        let client = Self::from_file(&file, resolver, transports, timeout)?;
        let result = async {
            client.open_transport().await?;
            let _guard = client.inner.reconnect.lock().await;
            client.renew().await
        }
        .await;
        if let Err(e) = result {
            client.close();
            return Err(e);
        }
        client.start_keepalive();
        Ok(client)
    }

    /// Opens an exported session with its local history, without waiting for the server: everything kept is readable
    /// at once, and the session is renewed as soon as its server answers.
    ///
    /// # Errors
    ///
    /// Fails when the file's keys are malformed or the history cannot be opened.
    pub async fn open(
        file: SessionFile,
        history: &std::path::Path,
        resolver: Option<Arc<ServerResolver>>,
    ) -> Result<Self> {
        let transports = vec![file.transport];
        Self::open_over(file, history, resolver, transports, DEFAULT_TIMEOUT).await
    }

    pub(crate) async fn open_over(
        file: SessionFile,
        history: &std::path::Path,
        resolver: Option<Arc<ServerResolver>>,
        transports: Vec<TransportType>,
        timeout: Duration,
    ) -> Result<Self> {
        let client = Self::from_file(&file, resolver, transports, timeout)?;
        if let Err(e) = client.open_history(history).await {
            client.close();
            return Err(e);
        }
        client.reconnect_soon();
        client.start_keepalive();
        Ok(client)
    }

    /// Opens a local history with the account's identity file alone, for reading what it kept.
    ///
    /// # Errors
    ///
    /// Fails when the directory holds no account the identity file opens, or the history cannot be opened.
    pub async fn open_kept(
        identity: IdentityFile,
        history: &std::path::Path,
        resolver: Option<Arc<ServerResolver>>,
    ) -> Result<Self> {
        let kept = LocalHistory::load_account(history)?;
        let (entries, key_box) = kept
            .and_then(|k| Some((k.entries, k.key_box?)))
            .filter(|(entries, _)| !entries.is_empty())
            .ok_or_else(|| {
                Error::crypto("this directory holds no account the identity file could open")
            })?;
        let state = AccountState::replay(entries[0].address.clone(), &entries)?;
        if state.account_key() != Some(identity.account_key.public_key()) {
            return Err(Error::crypto(
                "the history is not of this account, or its account key was changed since the identity file was exported",
            ));
        }
        let opened =
            crate::crypto::sync::open_key_box(&state, &key_box, &identity.account_kex_key())?;
        let address = state.address().clone();
        let session = SessionIdentity::generate(address.clone());
        let ring = KeyRing::new(
            Some(state.origin().clone()),
            opened.roots,
            BTreeMap::from([(key_box.generation, opened.vault)]),
            vec![],
        );
        let pins = identity
            .log_head
            .as_ref()
            .and_then(|h| AccountPins::of_head(h, now_ms()));
        let resolver = resolver.map_or_else(default_resolver, Ok)?;
        let domain = address.domain().to_owned();
        let client = Self::new(Setup {
            address: Some(address),
            identity_key: Some(session.signing_key),
            box_keys: vec![session.kex_key],
            identity: Some(identity),
            log_pins: pins,
            ..Setup::new(resolver, domain, ring)
        });
        client.open_history(history).await?;
        Ok(client)
    }

    fn from_file(
        file: &SessionFile,
        resolver: Option<Arc<ServerResolver>>,
        transports: Vec<TransportType>,
        timeout: Duration,
    ) -> Result<Self> {
        let identity_key = file
            .identity_key
            .as_deref()
            .map(SigningKeyPair::from_private_string)
            .transpose()?;
        let box_keys = file
            .encryption_key
            .iter()
            .chain(&file.box_keys)
            .map(|k| KexKeyPair::from_private_string(k))
            .collect::<Result<_>>()?;
        let ring = KeyRing::new(
            file.origin.clone().or_else(|| file.address.clone()),
            file.root_secrets.iter().map(|s| s.0.clone()).collect(),
            file.vaults.iter().map(|(g, v)| (*g, v.0.clone())).collect(),
            file.archive_keys
                .iter()
                .flatten()
                .map(|k| Some(k.0.clone()).filter(|k| !k.is_empty()))
                .collect(),
        );
        let or = |name: &Option<String>, default: &str| name.clone().unwrap_or(default.into());
        let resolver = resolver.map_or_else(default_resolver, Ok)?;
        let client = Self::new(Setup {
            address: file.address.clone(),
            transports,
            identity_key,
            box_keys,
            sync_heads: file.sync_heads.clone(),
            log_pins: file.log_pins.clone(),
            client_name: or(&file.client_name, DEFAULT_CLIENT_NAME),
            client_version: or(&file.client_version, DEFAULT_CLIENT_VERSION),
            timeout,
            ..Setup::new(resolver, file.domain.clone(), ring)
        });
        client.inner.link.locked().resumes = Some(file.session_uuid);
        Ok(client)
    }
}
