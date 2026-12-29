//! Resolving accounts, checking their session signatures and pinning their keys.

use super::cache::PeerCache;
use super::{Contacts, SIGNERS_TTL_MS, UNREACHABLE_RETRY_MS, held};
use crate::crypto::TypedKey;
use crate::encoding::Bytes;
use crate::error::{Error, Result, StandardError, VerificationReason};
use crate::locks::Lock;
use crate::objects::{
    AccountPins, AccountSession, AccountState, Contact, ContactTrust, PeerAddress,
    TransparencyProof,
};
use crate::protocol::{constant, now_ms};

/// The contact's pins moved to a newer log.
pub(super) fn advance(contact: &Contact, state: &AccountState, now: i64) -> AccountPins {
    contact
        .pins
        .as_ref()
        .map_or_else(|| AccountPins::of(state, now), |p| p.advance(state, now))
}

impl<'a> Contacts<'a> {
    /// Whether `signer` was a session of `author` at `time` (rechecking the log once when unknown).
    ///
    /// # Errors
    ///
    /// Fails when the author's log cannot be fetched or does not replay.
    pub async fn signed_by_session(
        &self,
        author: &PeerAddress,
        signer: &TypedKey,
        time: i64,
        recheck: bool,
    ) -> Result<bool> {
        match self.session_of(author, signer, recheck).await {
            Err(e) if e.is_transport_failure() => Err(e),
            Err(_) => Ok(false),
            // Whether a revoked session still counts is decided with the check happening now
            Ok(session) => Ok(session.is_some_and(|s| s.vouches_for(time, now_ms()))),
        }
    }

    async fn session_of(
        &self,
        author: &PeerAddress,
        signer: &TypedKey,
        recheck: bool,
    ) -> Result<Option<AccountSession>> {
        let cached = self
            .state()
            .signers
            .locked()
            .get(author)
            .filter(|(_, at)| now_ms() - at < SIGNERS_TTL_MS)
            .map(|(s, _)| s.clone());
        let mut state = match cached {
            Some(s) => s,
            None => {
                let s = self.resolve_for_signers(author, false, signer).await?;
                self.cache_signers(author, &s);
                s
            }
        };
        if state.session(signer).is_none() && recheck {
            state = self.resolve_for_signers(author, true, signer).await?;
            self.cache_signers(author, &state);
        }
        Ok(state.session(signer).cloned())
    }

    /// The session, when its account revoked it as taken.
    ///
    /// # Errors
    ///
    /// Fails when the author's server cannot be reached.
    pub async fn compromised_session(
        &self,
        author: &PeerAddress,
        signer: &TypedKey,
    ) -> Result<Option<AccountSession>> {
        match self.session_of(author, signer, false).await {
            Err(e) if e.is_transport_failure() => Err(e),
            Err(_) => Ok(None),
            Ok(session) => Ok(session.filter(|s| s.compromised)),
        }
    }

    /// Whether something signed at a time comes from an account that held the address before and is deleted.
    ///
    /// # Errors
    ///
    /// Fails when the author's server cannot be reached.
    pub async fn is_gone(
        &self,
        author: &PeerAddress,
        signer: &TypedKey,
        time: i64,
    ) -> Result<bool> {
        Ok(time < self.gone_before(author, Some(signer)).await?)
    }

    /// Up to when an address belonged to a deleted account: `i64::MAX` when nobody holds it now, `i64::MIN` when that
    /// cannot be told.
    ///
    /// # Errors
    ///
    /// Fails when the author's server cannot be reached.
    pub async fn gone_before(
        &self,
        author: &PeerAddress,
        signer: Option<&TypedKey>,
    ) -> Result<i64> {
        match self.resolve_with(author, false, signer).await {
            Ok(state) => Ok(state.genesis_time() - constant::MAX_CLOCK_SKEW_MS),
            Err(e) if e.is_transport_failure() => Err(e),
            Err(e) if e.is(StandardError::PeerNotFound) => Ok(i64::MAX),
            Err(Error::Verification {
                reason: VerificationReason::AccountReplaced,
                ..
            }) => Ok(i64::MAX),
            Err(_) => Ok(i64::MIN),
        }
    }

    /// Whether the account this device knew under an address is deleted.
    ///
    /// # Errors
    ///
    /// Fails when the server of the address cannot be reached.
    pub async fn is_deleted(&self, address: &PeerAddress) -> Result<bool> {
        Ok(self.known_head(address).await?.is_some()
            && (self.gone_before(address, None).await? == i64::MAX
                || self.is_replaced(address).await?))
    }

    async fn resolve_for_signers(
        &self,
        author: &PeerAddress,
        fresh: bool,
        signer: &TypedKey,
    ) -> Result<AccountState> {
        if Some(author) == self.client.address() {
            self.client.resolve_own_state().await
        } else {
            self.resolve_with(author, fresh, Some(signer)).await
        }
    }

    /// An account's state (cached for a minute); a contact's pin moves with it.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::resolve_account_state`](crate::client::SocialboxClient::resolve_account_state) does,
    /// or when a contact's pin cannot be written.
    pub async fn resolve(&self, address: &PeerAddress) -> Result<AccountState> {
        self.resolve_fresh(address, false).await
    }

    /// An account's state, resolved again when `fresh`.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::resolve`] does.
    pub async fn resolve_fresh(&self, address: &PeerAddress, fresh: bool) -> Result<AccountState> {
        self.resolve_with(address, fresh, None).await
    }

    /// An account's state, showing a session key of it that signed something this client checks, so readers verify a
    /// hidden author without being able to find it otherwise.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::resolve`] does.
    pub async fn resolve_with(
        &self,
        address: &PeerAddress,
        fresh: bool,
        signer: Option<&TypedKey>,
    ) -> Result<AccountState> {
        if !fresh && let Some(cached) = self.state().peers.fresh(address) {
            return Ok(cached.state);
        }
        // an author's kept log answers while the server is known to be silent, so a long list does not wait for each
        let silent = self
            .state()
            .unreachable
            .locked()
            .get(address.domain())
            .copied();
        if signer.is_some()
            && silent.is_some_and(|until| now_ms() < until)
            && let Some(kept) = self.kept_author(address).await?
        {
            return Ok(kept);
        }
        let state = match self.fetch(address, signer).await {
            Ok(state) => {
                self.state().unreachable.locked().remove(address.domain());
                state
            }
            Err(e) if e.is_transport_failure() => {
                let until = now_ms() + UNREACHABLE_RETRY_MS;
                let domain = address.domain().to_owned();
                self.state().unreachable.locked().insert(domain, until);
                if signer.is_none() {
                    return Err(e);
                }
                return self.kept_author(address).await?.ok_or(e);
            }
            Err(e) => return Err(e),
        };
        if self.get(address).await?.is_some() {
            self.pin(&state).await?;
        }
        self.state().peers.observe(state.clone());
        Ok(state)
    }

    /// The author's log from the local history, unless it is older than what the contact pins.
    async fn kept_author(&self, address: &PeerAddress) -> Result<Option<AccountState>> {
        let proof = self.client.history().and_then(|h| h.author(address));
        let Some(state) = proof.and_then(|p| p.state()) else {
            return Ok(None);
        };
        let pinned = self.get(address).await?.and_then(|c| c.log_head());
        Ok(Some(state).filter(|s| pinned.is_none_or(|h| s.extends_head(h.seq, &h.hash))))
    }

    async fn fetch(
        &self,
        address: &PeerAddress,
        signer: Option<&TypedKey>,
    ) -> Result<AccountState> {
        // boxed: callers nest this deep, and its future is large
        let state = Box::pin(self.client.resolve_account_state_with(address, signer)).await;
        if state
            .as_ref()
            .is_err_and(|e| e.is(StandardError::PeerNotFound))
        {
            // marked again with the next lookup when it fails now
            let _ = Box::pin(self.mark_gone(address)).await;
        }
        state
    }

    /// Marks a contact whose account its server no longer knows, and takes back its grant.
    async fn mark_gone(&self, address: &PeerAddress) -> Result<()> {
        let Some(contact) = self.get(address).await?.filter(|c| !c.is_gone()) else {
            return Ok(());
        };
        let Some(head) = contact.log_head() else {
            return Ok(());
        };
        // asked with the pinned head, as a hidden account shows itself to whoever knows its log
        match self.client.get_account_log(address, head.seq).await {
            Err(e) if e.is(StandardError::PeerNotFound) => {}
            other => return other.map(drop),
        }
        self.revoke(address).await?;
        let now = now_ms();
        self.change(address, |current| {
            Ok(current.map(|c| {
                if c.is_gone() {
                    c
                } else {
                    Contact {
                        updated: now,
                        gone: now,
                        ..c
                    }
                }
            }))
        })
        .await
        .map(drop)
    }

    /// The receipts that prove a branch of the recovery key was listed in time, when the pins need them.
    async fn receipts_for(
        &self,
        state: &AccountState,
        contact: Option<&Contact>,
        now: i64,
    ) -> Vec<TransparencyProof> {
        let needs = contact.and_then(|c| c.pins.as_ref()).is_some_and(|pins| {
            state
                .override_start(pins)
                .is_some_and(|start| state.receipt_deadline(pins, start, now).is_some())
        });
        if !needs {
            return vec![];
        }
        let receipts = self.client.get_receipts(state.address(), None).await;
        let mut agreed = vec![];
        for receipt in receipts.unwrap_or_default() {
            if Box::pin(self.client.transparency().agrees(&receipt.head)).await {
                agreed.push(receipt);
            }
        }
        agreed
    }

    /// Whether a non-contact's log stopped extending the one seen before.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn is_key_changed(&self, address: &PeerAddress) -> Result<bool> {
        Ok(self
            .state()
            .peers
            .get(address)
            .is_some_and(|e| e.key_changed)
            && self.get(address).await?.is_none())
    }

    /// Whether another account holds an address than the one seen there before: a contact marked replaced, or a cached
    /// peer whose account id changed. The one seen before was deleted rather than moved.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn is_replaced(&self, address: &PeerAddress) -> Result<bool> {
        if let Some(contact) = self.get(address).await? {
            return Ok(contact.is_replaced());
        }
        Ok(self.state().peers.get(address).is_some_and(|e| e.replaced))
    }

    /// Takes the account that holds a replaced contact's address now as the contact, which only the user decides. The
    /// name and notes stay; the pin, the verification and the replacement mark start over, and the trust is `Known`
    /// again, unless the address is blocked.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::resolve`] does, or when the sync store cannot be written.
    pub async fn replace(&self, address: &PeerAddress) -> Result<Option<Contact>> {
        let state = self.client.resolve_account_state(address).await?;
        if state.is_empty() {
            return Err(Error::verification(
                VerificationReason::LogInvalid,
                format!("{address} has no account log"),
            ));
        }
        let now = now_ms();
        let contact = self
            .change(address, |current| {
                Ok(current.map(|c| Contact {
                    account_key: state.account_key().cloned(),
                    pins: Some(AccountPins::of(&state, now)),
                    trust: if c.trust == ContactTrust::Blocked {
                        ContactTrust::Blocked
                    } else {
                        ContactTrust::Known
                    },
                    added: now,
                    updated: now,
                    verified: 0,
                    account_id: state.account_id().map(|id| Bytes(id.to_vec())),
                    addresses: held(&state),
                    replaced: 0,
                    gone: 0,
                    ..c
                }))
            })
            .await?;
        self.state().peers.observe(state);
        Ok(contact)
    }

    /// Makes an account a contact, pinned to its log head.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::resolve`] and [`Self::pin`] do.
    pub async fn remember(&self, address: &PeerAddress) -> Result<AccountState> {
        let state = match self.state().peers.fresh(address) {
            Some(c) => c.state,
            None => self.fetch(address, None).await?,
        };
        self.pin(&state).await?;
        self.state().peers.observe(state.clone());
        Ok(state)
    }

    /// Records a state resolved elsewhere (a contact's pin moves with it).
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written.
    pub async fn observe(&self, state: &AccountState) -> Result<()> {
        if self.get(state.address()).await?.is_some() {
            self.pin(state).await?;
        }
        self.state().peers.observe(state.clone());
        Ok(())
    }

    /// The cache of resolved accounts.
    #[must_use]
    pub fn peer_cache(&self) -> &'a PeerCache {
        &self.state().peers
    }

    /// Pins a contact to a state, which must extend the pinned head or override it with the recovery key.
    ///
    /// # Errors
    ///
    /// Fails with a verification error when the state neither extends the pinned head nor overrides it with the
    /// recovery key, or when the sync store cannot be written.
    pub async fn pin(&self, state: &AccountState) -> Result<Contact> {
        let address = state.address().clone();
        if state.is_empty() {
            // nothing to pin, and a contact without an account key could never be checked again
            return Err(Error::verification(
                VerificationReason::LogInvalid,
                format!("{address} has no account log"),
            ));
        }
        let known = self.get(&address).await?;
        let account_id = state.account_id().map(|id| Bytes(id.to_vec()));
        if let Some(known) = known
            .as_ref()
            .filter(|k| k.account_id.is_some() && k.account_id != account_id)
        {
            // the contact's account was deleted, not moved: keep it as it was, marked, and take back its grant, which
            // would otherwise reach whoever holds the address now
            if !known.is_replaced() {
                let now = now_ms();
                let old = known.account_id.clone();
                self.change(&address, |current| {
                    Ok(current.map(|c| {
                        if c.is_replaced() || c.account_id != old {
                            c
                        } else {
                            Contact {
                                updated: now,
                                replaced: now,
                                ..c
                            }
                        }
                    }))
                })
                .await?;
                self.revoke(&address).await?;
            }
            return Err(Error::verification(
                VerificationReason::AccountReplaced,
                format!("{address} belongs to another account now"),
            ));
        }
        if let Some(known) = known
            .as_ref()
            .filter(|k| k.gone == 0 && k.log_head().is_some_and(|h| h == state.head()))
        {
            return Ok(known.clone());
        }
        let now = now_ms();
        let receipts = self.receipts_for(state, known.as_ref(), now).await;
        let addresses = held(state);
        // The pin only moves forward, and every other field stays as the newest copy has it
        self.change(&address, |contact| {
            let Some(contact) = contact else {
                return Ok(Some(Contact {
                    address: address.clone(),
                    account_key: state.account_key().cloned(),
                    pins: Some(AccountPins::of(state, now)),
                    trust: ContactTrust::Known,
                    display_name: None,
                    notes: None,
                    added: now,
                    updated: now,
                    verified: 0,
                    account_id: account_id.clone(),
                    addresses: addresses.clone(),
                    replaced: 0,
                    gone: 0,
                }));
            };
            if contact.account_id.is_some() && contact.account_id != account_id {
                return Err(Error::verification(
                    VerificationReason::AccountReplaced,
                    format!("{address} belongs to another account now"),
                ));
            }
            // The recovery key may replace what a thief signed
            if let Some(pins) = &contact.pins
                && !state.is_accepted(pins, now, || receipts.clone(), |_| true)
            {
                return Err(Error::verification(
                    VerificationReason::KeyChanged,
                    format!("the account key of {address} changed"),
                ));
            }
            let same = contact.log_head().is_some_and(|h| h == state.head());
            if same && contact.account_id.is_some() && contact.gone == 0 {
                return Ok(Some(contact));
            }
            Ok(Some(Contact {
                account_key: state.account_key().cloned(),
                pins: Some(advance(&contact, state, now)),
                gone: 0,
                updated: now,
                account_id: account_id.clone(),
                addresses: addresses.clone(),
                ..contact
            }))
        })
        .await?
        .ok_or_else(|| Error::invalid(format!("{address} could not be pinned")))
    }
}
