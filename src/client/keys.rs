//! The account's keys: key rings and generations, identity and session exports, and session upkeep.

use super::history::{KeptAccount, LocalHistory};
use super::sync::{KEYS, SESSIONS, SETTINGS};
use super::{
    BoxKeys, LOG_ATTEMPTS, SocialboxClient, back_off, does_not_open, is_stale_head, not_connected,
    require_held,
};
use crate::client::spaces::{PublicLogs, SpaceMethods};
use crate::crypto::sync::{self as key_sync, KeyRing};
use crate::crypto::{KexKeyPair, SigningKeyPair, TypedKey};
use crate::encoding::{Bytes, Encoding, decode_typed, encode_typed};
use crate::error::{Error, Result, VerificationReason};
use crate::files::{IdentityFile, SessionFile};
use crate::locks::{Lock, Shared};
use crate::objects::{
    AccountLogEntry, AccountLogHead, AccountLogPage, AccountPins, AccountState, CollectionHead,
    Generation, Heartbeat, KeyBox, MAX_KEY_TAGS, MAX_SPACE_HEADS, PeerAddress, Signed,
    TransparencyProof,
};
use crate::params;
use crate::protocol::{ServerProperty, method, now_ms};
use std::collections::HashMap;

const OWN_STATE_FRESHNESS_MS: i64 = 5_000;
const OWN_PROOF_INTERVAL_MS: i64 = 300_000;
const DAY_MS: i64 = 86_400_000;
const GENERATION_LIFETIME_MS: i64 = 14 * DAY_MS;
const MIN_SESSION_LIFETIME_MS: i64 = 3 * DAY_MS;
const SPACE_HEADS_TIMEOUT: i64 = 20_000;
const MAX_BOX_KEYS: usize = 10;

fn clamp_lifetime(lifetime: i64) -> i64 {
    lifetime.clamp(
        MIN_SESSION_LIFETIME_MS,
        ServerProperty::SESSION_LIFETIME.max,
    )
}

fn advanced(seen: Option<&AccountPins>, state: &AccountState) -> AccountPins {
    match seen {
        Some(seen) => seen.advance(state, now_ms()),
        None => AccountPins::of(state, now_ms()),
    }
}

impl BoxKeys {
    /// Takes up the key an exported file holds, and returns it to be published.
    fn publish(&mut self) -> Option<TypedKey> {
        if !std::mem::take(&mut self.exported) {
            return None;
        }
        let key = self.pending.take()?;
        let public = key.public_key().clone();
        self.keys.push(key);
        while self.keys.len() > MAX_BOX_KEYS {
            // the first one is in the account's log, and boxes may still be sealed to it
            self.keys.remove(1);
        }
        Some(public)
    }
}

impl SocialboxClient {
    /// This account's state, at most five seconds old, or the one the device kept while the server cannot be reached.
    ///
    /// # Errors
    ///
    /// Fails as [`fetch_own_state`](Self::fetch_own_state) does.
    pub async fn resolve_own_state(&self) -> Result<AccountState> {
        let _guard = self.inner.own_lock.lock().await;
        if let Some(fresh) = self.fresh_own_state() {
            return Ok(fresh);
        }
        self.read_or(self.fetch_own_locked(), || self.held_own_state())
            .await
    }

    /// Fetches and verifies this account's log against what the session pinned of it.
    ///
    /// # Errors
    ///
    /// Fails when the session is anonymous, or the log is invalid, rolled back or forked.
    pub async fn fetch_own_state(&self) -> Result<AccountState> {
        let _guard = self.inner.own_lock.lock().await;
        if let Some(fresh) = self.fresh_own_state() {
            return Ok(fresh);
        }
        self.fetch_own_locked().await
    }

    fn fresh_own_state(&self) -> Option<AccountState> {
        let own = self.inner.own.locked();
        own.state
            .clone()
            .filter(|_| now_ms() - own.fetched < OWN_STATE_FRESHNESS_MS)
    }

    /// Makes the next use of the own state fetch it.
    pub fn invalidate_own_state(&self) {
        self.inner.own.locked().fetched = 0;
    }

    /// The own state as the device kept it, when it fits what this session pinned.
    fn held_own_state(&self) -> Option<AccountState> {
        if let Some(state) = self.inner.own.locked().state.clone() {
            return Some(state);
        }
        let log = self.own_page();
        let state =
            AccountState::replay(log.entries.first()?.address.clone(), &log.entries).ok()?;
        let mut pins = self.inner.log_pins.locked();
        if state.origin() != &self.require_account_origin().ok()?
            || Some(state.address()) != self.address()
            || pins
                .as_ref()
                .is_some_and(|p| !state.extends_head(p.last().seq, &p.last().hash))
        {
            return None;
        }
        *pins = Some(advanced(pins.as_ref(), &state));
        let mut own = self.inner.own.locked();
        own.state = Some(state.clone());
        own.log = log;
        Some(state)
    }

    async fn fetch_own_locked(&self) -> Result<AccountState> {
        let address = self.require_address()?.clone();
        let now = now_ms();
        let (mut cached, proved) = {
            let own = self.inner.own.locked();
            (own.state.clone(), own.proved)
        };
        let mut fetched = AccountLogPage::default();
        let empty = || AccountState::empty(address.clone());
        let from = cached.clone().unwrap_or_else(empty);
        let mut replayed = self
            .replay_at(address.clone(), from, Some(&mut fetched), None)
            .await;
        if cached.is_some() && matches!(replayed, Err(Error::Verification { .. })) {
            // the recovery key may have replaced entries this device holds, so the whole log is read
            cached = None;
            fetched = AccountLogPage::default();
            replayed = self
                .replay_at(address.clone(), empty(), Some(&mut fetched), None)
                .await;
        }
        let mut state = replayed?;
        // an account watches itself: whenever its log moved, and every five minutes
        let moved = cached.as_ref().is_none_or(|c| c.seq() != state.seq());
        if moved || now - proved > OWN_PROOF_INTERVAL_MS {
            state = Box::pin(
                self.transparency()
                    .check(&address, state, None, Some(&mut fetched)),
            )
            .await?;
            self.inner.own.locked().proved = now;
        }
        require_held(&state, &address)?;
        let seen = self.inner.log_pins.locked().clone();
        if let Some(seen) = &seen {
            let receipts = fetched.receipts.clone();
            let receipts = std::future::ready(Ok(receipts));
            self.require_extends(&state, seen, receipts).await?;
        }
        *self.inner.log_pins.locked() = Some(advanced(seen.as_ref(), &state));
        {
            let mut own = self.inner.own.locked();
            if cached.is_none() {
                own.log = AccountLogPage::default();
            }
            own.log.entries.extend(fetched.entries);
            own.log.receipts.extend(fetched.receipts);
            own.state = Some(state.clone());
            own.fetched = now;
        }
        self.inner.link.locked().offline_until = 0;
        self.keep_account();
        Ok(state)
    }

    /// Whether a log extends what was pinned of it, or is a branch of the recovery key with a proof it was listed in
    /// time.
    pub(crate) async fn is_accepted(
        &self,
        state: &AccountState,
        pins: &AccountPins,
        receipts: impl Future<Output = Result<Vec<TransparencyProof>>>,
    ) -> Result<bool> {
        let Some(start) = state.override_start(pins) else {
            return Ok(false);
        };
        let Some(latest) = state.receipt_deadline(pins, start, now_ms()) else {
            return Ok(true);
        };
        for receipt in receipts.await? {
            if crate::crypto::transparency::verify_receipt(&receipt, state, start, latest)
                && Box::pin(self.transparency().agrees(&receipt.head)).await
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Fails unless [`is_accepted`](Self::is_accepted).
    pub(crate) async fn require_extends(
        &self,
        state: &AccountState,
        pins: &AccountPins,
        receipts: impl Future<Output = Result<Vec<TransparencyProof>>>,
    ) -> Result<()> {
        if self.is_accepted(state, pins, receipts).await? {
            return Ok(());
        }
        Err(Error::verification(
            VerificationReason::LogForked,
            format!(
                "the account log of {} does not extend the head seen before",
                state.address()
            ),
        ))
    }

    /// Keeps the own log in the history, with a box of the current secrets the identity file opens, so a device
    /// without a server can still read and a recovery still finds everything.
    fn keep_account(&self) {
        let Some(history) = self.history().filter(|h| h.is_unlocked()) else {
            return;
        };
        let (state, log, kept) = {
            let own = self.inner.own.locked();
            let Some(state) = own.state.clone().filter(|_| !own.log.entries.is_empty()) else {
                return;
            };
            (state, own.log.clone(), own.kept)
        };
        let ring = self.inner.key_ring.locked().clone();
        if ring.archive_generation() < 1 {
            return;
        }
        let vault = state
            .current_generation()
            .filter(|g| ring.generation() >= g.number)
            .and_then(|g| ring.vaults().get(&g.number));
        let now = Some((state.seq(), vault.is_some()));
        if kept == now {
            return;
        }
        let heads = self.inner.sync_heads.locked().clone();
        let key_box = match vault {
            Some(vault) => key_sync::seal_kept_box(&state, ring.secrets(), vault, &heads).ok(),
            None => LocalHistory::load_account(history.directory())
                .ok()
                .flatten()
                .and_then(|k| k.key_box),
        };
        let account = KeptAccount {
            entries: log.entries,
            receipts: log.receipts,
            key_box,
        };
        // tried again with the next change
        if history.save_account(&account).is_ok() {
            self.inner.own.locked().kept = now;
        }
    }

    /// `syncGetKeyBox`: this session's box, or the account kex key's.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn get_key_box(&self, account: bool) -> Result<Option<KeyBox>> {
        self.call(method::SYNC_GET_KEY_BOX, params! {"account" => account})
            .await
    }

    /// The root secrets of every generation, fetched and verified when this session is behind.
    ///
    /// # Errors
    ///
    /// Fails for an anonymous session, as [`Self::call_value`] does, or when no key box opens with this session's keys
    /// or a secret does not derive its logged key.
    pub async fn require_key_ring(&self) -> Result<KeyRing> {
        let _guard = self.inner.key_ring_lock.lock().await;
        let state = self.resolve_own_state().await?;
        let current = state.current_generation().ok_or_else(|| Error::crypto("the account has no root secret yet; its first session starts one when it is added"))?.clone();
        let ring = self.inner.key_ring.locked().clone();
        let held = ring.generation() >= current.number;
        if held && (ring.has_vault(current.number) || !self.is_connected()) {
            key_sync::verify_secrets(&state, ring.secrets())?;
            self.keep_account();
            return Ok(ring);
        }
        let mut opened = None;
        let mut broken = None;
        let keys = self.inner.box_keys.locked().keys.clone();
        if !keys.is_empty()
            && self
                .identity_key()
                .is_some_and(|k| current.includes(k.public_key()))
            && let Some(b) = self.get_key_box(false).await?
        {
            for (i, key) in keys.iter().enumerate().rev() {
                match key_sync::open_key_box(&state, &b, key) {
                    Ok(o) => {
                        opened = Some(o);
                        // boxes are sealed to this key or a newer one from now on
                        self.inner.box_keys.locked().keys.retain(|k| {
                            !keys[..i]
                                .iter()
                                .any(|old| old.public_key() == k.public_key())
                        });
                        break;
                    }
                    Err(e) => broken = Some(e),
                }
            }
        }
        let identity = self.inner.identity.reading().clone();
        if opened.is_none()
            && let Some(identity) = identity
            && let Some(b) = self.get_key_box(true).await?
        {
            opened = Some(
                key_sync::open_key_box(&state, &b, &identity.account_kex_key())
                    .map_err(|e| does_not_open(&current, e))?,
            );
        }
        if opened.is_none() && held {
            key_sync::verify_secrets(&state, ring.secrets())?;
            return Ok(ring);
        }
        if let (None, Some(e)) = (&opened, broken) {
            return Err(does_not_open(&current, e));
        }
        let opened = opened
            .filter(|o| o.roots.len() as i64 >= current.number)
            .ok_or_else(|| {
                Error::verification(
                    VerificationReason::SessionExcluded,
                    format!("this session was left out of generation {} (started by {}); re-include it from another session or with the identity file", current.number, current.signer),
                )
            })?;
        let ring = {
            let mut ring = self.inner.key_ring.locked();
            ring.update(opened.roots, Some(opened.vault));
            ring.clone()
        };
        self.sync().expect(opened.heads);
        self.keep_account();
        Ok(ring)
    }

    /// The key ring for reading: the one held while the server cannot be reached.
    pub(crate) async fn reading_key_ring(&self) -> Result<KeyRing> {
        match self.require_key_ring().await {
            Err(e) if e.is_transport_failure() => {
                let held = self.inner.key_ring.locked().clone();
                if held.generation() == 0 {
                    Err(e)
                } else {
                    Ok(held)
                }
            }
            other => other,
        }
    }

    /// The key pair mail and invitations of a generation are sealed to, from the vault or from what the account kept
    /// of a deleted one.
    ///
    /// # Errors
    ///
    /// Fails when no session of the account holds the generation's key any more.
    pub async fn encryption_key_pair(&self, generation: i64) -> Result<KexKeyPair> {
        let ring = self.inner.key_ring.locked().clone();
        if !ring.has_vault(generation)
            && let Some(kept) = self.sync().get(KEYS, &generation.to_string()).await?
        {
            let seed = kept
                .try_into()
                .map_err(|_| Error::crypto("a kept delivery key is malformed"))?;
            return Ok(KexKeyPair::from_seed(&seed));
        }
        Ok(KexKeyPair::from_seed(&ring.delivery_secret(generation)?))
    }

    /// The delivery key pairs the account still holds, newest first, at most as many as one call asks for.
    pub(crate) async fn encryption_key_pairs(&self) -> Result<Vec<(i64, KexKeyPair)>> {
        let newest = self.require_key_ring().await?.generation();
        let mut pairs = Vec::new();
        for generation in (1..=newest).rev() {
            if let Ok(pair) = self.encryption_key_pair(generation).await {
                pairs.push((generation, pair));
            }
            if pairs.len() == MAX_KEY_TAGS {
                break;
            }
        }
        Ok(pairs)
    }

    /// Uses an identity file for actions that need the account key.
    ///
    /// # Errors
    ///
    /// Fails when the identity file is of another account.
    pub fn use_identity(&self, identity: IdentityFile) -> Result<()> {
        if self.inner.address.as_ref() != Some(&identity.address) {
            return Err(Error::invalid(
                "the identity file is not of this client's account",
            ));
        }
        *self.inner.identity.writing() = Some(identity);
        Ok(())
    }

    /// Appends entries and starts a generation after them, sealed to every active session not in `exclude`. With `due`,
    /// nothing happens when another device already did what it asks for.
    ///
    /// # Errors
    ///
    /// Fails when the session holds no secrets to chain from, no session is left, or the server refuses the entries.
    pub async fn start_generation<F>(
        &self,
        identity: Option<&IdentityFile>,
        preceding: impl Fn(AccountState) -> F,
        exclude: &[TypedKey],
        due: Option<fn(&AccountState) -> bool>,
    ) -> Result<AccountLogHead>
    where
        F: Future<Output = Result<Vec<AccountLogEntry>>>,
    {
        let (secrets, chain_from) = match self.require_key_ring().await {
            Ok(ring) => (ring.secrets().to_vec(), 0),
            Err(e @ Error::Cryptography(_)) => {
                // The newest generation's boxes or link do not open, so a session made it up. The account key steps over it,
                // chaining from the newest generation this session still holds, and that one stays readable by every device.
                let secrets = self.inner.key_ring.locked().secrets().to_vec();
                if identity.is_none() || secrets.is_empty() {
                    return Err(e);
                }
                let chain_from = secrets.len() as i64;
                (secrets, chain_from)
            }
            Err(e) => return Err(e),
        };
        let mut readable = chain_from == 0;
        let box_keys = match self.published_box_keys(readable).await {
            Err(Error::Verification { .. }) => {
                readable = false;
                self.published_box_keys(false).await?
            }
            other => other?,
        };
        let address = self.require_address()?.clone();
        let signer = match identity {
            Some(i) => i.account_key.clone(),
            None => self
                .inner
                .identity_key
                .clone()
                .ok_or_else(|| Error::invalid("anonymous sessions cannot start generations"))?,
        };
        for attempt in 1.. {
            let state = self.resolve_own_state().await?;
            if due.is_some_and(|due| !due(&state)) {
                return Ok(state.head());
            }
            let options = key_sync::GenerationOptions {
                chain_from,
                box_keys: box_keys.clone(),
                chained: address.is_bot(),
                heads: self.inner.sync_heads.locked().clone(),
            };
            let draft = key_sync::draft_generation_with(
                &address,
                &state,
                preceding(state.clone()).await?,
                exclude,
                secrets.last().map(Vec::as_slice),
                &options,
                &signer,
            )?;
            let appended = async {
                if readable {
                    self.sync().stage(&draft).await?;
                }
                self.append_account_log(&draft.entries, &draft.boxes, draft.link.as_ref())
                    .await
            }
            .await;
            match appended {
                Ok(head) => {
                    self.pin_own(&head);
                    let mut all = secrets.clone();
                    // The generations stepped over are void and hold no secret
                    all.resize(state.generations().len(), Vec::new());
                    all.push(draft.secrets.root);
                    self.inner
                        .key_ring
                        .locked()
                        .update(all, Some(draft.secrets.vault));
                    self.sync().reseal().await?;
                    if due.is_none() {
                        self.chats().rekey_direct_chats();
                    }
                    return Ok(head);
                }
                Err(e) if is_stale_head(&e) && attempt < LOG_ATTEMPTS => back_off(attempt).await,
                Err(e) => return Err(e),
            }
        }
        unreachable!()
    }

    /// The keys sessions asked their boxes to be sealed to, by session.
    pub(crate) async fn published_box_keys(
        &self,
        fresh: bool,
    ) -> Result<HashMap<TypedKey, TypedKey>> {
        let mut keys = self.inner.box_keys.locked().published.clone();
        if fresh {
            self.sync().invalidate();
            let state = self.resolve_own_state().await?;
            for (session, heartbeat) in self.heartbeats(&state, true).await? {
                if let Some(kex) = heartbeat.kex_key {
                    keys.insert(session, kex);
                }
            }
            self.inner.box_keys.locked().published = keys.clone();
        }
        if let Some(own) = self.identity_key() {
            let held = self.inner.box_keys.locked();
            let published = keys.get(own.public_key());
            if let Some(newest) = held.keys.last()
                && !held.keys.iter().any(|k| Some(k.public_key()) == published)
            {
                keys.insert(own.public_key().clone(), newest.public_key().clone());
            }
        }
        Ok(keys)
    }

    /// The keys this session's boxes open with, oldest first.
    pub(crate) fn held_box_keys(&self) -> Vec<KexKeyPair> {
        self.inner.box_keys.locked().keys.clone()
    }

    async fn heartbeats(
        &self,
        state: &AccountState,
        moved: bool,
    ) -> Result<HashMap<TypedKey, Heartbeat>> {
        let values = self.sync().get_all(SESSIONS).await?;
        Ok(self.heartbeats_of(values.values(), state, moved))
    }

    /// The newest heartbeat of every active session; with `moved`, those of an older address of the account too.
    fn heartbeats_of<'v>(
        &self,
        values: impl IntoIterator<Item = &'v Vec<u8>>,
        state: &AccountState,
        moved: bool,
    ) -> HashMap<TypedKey, Heartbeat> {
        let mut heartbeats: HashMap<TypedKey, Heartbeat> = HashMap::new();
        for value in values {
            let Ok(heartbeat) = decode_typed::<Heartbeat>(Encoding::Msgpack, value) else {
                continue;
            };
            // only a session itself can sign its heartbeat; anything else in the collection is ignored
            if (moved || Some(&heartbeat.address) == self.address())
                && state
                    .session(&heartbeat.signing_key)
                    .is_some_and(|s| s.is_active())
                && heartbeat.verify_signature()
                && heartbeats
                    .get(&heartbeat.signing_key)
                    .is_none_or(|h| h.last_active < heartbeat.last_active)
            {
                heartbeats.insert(heartbeat.signing_key.clone(), heartbeat);
            }
        }
        heartbeats
    }

    /// What every active session last said of itself: its label, when it was active, and whether it keeps files.
    ///
    /// # Errors
    ///
    /// Fails when the account or the sync store cannot be read.
    pub async fn session_heartbeats(&self) -> Result<HashMap<TypedKey, Heartbeat>> {
        let state = self.resolve_own_state().await?;
        self.heartbeats(&state, false).await
    }

    /// Whether a device of the account that is still active keeps copies of its files.
    ///
    /// # Errors
    ///
    /// Fails when the account or the sync store cannot be read.
    pub async fn has_keeper(&self) -> Result<bool> {
        let since = now_ms() - self.session_lifetime().await?;
        let state = self.resolve_own_state().await?;
        Ok(self
            .heartbeats(&state, false)
            .await?
            .values()
            .any(|h| h.keeper && h.last_active > since))
    }

    /// Checks the first pull of the store against what the account's other sessions saw of it.
    pub(crate) async fn check_first_pull(&self, values: Vec<Vec<u8>>) -> Result<()> {
        let state = self.resolve_own_state().await?;
        self.check_seen_heads(self.heartbeats_of(&values, &state, false).values())
    }

    /// A session that saw a collection further than this one sees it means the server keeps the two on different
    /// branches.
    fn check_seen_heads<'h>(&self, heartbeats: impl Iterator<Item = &'h Heartbeat>) -> Result<()> {
        let heads = self.sync().verified_heads();
        for heartbeat in heartbeats {
            for theirs in &heartbeat.sync {
                let seen = heads.iter().find(|h| h.collection == theirs.collection);
                let head = seen.map_or(0, |h| h.head);
                if theirs.head > head
                    || seen.is_some_and(|s| theirs.head == head && theirs.digest != s.digest)
                {
                    return Err(Error::verification(
                        VerificationReason::LogForked,
                        format!(
                            "session {} saw the sync collection {} further than this session is shown",
                            heartbeat.signing_key, theirs.collection
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Replaces the account key with that of `next`, made with [`IdentityFile::next`]. Save `next` before the call: when
    /// the answer is lost, the account's log says which of the two keys holds. A password has to be set again
    /// afterwards ([`renew_password`](Self::renew_password)).
    ///
    /// # Errors
    ///
    /// Fails as [`Self::start_generation`] does.
    pub async fn rotate_account_key(
        &self,
        current: &IdentityFile,
        next: &IdentityFile,
    ) -> Result<()> {
        self.start_generation(
            Some(next),
            |state| async move { Ok(vec![current.rotate_account_key(&state, next)]) },
            &[],
            None,
        )
        .await?;
        *self.inner.identity.writing() = Some(next.clone());
        Ok(())
    }

    /// Starts a new root secret generation without the excluded sessions.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::start_generation`] does.
    pub async fn rotate_root_secret(&self, exclude: &[TypedKey]) -> Result<AccountLogHead> {
        let identity = self.inner.identity.reading().clone();
        self.start_generation(identity.as_ref(), |_| async { Ok(vec![]) }, exclude, None)
            .await
    }

    /// The identity file with the server's keys and log head, for pinning on the next sign-in.
    ///
    /// # Errors
    ///
    /// Fails when the identity file is of another account, or the server's information cannot be fetched.
    pub async fn export_identity(&self, identity: IdentityFile) -> Result<IdentityFile> {
        let server = self.server().ok_or_else(|| not_connected(1))?;
        let head = self.resolve_own_state().await?.head();
        Ok(identity.with_verification(server.record.crypto, server.info.keys, head))
    }

    /// Exports the session to resume it later with [`Self::restore`].
    ///
    /// # Errors
    ///
    /// Fails when the client is not connected, or when root secrets are asked for and the key ring cannot be read.
    pub fn export_session(&self, include_root_secrets: bool) -> Result<SessionFile> {
        let kind = self.transport_type();
        let session_uuid = self.session_uuid().ok_or_else(|| not_connected(1))?;
        let mut keys: Vec<String> = Vec::new();
        {
            let mut held = self.inner.box_keys.locked();
            keys.extend(held.keys.iter().map(KexKeyPair::to_private_string));
            if !keys.is_empty() && self.address().is_some_and(|a| !a.is_bot()) {
                held.exported = true;
                let pending = held.pending.get_or_insert_with(KexKeyPair::generate);
                keys.push(pending.to_private_string());
            }
        }
        let mut keys = keys.into_iter();
        let mut ring = self.inner.key_ring.locked();
        let vaults = ring.vaults().iter().filter(|_| include_root_secrets);
        let vaults = vaults.map(|(g, v)| (*g, Bytes(v.clone()))).collect();
        Ok(SessionFile {
            address: self.inner.address.clone(),
            domain: self.inner.domain.clone(),
            transport: kind,
            session_uuid,
            identity_key: self
                .inner
                .identity_key
                .as_ref()
                .map(SigningKeyPair::to_private_string),
            encryption_key: keys.next(),
            box_keys: keys.collect(),
            vaults,
            root_secrets: if include_root_secrets {
                ring.secrets().iter().cloned().map(Bytes).collect()
            } else {
                vec![]
            },
            sync_heads: self.inner.sync_heads.locked().clone(),
            log_pins: self.inner.log_pins.locked().clone(),
            client_name: Some(self.inner.client_name.clone()),
            client_version: Some(self.inner.client_version.clone()),
            archive_keys: self.inner.address.as_ref().map(|_| {
                ring.archive_keys()
                    .into_iter()
                    .map(|k| Bytes(k.unwrap_or_default()))
                    .collect()
            }),
            origin: ring
                .address()
                .ok()
                .filter(|o| Some(*o) != self.inner.address.as_ref())
                .cloned(),
        })
    }

    /// Revokes a session of the account (a new generation leaves it out), naming the relationship list heads past which
    /// nothing it signs counts. `compromised` says the session may be in a thief's hands, so what it signed counts only
    /// where devices stored it before. A device the user gave up is retired, not compromised.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::start_generation`] does, or when the session is not one of the account's.
    pub async fn revoke_session(
        &self,
        identity: &IdentityFile,
        session: &TypedKey,
        compromised: bool,
    ) -> Result<AccountLogHead> {
        let taken = if compromised {
            Some(self.space_heads(session).await?)
        } else {
            None
        };
        let taken = &taken;
        let head = self
            .start_generation(
                Some(identity),
                // read again on every attempt, since what the session signed after these heads stops counting
                |state| async move {
                    Ok(vec![identity.revoke_session(
                        &state,
                        session,
                        self.contacts().verified_head(true).await?,
                        self.contacts().verified_head(false).await?,
                        taken.clone(),
                    )])
                },
                &[],
                None,
            )
            .await?;
        self.contacts().reissue_grants_of(session).await?;
        Ok(head)
    }

    /// Adds a session of another device to the account.
    ///
    /// # Errors
    ///
    /// Fails as [`start_generation`](Self::start_generation) does.
    pub async fn add_session(
        &self,
        identity: &IdentityFile,
        session: &TypedKey,
        kex: &TypedKey,
    ) -> Result<AccountLogHead> {
        let known = self.resolve_own_state().await?;
        if known.session(session).is_some() {
            return Ok(known.head());
        }
        self.start_generation(
            Some(identity),
            |state| async move {
                Ok(match state.session(session) {
                    None => vec![identity.add_session(&state, session, kex)],
                    Some(_) => vec![],
                })
            },
            &[],
            None,
        )
        .await
    }

    /// The entries a taken session signed in the logs of spaces, which its revocation leaves standing, owned spaces
    /// first.
    async fn space_heads(&self, session: &TypedKey) -> Result<Vec<Bytes>> {
        let deadline = now_ms() + SPACE_HEADS_TIMEOUT;
        let mut heads = self.boards().heads_signed_by(session, deadline).await?;
        heads.extend(self.chats().heads_signed_by(session, deadline).await?);
        heads.sort_by_key(|(owned, _)| !owned);
        heads.truncate(MAX_SPACE_HEADS);
        Ok(heads.into_iter().map(|(_, name)| name).collect())
    }

    /// The account's session lifetime (`session_lifetime` in the `core.settings` collection, in ms).
    ///
    /// # Errors
    ///
    /// Fails when the sync store cannot be read.
    pub async fn session_lifetime(&self) -> Result<i64> {
        let property = ServerProperty::SESSION_LIFETIME;
        let value = self.sync().get(SETTINGS, "session_lifetime").await?;
        Ok(value
            .and_then(|v| String::from_utf8(v).ok())
            .and_then(|v| v.trim().parse::<i64>().ok())
            .map_or(property.default, clamp_lifetime))
    }

    /// Sets after how long without a sign of life a session is left out of the next generation, at least three days.
    ///
    /// # Errors
    ///
    /// Fails as [`SyncStore::put`](crate::client::SyncStore::put) does.
    pub async fn set_session_lifetime(&self, lifetime: i64) -> Result<()> {
        let value = clamp_lifetime(lifetime).to_string().into_bytes();
        self.sync().put(SETTINGS, "session_lifetime", value).await
    }

    /// Writes this session's heartbeat, checks the others saw no other log, and starts a generation without the
    /// sessions idle past the session lifetime; returns the sessions left out.
    ///
    /// # Errors
    ///
    /// Fails when the sync store cannot be read or written, a heartbeat shows the server keeps diverging logs, or
    /// starting a generation fails.
    pub async fn maintain_sessions(&self) -> Result<Vec<TypedKey>> {
        let ring = self.require_key_ring().await?;
        let state = self.fetch_own_state().await?;
        self.sync().pull().await?;
        let address = self.require_address()?.clone();
        let own = self
            .identity_key()
            .ok_or_else(|| Error::invalid("anonymous sessions have no account"))?
            .clone();
        let now = now_ms();
        let heartbeats = self.heartbeats(&state, false).await?;
        let mine = heartbeats.get(own.public_key());
        let published = mine.and_then(|h| h.kex_key.clone());
        self.check_heartbeats(&state, &heartbeats, published.as_ref())?;
        self.beat(&address, &own, &state, mine, published.as_ref(), now)
            .await?;
        let lifetime = self.session_lifetime().await?;
        let Some(current) = state.current_generation() else {
            return Ok(vec![]);
        };
        let stale = stale_sessions(
            &state,
            current,
            &heartbeats,
            own.public_key(),
            now,
            lifetime,
        );
        // A generation that leaves out a session still active by its own signed heartbeat was started by a session
        // that should not have (a stolen one); an included session undoes it with a new generation that includes it
        let wronged = state.sessions().iter().any(|s| {
            s.is_active()
                && !current.members.contains(&s.signing_key)
                && heartbeats
                    .get(&s.signing_key)
                    .is_some_and(|h| now - h.last_active <= lifetime)
        });
        self.sync().reseal().await?;
        self.inbox().expire_delivery_keys().await?;
        self.chats().expire_direct_keys().await?;
        self.boards().rekey_old_spaces().await?;
        self.chats().rekey_old_spaces().await?;
        if ring.generation() < current.number {
            return Ok(vec![]);
        }
        if stale.is_empty() && !wronged {
            let old: fn(&AccountState) -> bool = |state| {
                state
                    .current_generation()
                    .is_some_and(|g| now_ms() - g.time > GENERATION_LIFETIME_MS)
            };
            if !address.is_bot() && old(&state) {
                let identity = self.inner.identity.reading().clone();
                self.start_generation(identity.as_ref(), |_| async { Ok(vec![]) }, &[], Some(old))
                    .await?;
            }
            return Ok(vec![]);
        }
        self.rotate_root_secret(&stale).await?;
        Ok(stale)
    }

    /// Checks that nobody else uses this session's key, and that every session is shown the same account log and the
    /// same sync collections.
    fn check_heartbeats(
        &self,
        state: &AccountState,
        heartbeats: &HashMap<TypedKey, Heartbeat>,
        published: Option<&TypedKey>,
    ) -> Result<()> {
        if let Some(kex) = published
            && !self
                .inner
                .box_keys
                .locked()
                .keys
                .iter()
                .any(|k| k.public_key() == kex)
        {
            return Err(Error::verification(
                VerificationReason::SessionCopied,
                "this session published a key this device never made, so a copy of its session file is in use elsewhere",
            ));
        }
        for heartbeat in heartbeats.values() {
            if heartbeat.log_seq > state.seq()
                || (heartbeat.log_seq >= 0
                    && !state.extends_head(heartbeat.log_seq, &heartbeat.log_hash))
            {
                return Err(Error::verification(
                    VerificationReason::LogForked,
                    format!(
                        "session {} saw an account log this session is not shown",
                        heartbeat.signing_key
                    ),
                ));
            }
        }
        self.check_seen_heads(heartbeats.values())
    }

    /// Writes this session's heartbeat, when the last one is old or says something else.
    async fn beat(
        &self,
        address: &PeerAddress,
        own: &SigningKeyPair,
        state: &AccountState,
        last: Option<&Heartbeat>,
        published: Option<&TypedKey>,
        now: i64,
    ) -> Result<()> {
        let heads = self.sync().verified_heads();
        let same_heads = |theirs: &[CollectionHead]| {
            let mut a = theirs.to_vec();
            let mut b = heads.clone();
            a.sort_by(|x, y| x.collection.cmp(&y.collection));
            b.sort_by(|x, y| x.collection.cmp(&y.collection));
            a == b
        };
        let keeper = self.files().is_keeper();
        let current = last.is_some_and(|h| {
            now - h.last_active <= DAY_MS
                && h.log_seq >= state.seq()
                && h.keeper == keeper
                && (now - h.last_active <= 3_600_000 || same_heads(&h.sync))
        });
        if current {
            return Ok(());
        }
        let pending = self.inner.box_keys.locked().publish();
        let heartbeat = Heartbeat::create(
            address,
            own,
            &self.inner.client_name,
            &state.head(),
            heads.clone(),
            pending.as_ref().or(published),
            keeper,
        );
        let encoded = encode_typed(Encoding::Msgpack, &heartbeat)?;
        self.sync()
            .put(SESSIONS, &own.public_key().to_string(), encoded)
            .await
    }
}

/// The other sessions of a generation without a sign of life for the lifetime.
fn stale_sessions(
    state: &AccountState,
    current: &Generation,
    heartbeats: &HashMap<TypedKey, Heartbeat>,
    own: &TypedKey,
    now: i64,
    lifetime: i64,
) -> Vec<TypedKey> {
    current
        .members
        .iter()
        .filter(|m| *m != own)
        .filter_map(|m| {
            state
                .session(m)
                .filter(|s| s.is_active())
                .map(|s| (m, s.added))
        })
        .filter(|(m, added)| now - heartbeats.get(*m).map_or(*added, |h| h.last_active) > lifetime)
        .map(|(m, _)| m.clone())
        .collect()
}
