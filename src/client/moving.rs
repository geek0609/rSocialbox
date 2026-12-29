//! Moving home: an account takes its log, sessions and sync store to another server under a new address, and the
//! recovery key takes it back from a thief.

use super::contacts::{
    BLOCK_SALT, ISSUED, LINKS, PIN_BLOCKS, PIN_REVOCATIONS, REACH_KEY, RELATIONSHIPS,
};
use super::inbox::{MailDraft, to_map};
use super::sync::Replica;
use crate::SocialboxClient;
use crate::client::{ChallengeHandler, SessionIdentity};
use crate::crypto::sync::{self as key_sync, KeyRing};
use crate::crypto::{SigningKeyPair, TypedKey, random32, totp};
use crate::encoding::{Encoding, decode_typed};
use crate::error::{Error, Result, StandardError, VerificationReason};
use crate::files::IdentityFile;
use crate::locks::Lock;
use crate::objects::{
    AccountLogEntry, AccountLogEntryType, AccountLogPage, AccountState, Fork, InboxMessageType,
    PeerAddress, RelationshipHead, SessionFlag, SessionStatus, Signed,
};
use crate::protocol::{constant, now_ms};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

const SEED_LENGTH: usize = 32;
const LIST_BATCH: usize = 128;

/// The code a user writes down to get an account back: the seed of its recovery key as 13 groups of 4 letters.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryCode([u8; SEED_LENGTH]);

impl std::fmt::Debug for RecoveryCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryCode(..)")
    }
}

impl RecoveryCode {
    /// How many groups a code has.
    pub const GROUPS: usize = 13;

    /// A fresh code.
    #[must_use]
    pub fn generate() -> Self {
        Self(random32())
    }

    /// Reads a typed code; spaces, line breaks, dashes and case do not matter.
    ///
    /// # Errors
    ///
    /// Fails when it is not 52 base32 characters.
    pub fn parse(code: &str) -> Result<Self> {
        totp::base32_decode(&plain(code))
            .ok()
            .and_then(|seed| <[u8; SEED_LENGTH]>::try_from(seed).ok())
            .map(Self)
            .ok_or_else(|| {
                Error::protocol(
                    StandardError::RpcInvalidArguments,
                    "a recovery code is 52 base32 characters",
                )
            })
    }

    /// The recovery key pair.
    #[must_use]
    pub fn key_pair(&self) -> SigningKeyPair {
        SigningKeyPair::from_seed(&self.0)
    }

    /// The key the account's log names, for [`Builder::recovery_key`](super::Builder::recovery_key).
    #[must_use]
    pub fn public_key(&self) -> TypedKey {
        self.key_pair().public_key().clone()
    }

    /// Whether `typed` is the group at `index`, for asking the user to prove the code was written down.
    #[must_use]
    pub fn is_group(&self, index: usize, typed: &str) -> bool {
        self.to_string().split(' ').nth(index) == Some(&plain(typed))
    }
}

impl std::fmt::Display for RecoveryCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, c) in totp::base32_encode(&self.0)
            .trim_end_matches('=')
            .chars()
            .enumerate()
        {
            if i > 0 && i % 4 == 0 {
                f.write_str(" ")?;
            }
            write!(f, "{c}")?;
        }
        Ok(())
    }
}

fn plain(typed: &str) -> String {
    typed
        .replace(|c: char| c.is_whitespace() || c == '-', "")
        .to_uppercase()
}

/// The content of an `account.moved` mail.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Moved {
    /// The account's whole log, the move last.
    pub log: Vec<AccountLogEntry>,
}

/// What a recovery leaves: the new account key and a client signed in with it.
#[derive(Debug, Clone)]
pub struct Recovered {
    /// The identity file that replaces the old one.
    pub identity: IdentityFile,
    /// The signed in client.
    pub client: SocialboxClient,
}

/// What a recovery code can do for the account, to show before it is used.
#[derive(Debug, Clone)]
pub struct RecoveryPlan {
    /// The account as its newest log says.
    pub state: AccountState,
    /// The changes the code can still undo (see [`Moving::undoable`]).
    pub undoable: Vec<AccountLogEntry>,
    /// The `seq` of the change that replaced this code, which has to be undone; `None` while the code is the current one.
    pub replaced_at: Option<i64>,
}

/// Moving an account to another server and getting it back with the recovery key.
#[derive(Debug, Clone, Copy)]
pub struct Moving<'a> {
    pub(crate) client: &'a SocialboxClient,
}

/// What a recovery starts from: the log up to where the recovery key takes over, and its first entry.
struct Branch {
    replaced: PeerAddress,
    log: Vec<AccountLogEntry>,
    state: AccountState,
    identity: IdentityFile,
    rotate: AccountLogEntry,
    recovery: SigningKeyPair,
}

fn foreign_code() -> Error {
    Error::protocol(
        StandardError::Forbidden,
        "the code is not this account's recovery key",
    )
}

/// The `seq` of the undoable change that replaced a recovery key.
fn replaced_code(
    log: &[AccountLogEntry],
    undoable: &[AccountLogEntry],
    key: &TypedKey,
) -> Result<Option<i64>> {
    for entry in undoable {
        let before = usize::try_from(entry.seq).ok().and_then(|s| log.get(..s));
        if entry.kind == AccountLogEntryType::RecoveryKeySet
            && let Some(before) = before
            && replay(before)?.recovery_key() == Some(key)
        {
            return Ok(Some(entry.seq));
        }
    }
    Ok(None)
}

fn excluded() -> Error {
    Error::verification(
        VerificationReason::SessionExcluded,
        "this device lacks the account's newest root secret; use another device of the account",
    )
}

impl Moving<'_> {
    /// Replaces the recovery key with the account key and returns the new code. The old code can undo it for a while
    /// (see [`undoable`](Self::undoable)).
    ///
    /// # Errors
    ///
    /// Fails when the server refuses the entry.
    pub async fn set_recovery_key(&self, identity: &IdentityFile) -> Result<RecoveryCode> {
        let code = RecoveryCode::generate();
        self.change_recovery_key(&identity.account_key, &code)
            .await?;
        Ok(code)
    }

    /// Replaces the recovery key with the old code, which leaves nothing to undo, and returns the new code.
    ///
    /// # Errors
    ///
    /// Fails when the old code is malformed or not the account's.
    pub async fn replace_recovery_key(&self, old: &str) -> Result<RecoveryCode> {
        let old = RecoveryCode::parse(old)?;
        let code = RecoveryCode::generate();
        self.change_recovery_key(&old.key_pair(), &code).await?;
        Ok(code)
    }

    /// Replaces the recovery key with that of a code the user already wrote down, signed by the account key or by the
    /// old code's key pair.
    ///
    /// # Errors
    ///
    /// Fails when the signer is neither, or the server refuses the entry.
    pub async fn change_recovery_key(
        &self,
        signer: &SigningKeyPair,
        code: &RecoveryCode,
    ) -> Result<()> {
        let state = self.client.resolve_own_state().await?;
        let entry = AccountLogEntry::create(
            Some(&state),
            state.address(),
            AccountLogEntryType::RecoveryKeySet,
            code.public_key(),
            None,
            vec![],
            None,
            None,
            signer,
        );
        self.client.append_account_log(&[entry], &[], None).await?;
        Ok(())
    }

    /// Moves the account to another address with its account key. Contacts are told, and this device's copy of the
    /// synced data, blocks and passes goes along.
    ///
    /// # Errors
    ///
    /// Fails when the device lacks the log or the secrets, or the new server refuses the account.
    pub async fn move_to(
        &self,
        identity: &IdentityFile,
        address: PeerAddress,
        handler: Arc<dyn ChallengeHandler>,
    ) -> Result<SocialboxClient> {
        let mut log = self.newest_log().await?;
        let state = replay(&log)?;
        let secrets = self.require_secrets(&state).await?;
        let known = log.len();
        let state = self.add_session(&mut log, state, &identity.account_key)?;
        log.push(AccountLogEntry::moved(
            &state,
            &address,
            &identity.account_key,
        ));
        let signed = log[known..].to_vec();
        self.arrive(
            identity.moved_to(address),
            log,
            secrets,
            &[],
            handler,
            &signed,
        )
        .await
    }

    /// Takes the account back with its recovery code and moves it to another address. Entries from `override_from` on
    /// (see [`undoable`](Self::undoable)) are replaced, and the sessions in `revoke` count as taken.
    ///
    /// # Errors
    ///
    /// Fails when the code is not the account's, the device lacks the log or the secrets, or the new server refuses.
    pub async fn recover(
        &self,
        code: &str,
        identity: &IdentityFile,
        address: PeerAddress,
        override_from: Option<usize>,
        revoke: &[TypedKey],
        handler: Arc<dyn ChallengeHandler>,
    ) -> Result<Recovered> {
        let branch = self.branch(code, identity, override_from).await?;
        let secrets = self.require_secrets(&branch.state).await?;
        let mut log = branch.log;
        let state = branch.state.with(std::slice::from_ref(&branch.rotate))?;
        log.push(branch.rotate);
        let state = self.add_session(&mut log, state, &branch.identity.account_key)?;
        log.push(AccountLogEntry::moved(&state, &address, &branch.recovery));
        let identity = branch.identity.moved_to(address);
        let client = self
            .arrive(identity.clone(), log, secrets, revoke, handler, &[])
            .await?;
        Ok(Recovered { identity, client })
    }

    /// Takes the account back with its recovery code where it is. A password the code's holder does not know is
    /// removed.
    ///
    /// # Errors
    ///
    /// Fails when the code is not the account's, the device lacks the log or the secrets, or the server refuses.
    pub async fn recover_here(
        &self,
        code: &str,
        identity: &IdentityFile,
        override_from: Option<usize>,
        revoke: &[TypedKey],
        handler: Option<&dyn ChallengeHandler>,
    ) -> Result<Recovered> {
        let session = self.require_session()?;
        let branch = self.branch(code, identity, override_from).await?;
        let state = &branch.state;
        let address = state.address().clone();
        let mut secrets = self.secrets(state).await?;
        while secrets.last().is_some_and(Vec::is_empty) {
            secrets.pop();
        }
        let generations = state.generations().len();
        if secrets.is_empty() && generations > 0 {
            return Err(excluded());
        }
        let box_keys = match self.client.published_box_keys(true).await {
            Ok(keys) => keys,
            Err(_) => self.client.published_box_keys(false).await?,
        };
        let options = key_sync::GenerationOptions {
            chain_from: if secrets.len() < generations {
                secrets.len() as i64
            } else {
                0
            },
            box_keys,
            ..Default::default()
        };
        let draft = key_sync::draft_generation_with(
            &address,
            state,
            vec![branch.rotate.clone()],
            revoke,
            secrets.last().map(Vec::as_slice),
            &options,
            &branch.identity.account_key,
        )?;
        let anonymous = self.anonymous(address.domain()).await?;
        let appended = anonymous
            .append_account_log_of(
                &address,
                &draft.entries,
                &draft.boxes,
                draft.link.as_ref(),
                &[],
            )
            .await;
        anonymous.close();
        appended?;
        let recovered = SocialboxClient::builder()
            .resolver(self.client.resolver().clone())
            .identity(branch.identity.clone())
            .session(SessionIdentity {
                address: address.clone(),
                ..session
            })
            .keeping(self.held_keys(state, secrets), self.client.held_box_keys())
            .connect();
        let recovered = Box::pin(recovered).await?;
        let signed_in = async {
            let state = recovered.get_session_state().await?;
            if state.flags.contains(&SessionFlag::VerPassword) {
                recovered.delete_password_with(&branch.recovery).await?;
            }
            match handler {
                Some(handler) => recovered.complete_challenges(handler).await.map(|_| ()),
                None => recovered.log_session_if_only_challenge().await,
            }
        }
        .await;
        if let Err(e) = signed_in {
            recovered.close();
            return Err(e);
        }
        recovered.require_key_ring().await?;
        match recovered.sync().pull().await {
            // records of the generations the branch replaced do not open any more
            Err(Error::Verification {
                reason: VerificationReason::Integrity,
                ..
            }) => {
                recovered
                    .sync()
                    .repair(self.replica().await.as_ref())
                    .await?
            }
            other => other?,
        }
        recovered.sync().reseal().await?;
        revoke_all(&recovered, &branch.identity, revoke).await?;
        if branch.replaced != address {
            recovered.resolve_own_state().await?;
            announce(&recovered, recovered.own_log()).await;
        }
        Ok(Recovered {
            identity: branch.identity,
            client: recovered,
        })
    }

    /// The changes of the recovery key and the address made without the recovery key that it can still undo. Pass the
    /// `seq` of the first one to undo as `override_from`.
    ///
    /// # Errors
    ///
    /// Fails when the device holds no log or the server shows another one.
    pub async fn undoable(&self) -> Result<Vec<AccountLogEntry>> {
        let held = self.require_log()?;
        let shown = self.shown_log(&held).await?;
        let state = replay(&shown)?;
        let last = held.last().map_or(-1, |e| e.seq);
        let since = now_ms() - constant::OVERRIDE_WINDOW_MS;
        let set = |e: &&AccountLogEntry| e.kind == AccountLogEntryType::RecoveryKeySet;
        let Some(first) = shown.iter().find(set).map(|e| e.seq) else {
            return Ok(vec![]);
        };
        Ok(shown
            .iter()
            .filter(|e| {
                e.seq > first
                    && (set(e) || e.kind == AccountLogEntryType::Move)
                    && !state.marks()[e.seq as usize].recovery()
                    && (e.seq > last || e.time > since)
            })
            .cloned()
            .collect())
    }

    /// Checks a code and says what recovering with it involves. Changes nothing.
    ///
    /// # Errors
    ///
    /// Fails when the code is malformed or not the account's, or the device holds no log.
    pub async fn plan_recovery(&self, code: &str) -> Result<RecoveryPlan> {
        let key = RecoveryCode::parse(code)?.public_key();
        let log = self.newest_log().await?;
        let state = replay(&log)?;
        let undoable = self.undoable().await?;
        let replaced_at = if state.recovery_key() == Some(&key) {
            None
        } else {
            Some(replaced_code(&log, &undoable, &key)?.ok_or_else(foreign_code)?)
        };
        Ok(RecoveryPlan {
            state,
            undoable,
            replaced_at,
        })
    }

    async fn branch(
        &self,
        code: &str,
        identity: &IdentityFile,
        override_from: Option<usize>,
    ) -> Result<Branch> {
        let recovery = RecoveryCode::parse(code)?.key_pair();
        let newest = self.newest_log().await?;
        let keep = override_from.unwrap_or(newest.len()).min(newest.len());
        if keep == 0 {
            return Err(Error::protocol(
                StandardError::RpcInvalidArguments,
                "a recovery replaces entries after the genesis",
            ));
        }
        let log = newest[..keep].to_vec();
        let state = replay(&log)?;
        if state.recovery_key() != Some(recovery.public_key()) {
            return Err(foreign_code());
        }
        let next = IdentityFile {
            address: state.address().clone(),
            account_key: SigningKeyPair::generate(),
            created: identity.created,
            rotated: now_ms(),
            crypto: None,
            host_keys: vec![],
            log_head: None,
            origin: Some(state.origin().clone()),
        };
        let rotate = AccountLogEntry::create(
            Some(&state),
            state.address(),
            AccountLogEntryType::AccountKeyRotate,
            next.account_key.public_key().clone(),
            Some(next.account_kex_key().public_key().clone()),
            vec![],
            None,
            None,
            &recovery,
        );
        Ok(Branch {
            replaced: replay(&newest)?.address().clone(),
            log,
            state,
            identity: next,
            rotate,
            recovery,
        })
    }

    /// The root secrets this device holds of a log's generations, checked against it.
    async fn secrets(&self, state: &AccountState) -> Result<Vec<Vec<u8>>> {
        let ring = match self.client.require_key_ring().await {
            Ok(ring) => ring,
            Err(_) => self.client.inner.key_ring.locked().clone(),
        };
        let mut secrets = ring.secrets().to_vec();
        secrets.truncate(state.generations().len());
        key_sync::verify_secrets(state, &secrets)?;
        Ok(secrets)
    }

    async fn require_secrets(&self, state: &AccountState) -> Result<Vec<Vec<u8>>> {
        let secrets = self.secrets(state).await?;
        if secrets.len() < state.generations().len() {
            return Err(excluded());
        }
        Ok(secrets)
    }

    fn held_keys(&self, state: &AccountState, secrets: Vec<Vec<u8>>) -> KeyRing {
        let newest = secrets.len().min(state.generations().len()) as i64;
        let mut vaults = self.client.inner.key_ring.locked().vaults().clone();
        vaults.retain(|generation, _| *generation <= newest);
        KeyRing::new(Some(state.origin().clone()), secrets, vaults, vec![])
    }

    fn require_session(&self) -> Result<SessionIdentity> {
        self.client.session_identity().ok_or_else(|| {
            Error::protocol(
                StandardError::Unauthorized,
                "moving needs a signed in session of the account",
            )
        })
    }

    /// Adds this session to a log that does not list it.
    fn add_session(
        &self,
        log: &mut Vec<AccountLogEntry>,
        state: AccountState,
        account_key: &SigningKeyPair,
    ) -> Result<AccountState> {
        let session = self.require_session()?;
        let key = session.signing_key.public_key();
        if state.session_status(key) != SessionStatus::NotFound {
            return Ok(state);
        }
        let add = AccountLogEntry::create(
            Some(&state),
            state.address(),
            AccountLogEntryType::SessionAdd,
            key.clone(),
            Some(session.kex_key.public_key().clone()),
            vec![],
            None,
            None,
            account_key,
        );
        log.push(add);
        state.with(&log[log.len() - 1..])
    }

    /// Signs in at the new address with the whole log, then brings everything the account keeps on a server.
    async fn arrive(
        &self,
        identity: IdentityFile,
        log: Vec<AccountLogEntry>,
        secrets: Vec<Vec<u8>>,
        revoke: &[TypedKey],
        handler: Arc<dyn ChallengeHandler>,
        signed: &[AccountLogEntry],
    ) -> Result<SocialboxClient> {
        let session = self.require_session()?;
        let replica = self.replica().await;
        let ring = self.held_keys(&replay(&log)?, secrets.clone());
        let mut receipts = self.client.own_receipts();
        receipts.retain(|r| {
            let entry = usize::try_from(r.seq).ok().and_then(|i| log.get(i));
            entry.is_some_and(|e| e.hash() == r.hash.as_slice())
        });
        let page = AccountLogPage {
            entries: log.clone(),
            receipts,
        };
        let moved = SocialboxClient::builder()
            .resolver(self.client.resolver().clone())
            .identity(identity.clone())
            .session(SessionIdentity {
                address: identity.address.clone(),
                ..session
            })
            .importing(page, secrets, BTreeMap::new())
            .keeping(ring, self.client.held_box_keys())
            .challenge_handler(handler)
            .connect();
        let moved = Box::pin(moved).await?;
        if !signed.is_empty() {
            // told only now, so a refusal by the new server leaves the account where it was; when the old server is gone
            // the move stands on the log alone
            let _ = self.client.append_account_log(signed, &[], None).await;
        }
        if let Some(replica) = replica.filter(|r| !r.collections.is_empty()) {
            let brought = self.bring_lists(&moved, replica).await?;
            moved.sync().repair(Some(&brought)).await?;
            let reach_key = brought
                .collections
                .get(RELATIONSHIPS)
                .and_then(|r| r.get(REACH_KEY));
            if let Some(key) = reach_key {
                moved.set_reach_key(Some(key)).await?;
            }
            moved.contacts().restore_blocks().await?;
        }
        revoke_all(&moved, &identity, revoke).await?;
        // the new server holds no key boxes of the history, so a generation gives it some
        moved.rotate_root_secret(&[]).await?;
        announce(&moved, log).await;
        Ok(moved)
    }

    /// Brings the block and revocation lists as they are. A list this device holds only in part starts over, and with
    /// the revocations everything that rests on them.
    async fn bring_lists(&self, moved: &SocialboxClient, mut replica: Replica) -> Result<Replica> {
        let mut relationships = replica
            .collections
            .remove(RELATIONSHIPS)
            .unwrap_or_default();
        let kept_salt = relationships.get(BLOCK_SALT).cloned();
        let passes = |result: Result<()>| match result {
            Err(e) if e.is_transport_failure() => Err(e),
            Err(_) => Ok(false),
            Ok(()) => Ok(true),
        };
        if let Some(salt) = &kept_salt {
            passes(moved.contacts().import_relationships(&[], Some(salt)).await)?;
        }
        for block_list in [true, false] {
            let pin_name = if block_list {
                PIN_BLOCKS
            } else {
                PIN_REVOCATIONS
            };
            let Some(pinned) = relationships.get(pin_name) else {
                continue;
            };
            let pin: RelationshipHead = decode_typed(Encoding::Msgpack, pinned)?;
            let entries = self.client.contacts().kept_entries(block_list);
            let salt = kept_salt.as_ref().filter(|_| block_list).map(|s| &**s);
            let at_pin = usize::try_from(pin.seq).ok().and_then(|i| entries.get(i));
            let mut whole = at_pin.is_some_and(|e| e.hash() == pin.hash.as_slice())
                && (!block_list || salt.is_some());
            for batch in entries.chunks(LIST_BATCH) {
                if !whole {
                    break;
                }
                let imported = moved.contacts().import_relationships(batch, salt).await;
                whole = passes(imported)?;
            }
            if !whole {
                relationships.remove(pin_name);
                if !block_list {
                    relationships.remove(REACH_KEY);
                    replica.collections.remove(ISSUED);
                    replica.collections.remove(LINKS);
                }
            }
        }
        replica
            .collections
            .insert(RELATIONSHIPS.to_owned(), relationships);
        Ok(replica)
    }

    async fn replica(&self) -> Option<Replica> {
        let replica = self.client.sync().replica().await;
        if replica.collections.is_empty() {
            self.client.sync().load_replica()
        } else {
            Some(replica)
        }
    }

    /// The newest log this device can get: the server's when it answers and fits, else the one held.
    async fn newest_log(&self) -> Result<Vec<AccountLogEntry>> {
        let held = self.client.own_log();
        self.client.invalidate_own_state();
        let Err(e) = self.client.fetch_own_state().await else {
            return self.require_log();
        };
        if held.is_empty() {
            return Err(e);
        }
        Ok(self.shown_log(&held).await.unwrap_or(held))
    }

    /// The log the account's server shows a stranger who knows it, for a device whose session was thrown out.
    async fn shown_log(&self, held: &[AccountLogEntry]) -> Result<Vec<AccountLogEntry>> {
        let known = replay(held)?;
        let anonymous = self.anonymous(known.address().domain()).await?;
        let mut state = AccountState::empty(held[0].address.clone());
        let mut shown = Vec::new();
        let read = async {
            loop {
                let page = anonymous
                    .log_page(known.address(), state.seq(), None, Some(known.head()), None)
                    .await?;
                if page.entries.is_empty() {
                    return Ok::<(), Error>(());
                }
                state.apply_all(&page.entries)?;
                shown.extend(page.entries);
            }
        }
        .await;
        anonymous.close();
        read?;
        if state.resolve_against(&known) == Fork::Equivocation {
            return Err(Error::verification(
                VerificationReason::LogForked,
                "the server shows another log than this device knows",
            ));
        }
        Ok(shown)
    }

    async fn anonymous(&self, domain: &str) -> Result<SocialboxClient> {
        let resolver = self.client.resolver().clone();
        let builder = SocialboxClient::builder().resolver(resolver).server(domain);
        Box::pin(builder.connect()).await
    }

    fn require_log(&self) -> Result<Vec<AccountLogEntry>> {
        let log = self.client.own_log();
        if log.is_empty() {
            return Err(Error::protocol(
                StandardError::NotFound,
                "this device holds no copy of the account's log; open the local history first",
            ));
        }
        Ok(log)
    }
}

async fn revoke_all(
    client: &SocialboxClient,
    identity: &IdentityFile,
    revoke: &[TypedKey],
) -> Result<()> {
    for key in revoke {
        let state = client.resolve_own_state().await?;
        if state.session_status(key) == SessionStatus::Active {
            client.revoke_session(identity, key, true).await?;
        }
    }
    Ok(())
}

async fn announce(moved: &SocialboxClient, log: Vec<AccountLogEntry>) {
    let Ok(contacts) = moved.contacts().list().await else {
        return;
    };
    let Ok(content) = to_map(&Moved { log }) else {
        return;
    };
    let to: Vec<PeerAddress> = contacts.into_iter().map(|c| c.address).collect();
    for chunk in to.chunks(64) {
        // a contact whose server is gone learns of the move when it next hears from this account
        let _ = moved
            .inbox()
            .send(&MailDraft::of(
                InboxMessageType::AccountMoved,
                chunk.to_vec(),
                content.clone(),
            ))
            .await;
    }
}

fn replay(log: &[AccountLogEntry]) -> Result<AccountState> {
    let first = log
        .first()
        .ok_or_else(|| Error::invalid("an empty account log"))?;
    AccountState::replay(first.address.clone(), log)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_code_round_trips() {
        let code = RecoveryCode(std::array::from_fn(|i| (i * 7) as u8));
        let text = code.to_string();
        let groups: Vec<&str> = text.split(' ').collect();
        assert_eq!(groups.len(), RecoveryCode::GROUPS);
        assert_eq!(RecoveryCode::parse(&text.to_lowercase()).unwrap(), code);
        assert_eq!(RecoveryCode::parse(&text.replace(' ', "-")).unwrap(), code);
        assert!(code.is_group(3, &groups[3].to_lowercase()));
        assert!(!code.is_group(3, groups[4]));
        assert!(!code.is_group(13, ""));
        assert!(RecoveryCode::parse("ABCD EFGH").is_err());
    }

    #[test]
    fn the_change_that_replaced_a_code_is_found() {
        let address = PeerAddress::parse("alice@example.com").unwrap();
        let account = SigningKeyPair::generate();
        let kex = crate::crypto::KexKeyPair::generate();
        let genesis = AccountLogEntry::genesis(&address, &account, kex.public_key().clone());
        let mut log = vec![genesis];
        let (own, foreign) = (SigningKeyPair::generate(), SigningKeyPair::generate());
        for code in [&own, &foreign] {
            let state = replay(&log).unwrap();
            log.push(AccountLogEntry::create(
                Some(&state),
                &address,
                AccountLogEntryType::RecoveryKeySet,
                code.public_key().clone(),
                None,
                vec![],
                None,
                None,
                &account,
            ));
        }
        let undoable = &log[2..];
        let found = |key: &SigningKeyPair| replaced_code(&log, undoable, key.public_key()).unwrap();
        assert_eq!(found(&own), Some(2));
        assert_eq!(found(&foreign), None);
    }
}
