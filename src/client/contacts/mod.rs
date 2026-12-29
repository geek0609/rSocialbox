//! Contacts, blocks, trust grants and the verified relationship lists.

mod cache;
mod cards;
mod groups;
mod relationships;
mod requests;
mod resolve;
mod trust;

pub use cache::*;
pub use groups::ContactGroup;

use crate::SocialboxClient;
use crate::encoding::{Encoding, decode_typed, encode_typed};
use crate::error::{Error, Result, VerificationReason};
use crate::locks::Lock;
use crate::objects::{
    AccountState, BlockedPeer, Contact, ContactTrust, GrantCheck, GrantStatus, PeerAddress,
    ReachPass, ReachSettings, Relationship, RelationshipEntryType, RelationshipTier, Signed,
    TrustScope,
};
use crate::protocol::{constant, now_ms};
use crate::verify::RelationshipLog;
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;

/// The sync collection of contacts.
pub const COLLECTION: &str = "core.contacts";
/// The sync collection of blocked accounts.
pub const BLOCKS: &str = "core.blocks";
/// The sync collection of grants other accounts issued to this one.
pub const GRANTS: &str = "core.grants";
/// The sync collection of grants this account issued.
pub const ISSUED: &str = "core.issued";
/// Link passes this account was given, by the address they reach.
pub const PASSES: &str = "core.passes";
/// How often a peer that keeps leaking its contact pass is handed a new one.
const PASS_REISSUE_INTERVAL_MS: i64 = 24 * 60 * 60 * 1000;
/// The contact links this account made, by pass id.
pub const LINKS: &str = "core.links";
/// Pinned relationship list heads.
pub const RELATIONSHIPS: &str = "core.relationships";
/// The record of the relationships that keeps the block list's salt, for a move to another server.
pub const BLOCK_SALT: &str = "block_salt";
/// The record of the relationships that keeps the key passes are made with.
pub const REACH_KEY: &str = "reach_key";
/// Passes made for private spaces, by space address.
pub const SPACE_PASSES: &str = "core.space_passes";
/// Contact groups, by id.
pub const GROUPS: &str = "core.contact_groups";
/// Pin name of the block list.
pub const PIN_BLOCKS: &str = "blocks";
/// Pin name of the revocation list.
pub const PIN_REVOCATIONS: &str = "revocations";
/// The MIME type of contact files.
pub const CONTACT_MIME: &str = "socialbox/contact";
/// How often the relationship lists are rechecked.
pub const CHECK_INTERVAL_MS: i64 = 600_000;
const STATE_TTL_MS: i64 = 60_000;
const UNREACHABLE_RETRY_MS: i64 = 30_000;
const MAX_LENT: usize = 10_000;
const SIGNERS_TTL_MS: i64 = 5_000;
const MAX_CACHED_SIGNERS: usize = 1_024;
const CACHE_SIZE: usize = 25_000;

#[derive(Debug, Default)]
struct Lists {
    block_log: Option<RelationshipLog>,
    revocation_log: Option<RelationshipLog>,
    block_salt: Option<Vec<u8>>,
}

#[derive(Debug, Default)]
struct Tips {
    logs: [Option<RelationshipLog>; 2],
    checked: [i64; 2],
}

/// State of the contacts methods.
#[derive(Debug)]
pub(crate) struct ContactsState {
    peers: PeerCache,
    signers: Mutex<HashMap<PeerAddress, (AccountState, i64)>>,
    lists: tokio::sync::Mutex<Lists>,
    tips: Mutex<Tips>,
    problem: Mutex<Option<String>>,
    checking: AtomicBool,
    /// Held while a list is copied into the local history.
    keeping: tokio::sync::Mutex<()>,
    /// Passes others in a thread or space handed on, used only to look an account up.
    lent: Mutex<HashMap<PeerAddress, ReachPass>>,
    /// Domains that did not answer, with when to ask again.
    unreachable: Mutex<HashMap<String, i64>>,
    pub(crate) reach: Mutex<Option<ReachSettings>>,
}

impl Default for ContactsState {
    fn default() -> Self {
        Self {
            peers: PeerCache::new(CACHE_SIZE, STATE_TTL_MS),
            signers: Mutex::default(),
            lists: tokio::sync::Mutex::default(),
            tips: Mutex::default(),
            problem: Mutex::default(),
            checking: AtomicBool::new(false),
            keeping: tokio::sync::Mutex::default(),
            lent: Mutex::default(),
            unreachable: Mutex::default(),
            reach: Mutex::default(),
        }
    }
}

fn msgpack<T: serde::Serialize>(value: &T) -> Result<Vec<u8>> {
    encode_typed(Encoding::Msgpack, value)
}

fn unpack<T: serde::de::DeserializeOwned>(value: &[u8]) -> Result<T> {
    decode_typed(Encoding::Msgpack, value)
}

/// The addresses an account held before its current one.
fn held(state: &AccountState) -> Vec<PeerAddress> {
    state
        .addresses()
        .iter()
        .map(|(a, _)| a.clone())
        .filter(|a| a != state.address())
        .collect()
}

/// The contacts methods of a client.
#[derive(Debug, Clone, Copy)]
pub struct Contacts<'a> {
    pub(crate) client: &'a SocialboxClient,
}

impl<'a> Contacts<'a> {
    fn state(&self) -> &'a ContactsState {
        &self.client.inner.contacts
    }

    /// A contact.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn get(&self, address: &PeerAddress) -> Result<Option<Contact>> {
        if self.client.address().is_none_or(PeerAddress::is_host) {
            return Ok(None);
        }
        self.client
            .sync()
            .get(COLLECTION, &address.to_string())
            .await?
            .map(|v| unpack(&v))
            .transpose()
    }

    /// Every contact.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn list(&self) -> Result<Vec<Contact>> {
        self.client
            .sync()
            .get_all(COLLECTION)
            .await?
            .values()
            .map(|v| unpack(v))
            .collect()
    }

    /// Writes a contact.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written.
    pub async fn put(&self, contact: &Contact) -> Result<()> {
        self.client
            .sync()
            .put(COLLECTION, &contact.address.to_string(), msgpack(contact)?)
            .await
    }

    /// Deletes a contact.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written.
    pub async fn delete(&self, address: &PeerAddress) -> Result<bool> {
        self.state().peers.forget(address);
        self.client
            .sync()
            .delete(COLLECTION, &address.to_string())
            .await
    }

    /// Blocks an account: a signed block list entry, then the `core.blocks` record; a contact turns blocked.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or as the sync store
    /// does.
    pub async fn block(&self, address: &PeerAddress) -> Result<()> {
        if Some(address) == self.client.address() || address.is_host() {
            return Err(Error::invalid("only other accounts can be blocked"));
        }
        {
            let mut lists = self.state().lists.lock().await;
            self.append_block(&mut lists, address, RelationshipEntryType::Block)
                .await?;
            // written after the list holds the tag, so a device that sees the record always finds the tag
            let tag =
                RelationshipLog::tag(lists.block_salt.as_deref().unwrap_or_default(), address);
            let record = BlockedPeer {
                address: address.clone(),
                tag: crate::encoding::Bytes(tag.to_vec()),
                blocked: now_ms(),
            };
            self.client
                .sync()
                .put(BLOCKS, &address.to_string(), msgpack(&record)?)
                .await?;
        }
        if self.get(address).await?.is_some() {
            self.set_trust(address, ContactTrust::Blocked).await?;
        } else {
            self.revoke(address).await?;
        }
        Ok(())
    }

    /// Lifts a block.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or as the sync store
    /// does.
    pub async fn unblock(&self, address: &PeerAddress) -> Result<()> {
        {
            let mut lists = self.state().lists.lock().await;
            // deleted before the list lifts the tag, so a record never outlives its block
            self.client
                .sync()
                .delete(BLOCKS, &address.to_string())
                .await?;
            self.append_block(&mut lists, address, RelationshipEntryType::Unblock)
                .await?;
        }
        if self
            .get(address)
            .await?
            .is_some_and(|c| c.trust == ContactTrust::Blocked)
        {
            self.set_trust(address, ContactTrust::Known).await?;
        }
        Ok(())
    }

    /// Whether an account is blocked.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn is_blocked(&self, address: &PeerAddress) -> Result<bool> {
        if self
            .client
            .sync()
            .get(BLOCKS, &address.to_string())
            .await?
            .is_some()
        {
            return Ok(true);
        }
        if self
            .get(address)
            .await?
            .is_some_and(|c| c.trust == ContactTrust::Blocked)
        {
            return Ok(true);
        }
        let lists = self.state().lists.lock().await;
        Ok(match (&lists.block_log, &lists.block_salt) {
            (Some(log), Some(salt)) => log.is_blocked(&RelationshipLog::tag(salt, address)),
            _ => false,
        })
    }

    /// Every blocked account.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn blocked(&self) -> Result<Vec<PeerAddress>> {
        let mut blocked: Vec<PeerAddress> = vec![];
        for value in self.client.sync().get_all(BLOCKS).await?.values() {
            let peer: BlockedPeer = unpack(value)?;
            if !blocked.contains(&peer.address) {
                blocked.push(peer.address);
            }
        }
        for c in self.list().await? {
            if c.trust == ContactTrust::Blocked && !blocked.contains(&c.address) {
                blocked.push(c.address);
            }
        }
        Ok(blocked)
    }

    /// Checks the grant a peer issued: locally, then with the peer's server (whose `revoked` answer must be signed).
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read. Asking the peer's server fails as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn check(&self, peer: &PeerAddress) -> Result<Option<GrantCheck>> {
        let Some(grant) = self.held(peer).await? else {
            return Ok(None);
        };
        let state = self.resolve_fresh(peer, true).await?;
        let local = grant.check(&state, now_ms(), constant::MAX_CLOCK_SKEW_MS);
        let result = if local != GrantStatus::Valid {
            GrantCheck {
                status: local,
                revocation: None,
            }
        } else {
            self.check_grant(&grant).await?
        };
        if result.status == GrantStatus::Revoked {
            let genuine = result.revocation.as_ref().is_some_and(|r| {
                r.kind == RelationshipEntryType::Revoke
                    && r.grant_uuid == Some(grant.grant_uuid)
                    && &r.address == state.origin()
                    && state.session(&r.signer).is_some_and(|s| {
                        RelationshipLog::is_within_revocation(s, r)
                            && s.added <= r.time.saturating_add(constant::MAX_CLOCK_SKEW_MS)
                    })
                    && r.verify_signature()
            });
            if !genuine {
                return Err(Error::verification(
                    VerificationReason::BadSignature,
                    format!("{} claims a revocation {peer} did not sign", peer.domain()),
                ));
            }
        }
        // only revoked answers are signed; any other refusal is the peer server's word against the local check
        if local != GrantStatus::Valid || result.status == GrantStatus::Revoked {
            self.client.sync().delete(GRANTS, &peer.to_string()).await?;
        }
        Ok(Some(result))
    }

    /// Whether a peer trusts this account now: it handed this account a grant with the `contact` scope that still holds.
    /// Every contact holds a grant to find and write to the peer, which alone is no trust.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::check`] does.
    pub async fn is_trusted_by(&self, peer: &PeerAddress) -> Result<bool> {
        self.may_act_on(peer, TrustScope::Contact).await
    }

    /// Whether a peer lets this account do what a scope says now, by a grant that still holds.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::check`] does.
    pub async fn may_act_on(&self, peer: &PeerAddress, scope: TrustScope) -> Result<bool> {
        let held = self.held(peer).await?;
        Ok(held.is_some_and(|g| g.has(scope))
            && self
                .check(peer)
                .await?
                .is_some_and(|c| c.status == GrantStatus::Valid))
    }

    /// How a peer relates to this account.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn relationship(&self, peer: &PeerAddress) -> Result<Relationship> {
        let contact = self.get(peer).await?;
        let tier = if self.is_blocked(peer).await? {
            RelationshipTier::Blocked
        } else {
            match &contact {
                None => RelationshipTier::Unknown,
                Some(c) if c.trust == ContactTrust::Trusted => RelationshipTier::Trusted,
                Some(_) => RelationshipTier::Known,
            }
        };
        Ok(Relationship {
            peer: peer.clone(),
            tier,
            contact,
            issued: self.issued(peer).await?,
            held: self.held(peer).await?,
        })
    }

    async fn of_trust(&self, trust: ContactTrust) -> Result<Vec<Contact>> {
        let mut out = vec![];
        for c in self.list().await? {
            if c.trust == trust && !self.is_blocked(&c.address).await? {
                out.push(c);
            }
        }
        Ok(out)
    }

    /// Known (not trusted, not blocked) contacts.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn known(&self) -> Result<Vec<Contact>> {
        self.of_trust(ContactTrust::Known).await
    }

    /// Trusted contacts.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn trusted(&self) -> Result<Vec<Contact>> {
        self.of_trust(ContactTrust::Trusted).await
    }

    /// Accounts resolved recently that are not contacts.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn recently_seen(&self) -> Result<Vec<PeerCacheEntry>> {
        let contacts = self.client.sync().get_all(COLLECTION).await?;
        Ok(self
            .state()
            .peers
            .entries()
            .into_iter()
            .filter(|e| !contacts.contains_key(&e.state.address().to_string()))
            .collect())
    }

    fn cache_signers(&self, author: &PeerAddress, state: &AccountState) {
        let mut signers = self.state().signers.locked();
        let now = now_ms();
        if signers.len() >= MAX_CACHED_SIGNERS {
            signers.retain(|_, (_, at)| now - *at < SIGNERS_TTL_MS);
        }
        signers.insert(author.clone(), (state.clone(), now));
    }
}
