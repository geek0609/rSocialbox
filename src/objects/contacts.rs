//! Contacts, trust grants and the signed relationship lists (blocks and grant revocations).

use super::{AccountPins, AccountState, PeerAddress, RelationshipHead, Signed};
use crate::crypto::{Algorithm, HASH_LENGTH, SigningKeyPair, TypedKey, uuid_v7};
use crate::encoding::{Bytes, LpWriter};
use crate::protocol::{label, now_ms};
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use uuid::Uuid;

/// How much a contact is trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum ContactTrust {
    Trusted,
    Blocked,
    /// Also any level this version does not know.
    #[serde(other)]
    Known,
}

/// A grant check's outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum GrantStatus {
    Valid,
    Revoked,
    Expired,
    Invalid,
}

/// Relationship list entry types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum RelationshipEntryType {
    Block,
    Unblock,
    Revoke,
}

impl RelationshipEntryType {
    /// Whether the entry belongs to the block list.
    #[must_use]
    pub fn is_block_list(self) -> bool {
        self != Self::Revoke
    }

    fn name(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Unblock => "unblock",
            Self::Revoke => "revoke",
        }
    }
}

/// What a trust grant allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum TrustScope {
    Contact,
    Chats,
    Reach,
}

impl TrustScope {
    /// The wire name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Contact => "contact",
            Self::Chats => "chats",
            Self::Reach => "reach",
        }
    }
}

/// A contact, pinned to its account log head.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contact {
    /// The peer.
    pub address: PeerAddress,
    /// Account key when pinned.
    pub account_key: Option<TypedKey>,
    /// The heads of the peer's log this account holds.
    pub pins: Option<AccountPins>,
    /// The trust.
    pub trust: ContactTrust,
    /// Own name for the contact.
    pub display_name: Option<String>,
    /// The user's notes, may be `None`.
    pub notes: Option<String>,
    /// When the contact was added (ms).
    pub added: i64,
    /// When it last changed, in milliseconds since the Unix epoch.
    pub updated: i64,
    /// When trust was last verified (0 if never).
    #[serde(default)]
    pub verified: i64,
    /// The account id, once its log was seen.
    pub account_id: Option<Bytes>,
    /// Every address the peer held before its current one, oldest first.
    #[serde(default)]
    pub addresses: Vec<PeerAddress>,
    /// When this account learned that another account holds the address, so this one is gone; 0 otherwise.
    #[serde(default)]
    pub replaced: i64,
    /// When the peer's server said that the account is deleted, 0 when it is not.
    #[serde(default)]
    pub gone: i64,
}

impl Contact {
    /// Whether the account the contact was made for is gone, and nothing may be sent to its address.
    #[must_use]
    pub fn is_gone(&self) -> bool {
        self.gone != 0 || self.is_replaced()
    }

    /// The newest pinned head of the peer's log.
    #[must_use]
    pub fn log_head(&self) -> Option<super::AccountLogHead> {
        self.pins.as_ref().map(AccountPins::head)
    }

    /// Whether another account holds the contact's address now.
    #[must_use]
    pub fn is_replaced(&self) -> bool {
        self.replaced != 0
    }
}

/// A blocked peer, kept in the `core.blocks` collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedPeer {
    /// The blocked account.
    pub address: PeerAddress,
    /// Its tag in the block list.
    pub tag: Bytes,
    /// When it was blocked, in milliseconds since the Unix epoch.
    pub blocked: i64,
}

/// A shareable contact card (`socialbox/contact` files).
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactCard {
    /// The account.
    pub address: PeerAddress,
    /// Its account key as the sharer verified it.
    pub account_key: TypedKey,
    /// The sharer's pinned head of its log.
    pub log_seq: i64,
    /// The head's hash.
    pub log_hash: Bytes,
    /// The name the sharer shows for it, a label only; `None` if none.
    pub display_name: Option<String>,
}

impl ContactCard {
    /// Whether the card is well formed.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        !self.address.is_host()
            && self.log_seq >= 0
            && self.log_hash.len() == HASH_LENGTH
            && super::is_optional_label(self.display_name.as_deref(), 256)
    }
}

/// One entry of a relationship list.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelationshipEntry {
    /// The account the list belongs to.
    pub address: PeerAddress,
    /// The position in the list, from 0.
    pub seq: i64,
    /// The hash of the entry before, empty for the first.
    pub prev: Bytes,
    /// What the entry does.
    #[serde(rename = "type")]
    pub kind: RelationshipEntryType,
    /// Block tag (block lists).
    pub tag: Option<Bytes>,
    /// The revoked grant, for a revocation; `None` otherwise.
    pub grant_uuid: Option<Uuid>,
    /// When it happened, in milliseconds since the Unix epoch.
    pub time: i64,
    /// The session key that signed it.
    pub signer: TypedKey,
    /// The signature over its signing bytes.
    pub signature: Bytes,
}

impl RelationshipEntry {
    /// Creates and signs the entry after `head`.
    pub fn create(
        address: &PeerAddress,
        head: Option<&RelationshipHead>,
        kind: RelationshipEntryType,
        tag: Option<Vec<u8>>,
        grant_uuid: Option<Uuid>,
        session: &SigningKeyPair,
    ) -> Self {
        let mut entry = Self {
            address: address.clone(),
            seq: head.map_or(0, |h| h.seq + 1),
            prev: Bytes(head.map_or(vec![], |h| h.hash.0.clone())),
            kind,
            tag: tag.map(Bytes),
            grant_uuid,
            time: now_ms().max(head.map_or(0, |h| h.time)),
            signer: session.public_key().clone(),
            signature: Bytes::default(),
        };
        entry.signature = Bytes(session.sign(&entry.tbs()));
        entry
    }

    /// The head this entry makes.
    #[must_use]
    pub fn head(&self) -> RelationshipHead {
        RelationshipHead {
            seq: self.seq,
            hash: Bytes(self.hash().to_vec()),
            time: self.time,
        }
    }
}

impl Signed for RelationshipEntry {
    fn tbs(&self) -> Vec<u8> {
        LpWriter::label(label::RELATIONSHIP_ENTRY)
            .str(&self.address.to_string())
            .int(self.seq)
            .lp(&self.prev)
            .str(self.kind.name())
            .lp(self.tag.as_deref().map_or(&[][..], |t| t.as_slice()))
            .uuid(self.grant_uuid.as_ref())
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
    fn is_well_formed(&self) -> bool {
        if self.address.is_host()
            || self.seq < 0
            || self.time <= 0
            || (self.seq == 0) != self.prev.is_empty()
            || (self.seq > 0 && self.prev.len() != HASH_LENGTH)
            || self.signer.algorithm() != Algorithm::MlDsa65
        {
            return false;
        }
        if self.kind.is_block_list() {
            self.tag.as_ref().is_some_and(|t| t.len() == HASH_LENGTH) && self.grant_uuid.is_none()
        } else {
            self.tag.is_none() && self.grant_uuid.is_some_and(|u| !u.is_nil())
        }
    }
}

/// A page of a relationship list.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelationshipPage {
    /// The block salt (block lists).
    pub salt: Option<Bytes>,
    /// The entries after the requested position, oldest first.
    #[serde(default)]
    pub entries: Vec<RelationshipEntry>,
    /// Whether another page follows.
    #[serde(default)]
    pub more: bool,
}

/// A signed grant of trust from one account to another.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustGrant {
    /// The grant, a UUIDv7.
    pub grant_uuid: Uuid,
    /// The account that trusts.
    pub grantor: PeerAddress,
    /// The account trusted.
    pub grantee: PeerAddress,
    /// What the grant lets the grantee do, by `TrustScope` name.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// When it was signed, in milliseconds since the Unix epoch.
    pub issued: i64,
    /// When it expires, in milliseconds since the Unix epoch; 0 if it never does.
    #[serde(default)]
    pub expires: i64,
    /// The session key that signed it.
    pub signer: TypedKey,
    /// The signature over its signing bytes.
    pub signature: Bytes,
}

/// Most scopes of a grant.
pub const MAX_GRANT_SCOPES: usize = 16;
/// Most characters of a grant's scope.
pub const MAX_GRANT_SCOPE: usize = 64;

impl TrustGrant {
    /// Creates and signs a grant.
    #[must_use]
    pub fn create(
        grantor: &PeerAddress,
        grantee: &PeerAddress,
        scopes: &[TrustScope],
        expires: i64,
        session: &SigningKeyPair,
    ) -> Self {
        let mut names: Vec<String> = Vec::new();
        for s in scopes {
            if !names.iter().any(|n| n == s.name()) {
                names.push(s.name().to_owned());
            }
        }
        let mut grant = Self {
            grant_uuid: uuid_v7(),
            grantor: grantor.clone(),
            grantee: grantee.clone(),
            scopes: names,
            issued: now_ms(),
            expires,
            signer: session.public_key().clone(),
            signature: Bytes::default(),
        };
        grant.signature = Bytes(session.sign(&grant.tbs()));
        grant
    }

    /// Whether it carries a scope.
    #[must_use]
    pub fn has(&self, scope: TrustScope) -> bool {
        self.scopes.iter().any(|s| s == scope.name())
    }

    /// Checks the grant against the grantor's account state.
    #[must_use]
    pub fn check(&self, grantor: &AccountState, now: i64, max_clock_skew: i64) -> GrantStatus {
        if !self.is_well_formed()
            || &self.grantor != grantor.address()
            || self.issued > now + max_clock_skew
        {
            return GrantStatus::Invalid;
        }
        match grantor.session(&self.signer) {
            Some(s)
                if s.is_active()
                    && s.added <= self.issued.saturating_add(max_clock_skew)
                    && self.verify_signature() => {}
            _ => return GrantStatus::Invalid,
        }
        if self.expires != 0 && self.expires <= now {
            GrantStatus::Expired
        } else {
            GrantStatus::Valid
        }
    }
}

impl Signed for TrustGrant {
    fn tbs(&self) -> Vec<u8> {
        let mut w = LpWriter::label(label::TRUST_GRANT)
            .uuid(Some(&self.grant_uuid))
            .str(&self.grantor.to_string())
            .str(&self.grantee.to_string())
            .int(self.scopes.len() as i64);
        for scope in &self.scopes {
            w = w.str(scope);
        }
        w.int(self.issued)
            .int(self.expires)
            .key(Some(&self.signer))
            .finish()
    }
    fn signer(&self) -> Option<&TypedKey> {
        Some(&self.signer)
    }
    fn signature(&self) -> &[u8] {
        &self.signature
    }
    fn is_well_formed(&self) -> bool {
        let mut unique = self.scopes.clone();
        unique.sort();
        unique.dedup();
        !self.grant_uuid.is_nil()
            && !self.grantor.is_host()
            && self.grantor != self.grantee
            && !self.scopes.is_empty()
            && self.scopes.len() <= MAX_GRANT_SCOPES
            && self
                .scopes
                .iter()
                .all(|s| !s.is_empty() && super::utf16_len(s) <= 64)
            && unique.len() == self.scopes.len()
            && self.issued > 0
            && (self.expires == 0 || self.expires > self.issued)
            && self.signer.algorithm() == Algorithm::MlDsa65
    }
}

/// The answer of `relationshipsCheck`.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantCheck {
    /// The status.
    pub status: GrantStatus,
    /// The signed revocation, when revoked.
    pub revocation: Option<RelationshipEntry>,
}

/// How a peer relates to this account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Relationship {
    /// The peer.
    pub peer: PeerAddress,
    /// How close the peer is: blocked, unknown, known or trusted.
    pub tier: RelationshipTier,
    /// The contact, if one.
    pub contact: Option<Contact>,
    /// The grant this account issued to the peer.
    pub issued: Option<TrustGrant>,
    /// The grant the peer issued to this account.
    pub held: Option<TrustGrant>,
}

/// How close a peer is to this account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum RelationshipTier {
    Unknown,
    Known,
    Trusted,
    Blocked,
}

/// Who a reach pass was made for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReachPassType {
    /// One contact, inside a trust grant.
    Contact,
    /// Anyone the account shared a contact link with.
    #[serde(other)]
    Link,
}

impl ReachPassType {
    /// The wire name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Contact => "contact",
            Self::Link => "link",
        }
    }
}

/// Size of a reach key and of a pass token.
pub const REACH_LENGTH: usize = 32;

/// What a contact request carries: the requester's reach pass and a note.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactRequest {
    /// The requester's contact pass, with its grant.
    pub pass: ReachPass,
    /// A short plain text note, may be `None`.
    pub note: Option<String>,
}

/// A capability to find and write to an account that is not discoverable.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReachPass {
    /// Pass id, the grant's id for a contact pass.
    pub pass_uuid: Uuid,
    /// What kind of pass it is.
    #[serde(rename = "type")]
    pub pass_type: ReachPassType,
    /// `HMAC(reach_key, label || str(type) || uuid(pass_uuid))`.
    pub token: Bytes,
    /// The trust grant a contact pass comes with, never sent to servers.
    pub grant: Option<TrustGrant>,
    /// The thread or space the pass is limited to, see [`Self::scoped`].
    pub scope: Option<Uuid>,
}

impl ReachPass {
    /// Makes a pass with an account's reach key.
    #[must_use]
    pub fn create(
        reach_key: &[u8],
        pass_type: ReachPassType,
        pass_uuid: Uuid,
        grant: Option<TrustGrant>,
    ) -> Self {
        Self {
            pass_uuid,
            pass_type,
            token: Bytes(Self::token(reach_key, pass_type, &pass_uuid).to_vec()),
            grant,
            scope: None,
        }
    }

    /// The scope of a thread.
    #[must_use]
    pub fn scope_of(thread_uuid: &Uuid) -> Uuid {
        let input = LpWriter::label(label::REACH_SCOPE).uuid(Some(thread_uuid));
        let hash = crate::crypto::hash(&input.finish());
        Uuid::from_bytes(std::array::from_fn(|i| hash[i]))
    }

    fn scoped_token(token: &[u8], scope: &Uuid) -> [u8; 32] {
        let input = LpWriter::label(label::REACH_SHARE).uuid(Some(scope));
        crate::crypto::hmac(token, &input.finish())
    }

    /// The pass limited to one thread, to hand to others in it. A scoped pass makes no other and gives `None`.
    #[must_use]
    pub fn scoped(&self, thread_uuid: &Uuid) -> Option<Self> {
        let scope = Self::scope_of(thread_uuid);
        self.scope.is_none().then(|| Self {
            token: Bytes(Self::scoped_token(&self.token, &scope).to_vec()),
            grant: None,
            scope: Some(scope),
            ..self.clone()
        })
    }

    /// The pass limited to the private space it was made for.
    #[must_use]
    pub fn for_space(&self) -> Option<Self> {
        self.scoped(&self.pass_uuid)
    }

    /// Whether the pass is limited to a space.
    #[must_use]
    pub fn is_for_space(&self) -> bool {
        self.is_for(&self.pass_uuid)
    }

    /// Whether the pass is limited to this thread.
    #[must_use]
    pub fn is_for(&self, thread_uuid: &Uuid) -> bool {
        self.is_well_formed() && self.scope == Some(Self::scope_of(thread_uuid))
    }

    /// The token of a pass.
    #[must_use]
    pub fn token(reach_key: &[u8], pass_type: ReachPassType, pass_uuid: &Uuid) -> [u8; 32] {
        crate::crypto::hmac(
            reach_key,
            &LpWriter::label(label::REACH_PASS)
                .str(pass_type.name())
                .uuid(Some(pass_uuid))
                .finish(),
        )
    }

    /// Whether the token has the right size, and a grant only comes with a contact pass of its own id and the reach scope.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        if let Some(scope) = &self.scope {
            return self.token.len() == REACH_LENGTH && self.grant.is_none() && !scope.is_nil();
        }
        self.token.0.len() == REACH_LENGTH
            && self.grant.as_ref().is_none_or(|grant| {
                self.pass_type == ReachPassType::Contact
                    && grant.grant_uuid == self.pass_uuid
                    && grant
                        .scopes
                        .iter()
                        .any(|scope| scope == TrustScope::Reach.name())
            })
    }

    /// Whether the pass was made with this reach key.
    #[must_use]
    pub fn matches(&self, reach_key: &[u8]) -> bool {
        let whole = Self::token(reach_key, self.pass_type, &self.pass_uuid);
        let expected = match &self.scope {
            Some(scope) => Self::scoped_token(&whole, scope),
            None => whole,
        };
        self.is_well_formed() && crate::crypto::ct_eq(&expected, &self.token)
    }

    /// The pass as servers see it.
    #[must_use]
    pub fn without_grant(&self) -> Self {
        Self {
            grant: None,
            ..self.clone()
        }
    }
}

/// A pass of somebody in a thread, handed to the others in it so they can answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedPass {
    /// Whom the pass reaches.
    pub account: PeerAddress,
    /// The pass, limited to the thread or a space.
    pub pass: ReachPass,
}

impl SharedPass {
    /// Whether the pass may be used in a thread.
    #[must_use]
    pub fn is_for(&self, thread_uuid: &Uuid) -> bool {
        !self.account.is_host() && (self.pass.is_for(thread_uuid) || self.pass.is_for_space())
    }
}

/// An account's reach key and whether anyone may find it (`settingsGetReach`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReachSettings {
    /// The reach key.
    pub key: Bytes,
    /// Whether anyone may find the account.
    #[serde(default)]
    pub discoverable: bool,
}

/// A contact link, `alice@coffee.com?pass=<base64url(uuid || token)>`. It carries a capability, so it is shared on
/// purpose and never found in text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactLink {
    /// The account.
    pub address: PeerAddress,
    /// The link pass.
    pub pass: ReachPass,
}

impl ContactLink {
    const SEPARATOR: &'static str = "?pass=";

    /// Parses a contact link.
    ///
    /// # Errors
    ///
    /// Fails when the text is not an address and a pass joined by the link separator.
    pub fn parse(text: &str) -> crate::Result<Self> {
        let bad = || crate::Error::invalid("Not a contact link");
        let (address, value) = text.split_once(Self::SEPARATOR).ok_or_else(bad)?;
        let address = PeerAddress::parse(&address.to_lowercase()).map_err(|_| bad())?;
        let value = crate::encoding::unb64(value).map_err(|_| bad())?;
        if value.len() != 16 + REACH_LENGTH || address.is_host() {
            return Err(bad());
        }
        let pass_uuid = Uuid::from_slice(&value[..16]).map_err(|_| bad())?;
        Ok(Self {
            address,
            pass: ReachPass {
                pass_uuid,
                pass_type: ReachPassType::Link,
                token: Bytes(value[16..].to_vec()),
                grant: None,
                scope: None,
            },
        })
    }
}

impl std::fmt::Display for ContactLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut value = self.pass.pass_uuid.as_bytes().to_vec();
        value.extend_from_slice(&self.pass.token.0);
        write!(
            f,
            "{}{}{}",
            self.address,
            Self::SEPARATOR,
            crate::encoding::b64(&value)
        )
    }
}

#[cfg(test)]
mod reach_tests {
    use super::*;

    #[test]
    fn pass_binding_and_link_round_trip() {
        let key = crate::crypto::random_bytes(REACH_LENGTH);
        let pass = ReachPass::create(&key, ReachPassType::Link, uuid_v7(), None);
        assert!(pass.matches(&key));
        assert!(!pass.matches(&crate::crypto::random_bytes(REACH_LENGTH)));
        assert!(
            !ReachPass {
                pass_type: ReachPassType::Contact,
                ..pass.clone()
            }
            .matches(&key)
        );

        let link = ContactLink {
            address: PeerAddress::parse("alice@coffee.com").unwrap(),
            pass,
        };
        assert_eq!(ContactLink::parse(&link.to_string()).unwrap(), link);
        // Specification test vectors
        let thread = Uuid::from_bytes(std::array::from_fn(|i| i as u8));
        assert_eq!(
            hex::encode(ReachPass::scope_of(&thread).as_bytes()),
            "9615579a9eb58c5a0b662251290e9c5d"
        );
        let token: [u8; 32] = std::array::from_fn(|i| i as u8);
        assert_eq!(
            hex::encode(ReachPass::scoped_token(
                &token,
                &ReachPass::scope_of(&thread)
            )),
            "50e36cba98b526f51523190fa8cf2d5666f45011f4a073b2abc829ef8c15b719"
        );
        let whole = &link.pass;
        let scoped = whole.scoped(&thread).unwrap();
        assert!(scoped.matches(&key) && scoped.is_for(&thread) && !scoped.is_for_space());
        assert!(scoped.scoped(&thread).is_none());
        assert!(whole.for_space().unwrap().is_for_space());
        assert!(ContactLink::parse("alice@coffee.com").is_err());
        assert!(ContactLink::parse("alice@coffee.com?pass=AAAA").is_err());
    }
}
