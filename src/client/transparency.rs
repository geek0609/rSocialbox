//! Transparency checks: every accepted account log is checked against its domain's signed transparency log, and the
//! newest head seen of each domain is shared with the account's devices.

use crate::crypto::TypedKey;
use crate::crypto::transparency as tl;
use crate::encoding::{Bytes, Encoding, decode_typed, encode_typed};
use crate::error::{Error, Result, StandardError, VerificationReason};
use crate::locks::Lock;
use crate::objects::{
    AccountLogHead, AccountLogPage, AccountState, PeerAddress, Signed, TransparencyHead,
    TransparencyProof, Witness,
};
use crate::protocol::{method, now_ms};
use crate::{SocialboxClient, params};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

/// The sync collection of the newest transparency head the account's devices saw of each domain.
pub const HEADS: &str = "core.transparency";
const COMPARE_INTERVAL_MS: i64 = 86_400_000;
const SHARE_INTERVAL_MS: i64 = 600_000;
const CHECK_ATTEMPTS: u64 = 3;
const CHECK_PAUSE_MS: u64 = 50;

/// What a client saw of the domains' transparency logs.
#[derive(Debug)]
pub(crate) struct TransparencyState {
    seen: Mutex<HashMap<String, TransparencyHead>>,
    unshared: Mutex<HashSet<String>>,
    sharing: AtomicBool,
    shared: AtomicI64,
    compared: Mutex<HashMap<String, i64>>,
    conflicts: Mutex<HashMap<String, TransparencyConflict>>,
}

impl Default for TransparencyState {
    fn default() -> Self {
        Self {
            seen: Mutex::default(),
            unshared: Mutex::default(),
            sharing: AtomicBool::default(),
            // the first heads are shared an interval after the start, so a short session writes nothing
            shared: AtomicI64::new(now_ms()),
            compared: Mutex::default(),
            conflicts: Mutex::default(),
        }
    }
}

/// Two heads a domain signed that cannot belong to one history: it shows different accounts different logs.
#[derive(Debug, Clone, PartialEq)]
pub struct TransparencyConflict {
    /// The head this device held.
    pub held: TransparencyHead,
    /// The head another server was shown.
    pub other: TransparencyHead,
}

/// The transparency checks of a client.
#[derive(Debug, Clone, Copy)]
pub struct Transparency<'a> {
    pub(crate) client: &'a SocialboxClient,
}

/// Whether the head another device shared stays in place of this one: it is as new, and signed by the key that signed
/// this one or by `trusted`.
fn stays(shared: &TransparencyHead, head: &TransparencyHead, trusted: Option<&TypedKey>) -> bool {
    shared.size >= head.size
        && shared.domain == head.domain
        && (shared.host_key == head.host_key || Some(&shared.host_key) == trusted)
        && shared.verify_signature()
}

fn failed(message: String) -> Error {
    Error::verification(VerificationReason::Transparency, message)
}

impl Transparency<'_> {
    fn state(&self) -> &TransparencyState {
        &self.client.inner.transparency
    }

    /// `transparencyGetProof`: where an account stands in its domain's log (asked of the account's own server).
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn get_proof(
        &self,
        peer: &PeerAddress,
        known_size: Option<i64>,
    ) -> Result<TransparencyProof> {
        self.get_proof_of(peer, known_size, None).await
    }

    /// `transparencyGetProof`, showing a head of the log this client replayed, so a hidden account proves its place to
    /// anyone that holds its log.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn get_proof_of(
        &self,
        peer: &PeerAddress,
        known_size: Option<i64>,
        head: Option<AccountLogHead>,
    ) -> Result<TransparencyProof> {
        let origin = self.client.origin_of(peer.domain()).await?;
        let (pass, known) = self.client.reach_for(peer).await;
        let known = head.or(known);
        let pass = pass.map(|p| p.without_grant());
        origin.call(method::TRANSPARENCY_GET_PROOF, params! {"peer" => peer, "known_size" => known_size, "pass" => pass, "known" => known}).await
    }

    /// `transparencyGetConsistency`: the proof that the history of size `from` is a prefix of the one of size `to`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn get_consistency(&self, domain: &str, from: i64, to: i64) -> Result<Vec<Bytes>> {
        let origin = self.client.origin_of(domain).await?;
        origin
            .call(
                method::TRANSPARENCY_GET_CONSISTENCY,
                params! {"from" => from, "to" => to},
            )
            .await
    }

    /// Checks that the account's domain committed to the log the client replayed, under a head signed by a trusted
    /// host key whose history extends the newest one seen of that domain. Returns the state the domain commits to.
    ///
    /// Another session can append between the log read and the proof, and the server updates its commitment just
    /// after an append commits, so a proof at another seq is asked again a few times, reading the log forward (into
    /// `kept`, showing `session_key`) when the proof is ahead. The same seq with another hash is a fork and fails at once.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or with a
    /// verification error when a proof does not check or the domain's head is not consistent with one seen before.
    pub async fn check(
        &self,
        peer: &PeerAddress,
        mut state: AccountState,
        session_key: Option<&TypedKey>,
        mut kept: Option<&mut AccountLogPage>,
    ) -> Result<AccountState> {
        // A server answers only for its own accounts, so a session that asks its home server about another domain
        // (anonymous sessions, bots) has no view of that domain's log to check against
        if peer.domain() != self.client.domain() && self.client.origin_is_self(peer.domain()) {
            return Ok(state);
        }
        let mut attempt = 1;
        loop {
            let known = self.known(peer.domain());
            let proof = self
                .get_proof_of(peer, known.as_ref().map(|k| k.size), Some(state.head()))
                .await?;
            let holds = tl::verify(
                &proof,
                peer,
                known.as_ref().map_or(0, |k| k.size),
                known.as_ref().map(|k| k.history_root.as_slice()),
            );
            if !holds
                || !self
                    .client
                    .resolver()
                    .is_trusted_key(peer.domain(), &proof.head.host_key)
                    .await?
            {
                return Err(failed(format!(
                    "{} gave a transparency proof that does not hold",
                    peer.domain()
                )));
            }
            let head = state.head();
            if proof.seq == head.seq && proof.hash.as_slice() == head.hash.as_slice() {
                self.remember(proof.head);
                self.share_if_due();
                if peer.domain() == self.client.domain() {
                    self.compare_if_due(peer.domain());
                }
                return Ok(state);
            }
            if proof.seq == head.seq || attempt >= CHECK_ATTEMPTS {
                return Err(failed(format!(
                    "{} committed to another account log of {peer}",
                    peer.domain()
                )));
            }
            if proof.seq > head.seq {
                state = self
                    .client
                    .replay_at(peer.clone(), state, kept.as_deref_mut(), session_key)
                    .await?;
            } else {
                tokio::time::sleep(std::time::Duration::from_millis(CHECK_PAUSE_MS * attempt))
                    .await;
            }
            attempt += 1;
        }
    }

    /// The newest head seen of a domain.
    #[must_use]
    pub fn known(&self, domain: &str) -> Option<TransparencyHead> {
        self.state().seen.locked().get(domain).cloned()
    }

    /// Takes the heads other sessions of the account shared, where a trusted key of the domain signed them.
    pub(crate) async fn on_synced(&self, values: BTreeMap<String, Vec<u8>>) {
        for (domain, value) in values {
            // a record that does not decode shares nothing, and this device's own view still counts
            let Ok(head) = decode_typed::<TransparencyHead>(Encoding::Msgpack, &value) else {
                continue;
            };
            let newer = |s: Option<TransparencyHead>| s.is_none_or(|s| s.size < head.size);
            if head.domain == domain
                && newer(self.known(&domain))
                && head.verify_signature()
                && self.is_trusted(&head).await
                && newer(self.known(&domain))
            {
                self.state().seen.locked().insert(domain, head);
            }
        }
    }

    async fn is_trusted(&self, head: &TransparencyHead) -> bool {
        let resolver = self.client.resolver();
        let trusted = resolver.is_trusted_key(&head.domain, &head.host_key).await;
        trusted.unwrap_or(false)
    }

    /// Forgets a domain that started over with new keys the user accepted.
    pub(crate) fn start_over(&self, domain: &str) {
        let state = self.state();
        state.seen.locked().remove(domain);
        state.unshared.locked().remove(domain);
        state.compared.locked().remove(domain);
        state.conflicts.locked().remove(domain);
    }

    /// The proof that a domain showed another server a different history, when one was found.
    #[must_use]
    pub fn conflict(&self, domain: &str) -> Option<TransparencyConflict> {
        self.state().conflicts.locked().get(domain).cloned()
    }

    fn is_due(&self, domain: &str, interval: i64) -> bool {
        let last = self.state().compared.locked().get(domain).copied();
        self.client.session_identity().is_some()
            && self.known(domain).is_some()
            && last.is_none_or(|l| now_ms() - l >= interval)
            && (domain != self.client.domain() || !self.client.connected_remotes().is_empty())
    }

    pub(super) fn compare_if_due(&self, domain: &str) {
        if !self.is_due(domain, COMPARE_INTERVAL_MS) {
            return;
        }
        self.state()
            .compared
            .locked()
            .insert(domain.to_owned(), now_ms());
        let (client, domain) = (self.client.clone(), domain.to_owned());
        tokio::spawn(async move { client.transparency().compare(&domain).await });
    }

    /// Compares a domain's heads after a sign that they may be split, unless that was done just now.
    pub(super) async fn compare_again(&self, domain: &str) -> Option<TransparencyConflict> {
        if self.is_due(domain, SHARE_INTERVAL_MS) {
            self.compare(domain).await
        } else {
            self.conflict(domain)
        }
    }

    /// Asks other servers which head a domain shows them: the home server about others, and the servers this account is
    /// connected to about its own. Returns a conflict when one was found.
    pub async fn compare(&self, domain: &str) -> Option<TransparencyConflict> {
        let Some(held) = self.known(domain) else {
            return self.conflict(domain);
        };
        self.state()
            .compared
            .locked()
            .insert(domain.to_owned(), now_ms());
        let asked = if domain == self.client.domain() {
            self.client.connected_remotes()
        } else {
            vec![self.client.clone()]
        };
        for client in asked {
            let answer = client
                .call::<Option<TransparencyHead>>(
                    method::TRANSPARENCY_GET_HEAD,
                    crate::encoding::map([("domain", domain.into())]),
                )
                .await;
            // a server that does not answer shows nothing
            let Ok(Some(other)) = answer else {
                continue;
            };
            if other.domain == domain
                && other.verify_signature()
                && self.is_trusted(&other).await
                && self.is_trusted(&held).await
                && matches!(
                    self.is_consistent(&held, other.size, &other.history_root)
                        .await,
                    Ok(false)
                )
            {
                let held = held.clone();
                let mut conflicts = self.state().conflicts.locked();
                conflicts.insert(domain.to_owned(), TransparencyConflict { held, other });
            }
        }
        self.conflict(domain)
    }

    /// Whether a history of a size and root and the one of a head belong together, by the domain's own proof.
    ///
    /// # Errors
    ///
    /// Fails when the domain cannot be asked; refusing the proof counts as inconsistent.
    pub async fn is_consistent(
        &self,
        head: &TransparencyHead,
        size: i64,
        root: &[u8],
    ) -> Result<bool> {
        let known = head.history_root.as_slice();
        if size == head.size {
            return Ok(root == known);
        }
        let (from, to) = (size.min(head.size), size.max(head.size));
        let (from_root, to_root) = if size < head.size {
            (root, known)
        } else {
            (known, root)
        };
        match self.get_consistency(&head.domain, from, to).await {
            Ok(proof) => Ok(tl::verify_consistency(from, to, from_root, to_root, &proof)),
            Err(e) if e.is(StandardError::NotFound) || e.is(StandardError::RpcInvalidArguments) => {
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    /// Whether a head a proof carries is one its domain signed and that fits the history this device holds.
    pub async fn agrees(&self, head: &TransparencyHead) -> bool {
        let resolver = self.client.resolver();
        let trusted = resolver
            .was_trusted_key(&head.domain, &head.host_key, head.time)
            .await;
        if !trusted.unwrap_or(false) {
            return false;
        }
        match self.known(&head.domain) {
            None => true,
            Some(held) => {
                tl::is_ordered(&held, head)
                    && self
                        .is_consistent(&held, head.size, &head.history_root)
                        .await
                        .unwrap_or(false)
            }
        }
    }

    fn remember(&self, head: TransparencyHead) {
        let mut seen = self.state().seen.locked();
        if seen.get(&head.domain).is_some_and(|p| p.size >= head.size) {
            return;
        }
        self.state().unshared.locked().insert(head.domain.clone());
        seen.insert(head.domain.clone(), head);
    }

    fn share_if_due(&self) {
        let state = self.state();
        if state.unshared.locked().is_empty()
            || now_ms() - state.shared.load(Ordering::SeqCst) < SHARE_INTERVAL_MS
            || self.client.session_identity().is_none()
            || state.sharing.swap(true, Ordering::SeqCst)
        {
            return;
        }
        let client = self.client.clone();
        tokio::spawn(async move {
            let transparency = client.transparency();
            let shared: Result<()> = async {
                let domains: Vec<String> = transparency
                    .state()
                    .unshared
                    .locked()
                    .iter()
                    .cloned()
                    .collect();
                for domain in domains {
                    let Some(head) = transparency.known(&domain) else {
                        continue;
                    };
                    transparency.state().unshared.locked().remove(&domain);
                    let encoded = encode_typed(Encoding::Msgpack, &head)?;
                    let decode = |value: &[u8]| {
                        decode_typed::<TransparencyHead>(Encoding::Msgpack, value).ok()
                    };
                    let shared = client.sync().get(HEADS, &domain).await?;
                    let trusted = match shared.as_deref().and_then(decode) {
                        Some(s) if transparency.is_trusted(&s).await => Some(s.host_key),
                        _ => None,
                    };
                    // merged with what another device shared meanwhile, so neither overwrites a newer head
                    client
                        .sync()
                        .update(HEADS, &domain, |value| match value.and_then(decode) {
                            Some(s) if stays(&s, &head, trusted.as_ref()) => {
                                value.map(<[u8]>::to_vec)
                            }
                            _ => Some(encoded.clone()),
                        })
                        .await?;
                }
                transparency
                    .state()
                    .shared
                    .store(now_ms(), Ordering::SeqCst);
                Ok(())
            }
            .await;
            // kept on this device and shared with a later check
            let _ = shared;
            transparency.state().sharing.store(false, Ordering::SeqCst);
        });
    }

    /// What this account saw when writing to a peer, for the witness of a sealed object.
    ///
    /// # Errors
    ///
    /// Fails when the peer's state or the transparency proof cannot be fetched.
    pub async fn witness(
        &self,
        peer: &PeerAddress,
        peer_state: Option<&AccountState>,
    ) -> Result<Witness> {
        let me = self.client.require_address()?.clone();
        let own = self.known(me.domain());
        let theirs = self.known(peer.domain());
        Ok(Witness {
            author: self.client.resolve_own_state().await?.head(),
            peer: peer_state.filter(|s| s.seq() >= 0).map(AccountState::head),
            author_size: own.as_ref().map_or(0, |h| h.size),
            author_root: own.map(|h| h.history_root),
            peer_size: theirs.as_ref().map_or(0, |h| h.size),
            peer_root: theirs.map(|h| h.history_root),
        })
    }

    /// Why a witness disagrees with what this client sees, or `None` when it agrees. The witness is only the author's
    /// word, so a disagreement says one of them lies without proving which.
    ///
    /// # Errors
    ///
    /// Fails when this client's own view cannot be fetched.
    pub async fn disagreement(
        &self,
        author: &PeerAddress,
        witness: Option<&Witness>,
        author_state: &AccountState,
    ) -> Result<Option<String>> {
        let Some(witness) = witness else {
            return Ok(None);
        };
        let fresh;
        let mut state = author_state;
        if witness.author.seq > state.seq() {
            fresh = self.client.resolve_account_state(author).await?;
            state = &fresh;
        }
        if !state.extends_head(witness.author.seq, &witness.author.hash) {
            return Ok(Some(format!(
                "{author} says it holds an account log that {} does not show, so one of them is lying",
                author.domain()
            )));
        }
        let me = self.client.require_address()?.clone();
        if let Some(peer) = &witness.peer {
            let own = self.client.resolve_own_state().await?;
            if !own.extends_head(peer.seq, &peer.hash) {
                return Ok(Some(format!(
                    "{author} says {} showed it an account log of this account that this account never wrote, so one of them is lying",
                    me.domain()
                )));
            }
        }
        if let Some(split) = self
            .history(
                author.domain(),
                witness.author_size,
                witness.author_root.as_ref(),
            )
            .await?
        {
            return Ok(Some(split));
        }
        self.history(me.domain(), witness.peer_size, witness.peer_root.as_ref())
            .await
    }

    async fn history(
        &self,
        domain: &str,
        size: i64,
        root: Option<&Bytes>,
    ) -> Result<Option<String>> {
        let (Some(root), Some(known)) = (root, self.known(domain)) else {
            return Ok(None);
        };
        let consistent = self.is_consistent(&known, size, root).await?;
        Ok((!consistent).then(|| format!("The transparency history of {domain} that the sender says it saw does not fit the one this account holds, so the sender or {domain} is lying")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SigningKeyPair;

    #[test]
    fn only_a_newer_head_of_a_trusted_key_outlasts_ours() {
        let (host, other) = (SigningKeyPair::generate(), SigningKeyPair::generate());
        let head = |domain: &str, size: i64, key: &SigningKeyPair| {
            TransparencyHead::create(domain, size, &[1; 32], &[2; 32], key)
        };
        let ours = head("coffee.com", 5, &host);
        assert!(stays(&head("coffee.com", 5, &host), &ours, None));
        assert!(!stays(&head("coffee.com", 4, &host), &ours, None));
        assert!(!stays(&head("tea.com", 9, &host), &ours, None));
        let rotated = head("coffee.com", 9, &other);
        assert!(!stays(&rotated, &ours, None));
        assert!(stays(&rotated, &ours, Some(other.public_key())));
        let forged = TransparencyHead {
            size: 99,
            ..head("coffee.com", 5, &host)
        };
        assert!(!stays(&forged, &ours, None));
    }
}
