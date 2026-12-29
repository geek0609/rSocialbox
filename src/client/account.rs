//! The account's own methods: server information, account logs and states, information fields and factors.

use super::contacts::{REACH_KEY, RELATIONSHIPS};
use super::{SocialboxClient, require_held};
use crate::client::Transparency;
use crate::crypto::{SigningKeyPair, TypedKey};
use crate::encoding::{Bytes, LpWriter, Value};
use crate::error::{Error, Result, StandardError, VerificationReason};
use crate::files::IdentityFile;
use crate::files::portable::AuthorProof;
use crate::locks::{Lock, Shared};
use crate::objects::{
    AccountLogEntry, AccountLogHead, AccountLogPage, AccountSession, AccountState, CleanupResult,
    CleanupScope, FactorAuthorization, InformationField, InformationFieldName, KeyBox, Peer,
    PeerAddress, Picture, PrivacyState, REACH_LENGTH, ReachPass, ReachSettings, RootLink,
    ServerDocument, ServerInfo, SessionInfo, SignatureVerification, Standing, TransparencyProof,
    UsageEntry, Visit,
};
use crate::params;
use crate::protocol::{constant, method, now_ms};
use std::collections::{BTreeMap, HashMap};

/// How long the own standing is shown before it is asked for again.
const OWN_STANDING_TTL_MS: i64 = 300_000;

/// The documents a server publishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Document {
    /// The terms of service.
    TermsOfService,
    /// The privacy policy.
    PrivacyPolicy,
    /// The community guidelines.
    CommunityGuidelines,
}

impl Document {
    pub(super) fn get_method(self) -> &'static str {
        match self {
            Self::TermsOfService => method::DOCUMENTS_GET_TERMS_OF_SERVICE,
            Self::PrivacyPolicy => method::DOCUMENTS_GET_PRIVACY_POLICY,
            Self::CommunityGuidelines => method::DOCUMENTS_GET_COMMUNITY_GUIDELINES,
        }
    }

    pub(super) fn accept_method(self) -> &'static str {
        match self {
            Self::TermsOfService => method::DOCUMENTS_ACCEPT_TERMS_OF_SERVICE,
            Self::PrivacyPolicy => method::DOCUMENTS_ACCEPT_PRIVACY_POLICY,
            Self::CommunityGuidelines => method::DOCUMENTS_ACCEPT_COMMUNITY_GUIDELINES,
        }
    }
}

impl SocialboxClient {
    /// `ping`.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn ping(&self) -> Result<bool> {
        self.call_bool(method::PING, Value::Nil).await
    }

    /// `getServerInfo`.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn get_server_info(&self) -> Result<ServerInfo> {
        self.call(method::SERVER_GET_INFO, Value::Nil).await
    }

    /// `getAllowedMethods`: method names by function set.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn get_allowed_methods(&self) -> Result<BTreeMap<String, Vec<String>>> {
        self.call(method::SESSIONS_LIST_METHODS, Value::Nil).await
    }

    /// `getSelf`.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn get_self(&self) -> Result<Peer> {
        self.call(method::ACCOUNTS_GET_SELF, Value::Nil).await
    }

    /// `getUsage`.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn get_usage(&self) -> Result<Vec<UsageEntry>> {
        self.call(method::ACCOUNTS_GET_USAGE, Value::Nil).await
    }

    /// `requestCleanup` (every scope when empty).
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn request_cleanup(&self, scopes: &[CleanupScope]) -> Result<CleanupResult> {
        let scopes = (!scopes.is_empty()).then_some(scopes);
        self.call(
            method::ACCOUNTS_REQUEST_CLEANUP,
            params! {"scopes" => scopes},
        )
        .await
    }

    /// `getSessionState`.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn get_session_state(&self) -> Result<SessionInfo> {
        let state: SessionInfo = self.call(method::SESSIONS_GET_STATE, Value::Nil).await?;
        *self.inner.session_info.writing() = Some(state.clone());
        Ok(state)
    }

    /// `closeSession`, then closes the connection.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn close_session(&self) -> Result<()> {
        let result = self.call_bool(method::SESSIONS_CLOSE, Value::Nil).await;
        self.close();
        result.map(|_| ())
    }

    /// `peersResolve`, asked of the peer's own server, with the reach pass this account holds of it.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does, or when the peer's server cannot be reached.
    pub async fn resolve_peer(&self, peer: &PeerAddress) -> Result<Peer> {
        let (pass, _) = self.reach_for(peer).await;
        self.resolve_peer_with(peer, pass.as_ref()).await
    }

    /// `peersResolve` with a given reach pass.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does, or when the peer's server cannot be reached.
    pub async fn resolve_peer_with(
        &self,
        peer: &PeerAddress,
        pass: Option<&ReachPass>,
    ) -> Result<Peer> {
        let pass = pass.map(ReachPass::without_grant);
        self.origin_of(peer.domain())
            .await?
            .call(
                method::PEERS_RESOLVE,
                params! {"peer" => peer, "pass" => pass},
            )
            .await
    }

    /// What this account shows a peer's server to see it while it is hidden: the pass it holds of the peer and the head
    /// of its log it pinned or cached. Nothing for itself, a host or an anonymous session.
    pub async fn reach_for(
        &self,
        peer: &PeerAddress,
    ) -> (Option<ReachPass>, Option<AccountLogHead>) {
        if peer.is_host() || self.address().is_none_or(|me| me == peer) {
            return (None, None);
        }
        let contacts = self.contacts();
        // reading the sealed collections may resolve this account's own log, which reads logs through here
        (
            Box::pin(contacts.shown_pass(peer)).await.ok().flatten(),
            Box::pin(contacts.known_head(peer)).await.ok().flatten(),
        )
    }

    /// The client that answers for a domain: this one for its own domain, for anonymous sessions and for bots (which
    /// may not sign in elsewhere), otherwise a session signed in to that domain's server.
    ///
    /// # Errors
    ///
    /// Fails when a remote session to the domain's server cannot be opened.
    pub async fn origin_of(&self, domain: &str) -> Result<SocialboxClient> {
        if self.origin_is_self(domain) {
            return Ok(self.clone());
        }
        Box::pin(self.for_domain(domain)).await
    }

    pub(crate) fn origin_is_self(&self, domain: &str) -> bool {
        domain == self.domain()
            || self.session_identity().is_none()
            || self.address().is_some_and(PeerAddress::is_bot)
    }

    /// The checks of this account's domain against its transparency log.
    #[must_use]
    pub fn transparency(&self) -> Transparency<'_> {
        Transparency { client: self }
    }

    /// `peersResolveMany`, 100 at a time and each domain asked of its own server; `None` where a peer did not resolve.
    ///
    /// # Errors
    ///
    /// Fails when a domain's server cannot be reached or refuses the call; peers that do not resolve are `None`, not
    /// errors.
    pub async fn resolve_peers(&self, peers: &[PeerAddress]) -> Result<Vec<Option<Peer>>> {
        let mut resolved = Vec::with_capacity(peers.len());
        for chunk in peers.chunks(100) {
            let mut by_domain: Vec<(&str, Vec<&PeerAddress>)> = Vec::new();
            for p in chunk {
                match by_domain.iter_mut().find(|(d, _)| *d == p.domain()) {
                    Some((_, asked)) if !asked.contains(&p) => asked.push(p),
                    Some(_) => {}
                    None => by_domain.push((p.domain(), vec![p])),
                }
            }
            let mut by_address: HashMap<&PeerAddress, Peer> = HashMap::new();
            for (domain, asked) in by_domain {
                let origin = self.origin_of(domain).await?;
                let mut passes = Vec::with_capacity(asked.len());
                for peer in &asked {
                    passes.push(self.reach_for(peer).await.0.map(|p| p.without_grant()));
                }
                // A list entry without a pass is an empty struct, and a list without any is left out
                let passes: Option<Vec<Value>> = passes.iter().any(Option::is_some).then(|| {
                    passes
                        .iter()
                        .map(|p| {
                            p.as_ref().map_or(Value::Map(vec![]), |p| {
                                crate::encoding::to_value(p).unwrap_or(Value::Map(vec![]))
                            })
                        })
                        .collect()
                });
                let answers: Vec<Option<Peer>> = origin
                    .call(
                        method::PEERS_RESOLVE_MANY,
                        params! {"peers" => asked, "passes" => passes},
                    )
                    .await?;
                by_address.extend(
                    asked
                        .into_iter()
                        .zip(answers)
                        .filter_map(|(a, p)| p.map(|p| (a, p))),
                );
            }
            resolved.extend(chunk.iter().map(|p| by_address.get(p).cloned()));
        }
        Ok(resolved)
    }

    /// A page of an account's log after a seq (-1 for the start).
    ///
    /// # Errors
    ///
    /// Fails as [`call_value`](Self::call_value) does.
    pub async fn get_account_log(
        &self,
        peer: &PeerAddress,
        after: i64,
    ) -> Result<Vec<AccountLogEntry>> {
        Ok(self.get_account_log_page(peer, after, None).await?.entries)
    }

    /// A page of an account's log with the proofs the server keeps of overrides. `session_key` names a session of the
    /// account that signed something, which shows the log of an account that would not show it otherwise.
    ///
    /// # Errors
    ///
    /// Fails as [`call_value`](Self::call_value) does.
    pub async fn get_account_log_page(
        &self,
        peer: &PeerAddress,
        after: i64,
        session_key: Option<&TypedKey>,
    ) -> Result<AccountLogPage> {
        let (pass, known) = self.reach_for(peer).await;
        self.log_page(peer, after, pass, known, session_key).await
    }

    pub(super) async fn log_page(
        &self,
        peer: &PeerAddress,
        after: i64,
        pass: Option<ReachPass>,
        known: Option<AccountLogHead>,
        session_key: Option<&TypedKey>,
    ) -> Result<AccountLogPage> {
        let pass = pass.map(|p| p.without_grant());
        self.origin_of(peer.domain())
            .await?
            .call(method::ACCOUNTS_GET_LOG, params! {"peer" => peer, "after" => after, "pass" => pass, "known" => known, "session_key" => session_key})
            .await
    }

    /// Every proof a server keeps of an account's log.
    ///
    /// # Errors
    ///
    /// Fails as [`call_value`](Self::call_value) does.
    pub async fn get_receipts(
        &self,
        peer: &PeerAddress,
        session_key: Option<&TypedKey>,
    ) -> Result<Vec<TransparencyProof>> {
        let mut receipts = Vec::new();
        let mut after = -1;
        while after < constant::ACCOUNT_LOG_MAX_ENTRIES {
            let page = self.get_account_log_page(peer, after, session_key).await?;
            let Some(last) = page.entries.last().filter(|e| e.seq > after) else {
                break;
            };
            after = last.seq;
            receipts.extend(page.receipts);
        }
        Ok(receipts)
    }

    /// Replays an account's whole log, verifying every entry, and checks its domain committed to it.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does, or with a verification error when the log does not replay or its domain did
    /// not commit to it.
    pub async fn resolve_account_state(&self, peer: &PeerAddress) -> Result<AccountState> {
        self.resolve_account_state_with(peer, None).await
    }

    /// Replays an account's whole log showing one of its session keys, so the author of signed content is verified
    /// although it is hidden.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does, or with a verification error when the log does not replay or its domain did
    /// not commit to it.
    pub async fn resolve_account_state_with(
        &self,
        peer: &PeerAddress,
        session_key: Option<&TypedKey>,
    ) -> Result<AccountState> {
        let mut page = AccountLogPage::default();
        let empty = AccountState::empty(peer.clone());
        let state = self
            .replay_at(peer.clone(), empty, Some(&mut page), session_key)
            .await?;
        require_held(&state, peer)?;
        // the server of an address the account left commits to nothing after the move
        let at = state.address().clone();
        let state = Box::pin(
            self.transparency()
                .check(&at, state, session_key, Some(&mut page)),
        )
        .await?;
        require_held(&state, peer)?;
        if session_key.is_some()
            && let Some(history) = self.history()
        {
            history.keep_author(&AuthorProof {
                address: peer.clone(),
                entries: page.entries,
            });
        }
        Ok(state)
    }

    /// Continues replaying a log from a known state.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does, or with a verification error when the new entries do not extend the state.
    pub async fn replay_from(&self, state: AccountState) -> Result<AccountState> {
        self.replay_at(state.address().clone(), state, None, None)
            .await
    }

    /// Replays from the server of `at`, following the account to its new home when the log moves it.
    pub(crate) async fn replay_at(
        &self,
        mut at: PeerAddress,
        mut state: AccountState,
        mut kept: Option<&mut AccountLogPage>,
        session_key: Option<&TypedKey>,
    ) -> Result<AccountState> {
        loop {
            let page = self
                .get_account_log_page(&at, state.seq(), session_key)
                .await?;
            if page.entries.is_empty() {
                return Ok(state);
            }
            state.apply_all(&page.entries)?;
            if let Some(kept) = kept.as_mut() {
                kept.entries.extend(page.entries);
                kept.receipts.extend(page.receipts);
            }
            if state.is_known_address(&at) {
                at = state.address().clone();
            }
        }
    }

    /// An author's whole account log, checked, to vouch for what they signed in a portable file.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::resolve_account_state`] does.
    pub async fn author_proof(&self, peer: &PeerAddress) -> Result<AuthorProof> {
        let mut page = AccountLogPage::default();
        let empty = AccountState::empty(peer.clone());
        let state = self
            .replay_at(peer.clone(), empty, Some(&mut page), None)
            .await?;
        if self.inner.address.as_ref() != Some(peer) {
            self.contacts().observe(&state).await?;
        }
        Ok(AuthorProof {
            address: peer.clone(),
            entries: page.entries,
        })
    }

    /// The account's whole log as its server shows it now, for an account whose genesis is held.
    ///
    /// # Errors
    ///
    /// Fails when the log cannot be read or does not verify.
    pub async fn current_proof(
        &self,
        held: &AccountState,
        peer: &PeerAddress,
    ) -> Result<AuthorProof> {
        let genesis = held.marks().first().map(|m| AccountLogHead {
            seq: 0,
            hash: Bytes(m.hash.to_vec()),
        });
        let mut at = peer.clone();
        let mut state = AccountState::empty(peer.clone());
        let mut kept = AccountLogPage::default();
        loop {
            let pass = self.reach_for(&at).await.0;
            let page = self
                .log_page(&at, state.seq(), pass, genesis.clone(), None)
                .await?;
            if page.entries.is_empty() {
                break;
            }
            state.apply_all(&page.entries)?;
            kept.entries.extend(page.entries);
            if state.is_known_address(&at) {
                at = state.address().clone();
            }
        }
        Box::pin(self.transparency().check(&at, state, None, Some(&mut kept))).await?;
        Ok(AuthorProof {
            address: peer.clone(),
            entries: kept.entries,
        })
    }

    /// The proofs of several authors, from the local history where a server cannot be reached. Accounts that are gone
    /// or whose name another one took have none.
    ///
    /// # Errors
    ///
    /// Fails when a proof cannot be read and none is kept.
    pub async fn author_proofs(&self, authors: &[PeerAddress]) -> Result<Vec<AuthorProof>> {
        let mut proofs = Vec::with_capacity(authors.len());
        for author in authors {
            match self.author_proof(author).await {
                Ok(proof) => proofs.push(proof),
                Err(e) if e.is_transport_failure() => {
                    proofs.push(self.history().and_then(|h| h.author(author)).ok_or(e)?);
                }
                Err(e) if e.is(StandardError::PeerNotFound) => {}
                Err(Error::Verification {
                    reason: VerificationReason::AccountReplaced,
                    ..
                }) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(proofs)
    }

    /// The statement this account's server signs about this session, at most five minutes old, for showing to others;
    /// `None` when it vouches for nothing.
    pub async fn get_own_standing(&self) -> Option<Standing> {
        let key = self.identity_key()?.public_key().clone();
        if let Some((held, fetched)) = self.inner.own_standing.locked().clone()
            && now_ms() - fetched < OWN_STANDING_TTL_MS
            && held.session_key.as_ref() == Some(&key)
        {
            return Some(held);
        }
        let me = self.address()?.clone();
        let standing = self.get_standing(&me, Some(&key)).await.ok()?;
        if !standing.is_good() || standing.session_key.as_ref() != Some(&key) {
            return None;
        }
        *self.inner.own_standing.locked() = Some((standing.clone(), now_ms()));
        Some(standing)
    }

    /// `verifySignature`.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn verify_signature(
        &self,
        peer: &PeerAddress,
        session_key: &TypedKey,
        signature: &[u8],
        sha256: &[u8],
        time: i64,
    ) -> Result<SignatureVerification> {
        let (signature, sha256) = (Bytes(signature.to_vec()), Bytes(sha256.to_vec()));
        self.call(method::SIGNATURES_VERIFY, params! {"peer" => peer, "session_key" => session_key, "signature" => signature, "sha256" => sha256, "time" => time})
            .await
    }

    /// `getStanding` of an account (and one of its sessions).
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn get_standing(
        &self,
        peer: &PeerAddress,
        session_key: Option<&TypedKey>,
    ) -> Result<Standing> {
        let (pass, known) = self.reach_for(peer).await;
        let pass = pass.map(|p| p.without_grant());
        self.get_standing_with(peer, session_key, pass, known, None)
            .await
    }

    /// Asks for a standing with what shows that this session may ask: a pass, a known head, or a visit another server
    /// was shown.
    ///
    /// # Errors
    ///
    /// Fails as [`call_value`](Self::call_value) does.
    pub async fn get_standing_with(
        &self,
        peer: &PeerAddress,
        session_key: Option<&TypedKey>,
        pass: Option<ReachPass>,
        known: Option<AccountLogHead>,
        visit: Option<&Visit>,
    ) -> Result<Standing> {
        self.call(method::ACCOUNTS_GET_STANDING, params! {"peer" => peer, "session_key" => session_key, "pass" => pass, "known" => known, "visit" => visit}).await
    }

    /// A server document: `getTermsOfService`, `getPrivacyPolicy` or `getCommunityGuidelines`.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn get_document(&self, document: Document) -> Result<ServerDocument> {
        self.call(document.get_method(), Value::Nil).await
    }

    /// Accepts a server document.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn accept_document(&self, document: Document) -> Result<bool> {
        self.call_bool(document.accept_method(), Value::Nil).await
    }

    /// `settingsAddInformationField`.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn add_information_field(
        &self,
        field: InformationFieldName,
        value: &str,
        privacy: Option<PrivacyState>,
    ) -> Result<bool> {
        self.call_bool(
            method::SETTINGS_ADD_INFORMATION_FIELD,
            params! {"field" => field, "value" => value, "privacy" => privacy},
        )
        .await
    }

    /// `settingsUpdateInformationField`.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn update_information_field(
        &self,
        field: InformationFieldName,
        value: &str,
    ) -> Result<bool> {
        self.call_bool(
            method::SETTINGS_UPDATE_INFORMATION_FIELD,
            params! {"field" => field, "value" => value},
        )
        .await
    }

    /// `settingsUpdateInformationPrivacy`.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn update_information_privacy(
        &self,
        field: InformationFieldName,
        privacy: PrivacyState,
    ) -> Result<bool> {
        self.call_bool(
            method::SETTINGS_UPDATE_INFORMATION_PRIVACY,
            params! {"field" => field, "privacy" => privacy},
        )
        .await
    }

    /// `settingsGetReach`: the account's reach key and whether anyone may find it.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn get_reach(&self) -> Result<ReachSettings> {
        if let Some(held) = self.inner.contacts.reach.locked().clone() {
            return Ok(held);
        }
        let reach: ReachSettings = self.call(method::SETTINGS_GET_REACH, Value::Nil).await?;
        *self.inner.contacts.reach.locked() = Some(reach.clone());
        // kept in the store too, so passes survive a move to another server
        if self.identity_key().is_some()
            && self.sync().get(RELATIONSHIPS, REACH_KEY).await?.as_ref() != Some(&reach.key.0)
        {
            let key = reach.key.0.clone();
            self.sync().put(RELATIONSHIPS, REACH_KEY, key).await?;
        }
        Ok(reach)
    }

    /// `settingsSetReach`: makes the account discoverable or hidden.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn set_discoverable(&self, discoverable: bool) -> Result<bool> {
        *self.inner.contacts.reach.locked() = None;
        self.call_bool(
            method::SETTINGS_SET_REACH,
            params! {"discoverable" => discoverable},
        )
        .await
    }

    /// Replaces the key passes are checked with (a random one for `None`), which voids every pass handed out before.
    ///
    /// # Errors
    ///
    /// Fails when the key is not 32 bytes, or as [`call_value`](Self::call_value) does.
    pub async fn set_reach_key(&self, key: Option<&[u8]>) -> Result<bool> {
        let key = key.map_or_else(|| crate::crypto::random_bytes(REACH_LENGTH), <[u8]>::to_vec);
        if key.len() != REACH_LENGTH {
            return Err(Error::protocol(
                StandardError::RpcInvalidArguments,
                "a reach key is 32 bytes",
            ));
        }
        self.sync()
            .put(RELATIONSHIPS, REACH_KEY, key.clone())
            .await?;
        *self.inner.contacts.reach.locked() = None;
        self.call_bool(method::SETTINGS_SET_REACH, params! {"key" => Bytes(key)})
            .await
    }

    /// `settingsDeleteInformationField`.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn delete_information_field(&self, field: InformationFieldName) -> Result<bool> {
        self.call_bool(
            method::SETTINGS_DELETE_INFORMATION_FIELD,
            params! {"field" => field},
        )
        .await
    }

    /// `settingsGetInformationField`.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn get_information_field(
        &self,
        field: InformationFieldName,
    ) -> Result<Option<InformationField>> {
        self.call(
            method::SETTINGS_GET_INFORMATION_FIELD,
            params! {"field" => field},
        )
        .await
    }

    /// `settingsListInformationFields`.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn list_information_fields(&self) -> Result<Vec<InformationField>> {
        self.call(method::SETTINGS_LIST_INFORMATION_FIELDS, Value::Nil)
            .await
    }

    /// `settingsInformationFieldExists`.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn information_field_exists(&self, field: InformationFieldName) -> Result<bool> {
        self.call_bool(
            method::SETTINGS_CHECK_INFORMATION_FIELD,
            params! {"field" => field},
        )
        .await
    }

    /// `settingsSetPicture`.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn set_picture(&self, image: &[u8]) -> Result<Picture> {
        self.call(
            method::SETTINGS_SET_PICTURE,
            params! {"image" => Bytes(image.to_vec())},
        )
        .await
    }

    /// `settingsDeletePicture`.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn delete_picture(&self) -> Result<bool> {
        self.call_bool(method::SETTINGS_DELETE_PICTURE, Value::Nil)
            .await
    }

    /// The account key's approval of a change to the sign-in factors in this session; `password` is the new password's
    /// key when one is set. `None` without the identity file.
    ///
    /// # Errors
    ///
    /// Fails when the client is not connected.
    pub async fn authorize_factor_change(
        &self,
        method: &str,
        password: Option<&TypedKey>,
    ) -> Result<Option<FactorAuthorization>> {
        let identity = self.inner.identity.reading().clone();
        match identity {
            Some(i) => self
                .authorize_with(method, password, &i.account_key)
                .await
                .map(Some),
            None => Ok(None),
        }
    }

    async fn authorize_with(
        &self,
        method: &str,
        password: Option<&TypedKey>,
        signer: &SigningKeyPair,
    ) -> Result<FactorAuthorization> {
        let session = self.proving_session().await?;
        let value = password.map(|k| LpWriter::new().key(Some(k)).finish());
        Ok(FactorAuthorization::create(
            self.require_address()?,
            method,
            session,
            &value.unwrap_or_default(),
            signer,
        ))
    }

    async fn proof_for(&self, method: &str, password: Option<&str>) -> Result<Option<Bytes>> {
        match password {
            Some(p) => self.prove_password(method, p).await.map(Some),
            None => Ok(None),
        }
    }

    /// Sets the account's password; the server learns only a key made from it.
    ///
    /// # Errors
    ///
    /// Fails as [`password_key_pair`](Self::password_key_pair) and [`call_value`](Self::call_value) do.
    pub async fn set_password(&self, password: &str) -> Result<bool> {
        let method = method::SETTINGS_SET_PASSWORD;
        let key = self.password_key_pair(password).await?.public_key().clone();
        let authorization = self.authorize_factor_change(method, Some(&key)).await?;
        self.call_bool(
            method,
            params! {"password" => key, "authorization" => authorization},
        )
        .await
    }

    /// Changes the account's password.
    ///
    /// # Errors
    ///
    /// Fails as [`set_password`](Self::set_password) does, or when `existing` is wrong.
    pub async fn update_password(&self, password: &str, existing: &str) -> Result<bool> {
        let existing = self.password_key_pair(existing).await?;
        self.replace_password(password, &existing).await
    }

    /// Sets the same password again after the account key changed, since its key derives from the account key.
    ///
    /// # Errors
    ///
    /// Fails as [`update_password`](Self::update_password) does.
    pub async fn renew_password(&self, password: &str, previous: &IdentityFile) -> Result<bool> {
        let existing = self.password_key_of(previous, password).await?;
        self.replace_password(password, &existing).await
    }

    async fn replace_password(&self, password: &str, existing: &SigningKeyPair) -> Result<bool> {
        let method = method::SETTINGS_UPDATE_PASSWORD;
        let key = self.password_key_pair(password).await?.public_key().clone();
        let existing = self.sign_password_proof(existing, method).await?;
        let authorization = self.authorize_factor_change(method, Some(&key)).await?;
        self.call_bool(method, params! {"password" => key, "existing_password" => existing, "authorization" => authorization}).await
    }

    /// Removes the account's password.
    ///
    /// # Errors
    ///
    /// Fails as [`call_value`](Self::call_value) does, or when the password is wrong.
    pub async fn delete_password(&self, password: Option<&str>) -> Result<bool> {
        let method = method::SETTINGS_DELETE_PASSWORD;
        let password = self.proof_for(method, password).await?;
        let authorization = self.authorize_factor_change(method, None).await?;
        self.call_bool(
            method,
            params! {"password" => password, "authorization" => authorization},
        )
        .await
    }

    /// Removes a forgotten password with the account's recovery key.
    ///
    /// # Errors
    ///
    /// Fails as [`call_value`](Self::call_value) does.
    pub async fn delete_password_with(&self, recovery: &SigningKeyPair) -> Result<bool> {
        let method = method::SETTINGS_DELETE_PASSWORD;
        let authorization = self.authorize_with(method, None, recovery).await?;
        self.call_bool(method, params! {"authorization" => authorization})
            .await
    }

    /// Turns one-time codes on and returns their secret.
    ///
    /// # Errors
    ///
    /// Fails as [`delete_password`](Self::delete_password) does.
    pub async fn set_otp(&self, password: Option<&str>) -> Result<String> {
        let method = method::SETTINGS_SET_OTP;
        let password = self.proof_for(method, password).await?;
        let authorization = self.authorize_factor_change(method, None).await?;
        self.call(
            method,
            params! {"password" => password, "authorization" => authorization},
        )
        .await
    }

    /// Turns one-time codes off.
    ///
    /// # Errors
    ///
    /// Fails as [`delete_password`](Self::delete_password) does, or when the code is wrong.
    pub async fn delete_otp(&self, code: Option<&str>, password: Option<&str>) -> Result<bool> {
        let method = method::SETTINGS_DELETE_OTP;
        let password = self.proof_for(method, password).await?;
        let authorization = self.authorize_factor_change(method, None).await?;
        self.call_bool(
            method,
            params! {"code" => code, "password" => password, "authorization" => authorization},
        )
        .await
    }

    /// Schedules the account's deletion and returns when it happens.
    ///
    /// # Errors
    ///
    /// Fails as [`delete_otp`](Self::delete_otp) does.
    pub async fn erase_account(&self, password: Option<&str>, code: Option<&str>) -> Result<i64> {
        let method = method::SETTINGS_ERASE_ACCOUNT;
        let password = self.proof_for(method, password).await?;
        let authorization = self.authorize_factor_change(method, None).await?;
        self.call(
            method,
            params! {"authorization" => authorization, "password" => password, "code" => code},
        )
        .await
    }

    /// `settingsCancelErase`: cancels this account's scheduled erasure; false when none was scheduled.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn cancel_erase(&self) -> Result<bool> {
        self.call_bool(method::SETTINGS_CANCEL_ERASE, params! {})
            .await
    }

    /// `settingsGetErase`: when this account's scheduled erasure happens, `None` when none is.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn erase_status(&self) -> Result<Option<i64>> {
        let at: i64 = self.call(method::SETTINGS_GET_ERASE, params! {}).await?;
        Ok((at > 0).then_some(at))
    }

    /// `appendAccountLog`.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn append_account_log(
        &self,
        entries: &[AccountLogEntry],
        boxes: &[KeyBox],
        link: Option<&RootLink>,
    ) -> Result<AccountLogHead> {
        let boxes = (!boxes.is_empty()).then_some(boxes);
        let head = self
            .call(
                method::ACCOUNTS_APPEND_LOG,
                params! {"entries" => entries, "boxes" => boxes, "link" => link},
            )
            .await;
        // whether it was appended is unknown after a failure, so the log is read again either way
        self.invalidate_own_state();
        head
    }

    /// Appends entries of the recovery key to an account's log without a session of it.
    ///
    /// # Errors
    ///
    /// Fails as [`call_value`](Self::call_value) does.
    pub async fn append_account_log_of(
        &self,
        peer: &PeerAddress,
        entries: &[AccountLogEntry],
        boxes: &[KeyBox],
        link: Option<&RootLink>,
        receipts: &[TransparencyProof],
    ) -> Result<AccountLogHead> {
        let boxes = (!boxes.is_empty()).then_some(boxes);
        let receipts = (!receipts.is_empty()).then_some(receipts);
        self.call(method::ACCOUNTS_APPEND_LOG, params! {"entries" => entries, "boxes" => boxes, "link" => link, "peer" => peer, "receipts" => receipts}).await
    }

    /// `settingsListSessions`.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does.
    pub async fn list_sessions(&self) -> Result<Vec<AccountSession>> {
        self.call(method::SETTINGS_LIST_SESSIONS, Value::Nil).await
    }
}
