//! Trust grants and reach passes: issuing, checking, holding and revoking them.

use super::{
    COLLECTION, Contacts, GRANTS, ISSUED, Lists, MAX_LENT, PASSES, PIN_BLOCKS, PIN_REVOCATIONS,
    RELATIONSHIPS, SPACE_PASSES, msgpack, unpack,
};
use crate::crypto::{KEY_LENGTH, SigningKeyPair, TypedKey};
use crate::encoding::Bytes;
use crate::error::{Error, Result, StandardError, VerificationReason};
use crate::locks::Lock;
use crate::objects::{
    AccountLogHead, Contact, ContactTrust, GrantCheck, InboxItem, InboxMessageType, MessageSummary,
    PeerAddress, ReachPass, ReachPassType, RelationshipEntry, RelationshipEntryType,
    RelationshipHead, SpaceAddress, TrustGrant, TrustScope,
};
use crate::params;
use crate::protocol::{method, now_ms};
use crate::verify::RelationshipLog;

/// The scopes of a grant this version knows.
pub(super) fn scopes_of(grant: &TrustGrant) -> Vec<TrustScope> {
    [TrustScope::Reach, TrustScope::Contact, TrustScope::Chats]
        .into_iter()
        .filter(|s| grant.scopes.iter().any(|n| n == s.name()))
        .collect()
}

impl<'a> Contacts<'a> {
    /// `relationshipsCheck` on the grantor's server.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn check_grant(&self, grant: &TrustGrant) -> Result<GrantCheck> {
        self.client
            .for_domain(grant.grantor.domain())
            .await?
            .call(method::RELATIONSHIPS_CHECK, params! {"grant" => grant})
            .await
    }

    pub(super) async fn append_block(
        &self,
        lists: &mut Lists,
        address: &PeerAddress,
        kind: RelationshipEntryType,
    ) -> Result<()> {
        for attempt in 1.. {
            let log = self.load_list(lists, true).await?;
            let tag =
                RelationshipLog::tag(lists.block_salt.as_deref().unwrap_or_default(), address);
            if log.is_blocked(&tag) == (kind == RelationshipEntryType::Block) {
                return Ok(());
            }
            let entry = RelationshipEntry::create(
                &self.client.require_account_origin()?,
                log.head().as_ref(),
                kind,
                Some(tag.to_vec()),
                None,
                self.signing_key()?,
            );
            if self.append(lists, true, entry, attempt).await? {
                return Ok(());
            }
        }
        unreachable!()
    }

    async fn append(
        &self,
        lists: &mut Lists,
        block_list: bool,
        entry: RelationshipEntry,
        attempt: u32,
    ) -> Result<bool> {
        let result = if block_list {
            self.put_block(&entry).await
        } else {
            self.revoke_grant(&entry).await
        };
        match result {
            Err(e) if e.is(StandardError::Conflict) && attempt < 5 => return Ok(false),
            Err(e) => return Err(e),
            Ok(_) => {}
        }
        let state = self.client.resolve_own_state().await?;
        let log = if block_list {
            lists.block_log.as_mut()
        } else {
            lists.revocation_log.as_mut()
        };
        let log = log.ok_or_else(|| Error::invalid("the list was not loaded"))?;
        log.apply(&state, &entry)?;
        let head = log.head();
        if let Some(head) = head {
            self.pin_head(block_list, &head).await?;
        }
        // the entry stands at the server; the copy in the history catches up with the next check
        let _ = Box::pin(self.keep_list(block_list)).await;
        Ok(true)
    }

    pub(super) async fn load_list(
        &self,
        lists: &mut Lists,
        block_list: bool,
    ) -> Result<RelationshipLog> {
        let address = self.client.require_account_origin()?;
        let mut log = if block_list {
            lists.block_log.clone()
        } else {
            lists.revocation_log.clone()
        }
        .unwrap_or_else(|| {
            if block_list {
                RelationshipLog::blocks(address)
            } else {
                RelationshipLog::revocations(address)
            }
        });
        let state = self.client.resolve_own_state().await?;
        loop {
            let page = if block_list {
                self.list_blocks(log.seq(), None).await?
            } else {
                self.list_grants(log.seq(), None).await?
            };
            if block_list {
                let salt = page
                    .salt
                    .as_ref()
                    .map(|s| s.0.clone())
                    .filter(|s| s.len() == KEY_LENGTH);
                match (salt, &lists.block_salt) {
                    (Some(s), Some(known)) if &s != known => {
                        return Err(Error::verification(
                            VerificationReason::Integrity,
                            "the server changed the account's block salt",
                        ));
                    }
                    (Some(s), _) => lists.block_salt = Some(s),
                    (None, _) => {
                        return Err(Error::verification(
                            VerificationReason::Integrity,
                            "the server changed the account's block salt",
                        ));
                    }
                }
            }
            log.apply_all(&state, &page.entries)?;
            if !page.more || page.entries.is_empty() {
                break;
            }
        }
        log.require_extends(self.pin_of(block_list).await?.as_ref())?;
        if block_list {
            lists.block_log = Some(log.clone());
        } else {
            lists.revocation_log = Some(log.clone());
        }
        if let Some(head) = log.head() {
            self.pin_head(block_list, &head).await?;
        }
        // a full replay is a check too
        let mut tips = self.state().tips.locked();
        let index = if block_list { 0 } else { 1 };
        tips.logs[index] = Some(log.clone());
        tips.checked[index] = now_ms();
        Ok(log)
    }

    pub(super) async fn pin_head(&self, block_list: bool, head: &RelationshipHead) -> Result<()> {
        let encoded = msgpack(head)?;
        self.client
            .sync()
            .update(
                RELATIONSHIPS,
                if block_list {
                    PIN_BLOCKS
                } else {
                    PIN_REVOCATIONS
                },
                |current| {
                    let pinned = current.and_then(|c| unpack::<RelationshipHead>(c).ok());
                    match pinned {
                        Some(p) if p.seq >= head.seq => current.map(<[u8]>::to_vec),
                        _ => Some(encoded.clone()),
                    }
                },
            )
            .await
            .map(|_| ())
    }

    fn signing_key(&self) -> Result<&'a SigningKeyPair> {
        self.client.identity_key().ok_or_else(|| {
            Error::protocol(
                StandardError::Unauthorized,
                "only a session of the account can sign its relationships",
            )
        })
    }

    /// Applies a change to the newest copy of a contact, so another device's change meanwhile is kept. A change that
    /// answers `None` (or fails) leaves the record as it is.
    pub(super) async fn change(
        &self,
        address: &PeerAddress,
        change: impl Fn(Option<Contact>) -> Result<Option<Contact>>,
    ) -> Result<Option<Contact>> {
        let mut failed = None;
        let written = self
            .client
            .sync()
            .update(COLLECTION, &address.to_string(), |current| {
                let decoded = current.and_then(|v| unpack::<Contact>(v).ok());
                match change(decoded).and_then(|next| next.map(|c| msgpack(&c)).transpose()) {
                    Ok(Some(next)) => Some(next),
                    Ok(None) => current.map(<[u8]>::to_vec),
                    Err(e) => {
                        failed = Some(e);
                        current.map(<[u8]>::to_vec)
                    }
                }
            })
            .await?;
        if let Some(e) = failed {
            return Err(e);
        }
        written.map(|v| unpack(&v)).transpose()
    }

    /// Sets a contact's trust. Every contact holds a grant with a reach pass, a trusted one's also says it is trusted,
    /// and a blocked one holds none.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written. Issuing or revoking the grant fails as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn set_trust(&self, address: &PeerAddress, trust: ContactTrust) -> Result<Contact> {
        let now = now_ms();
        let updated = self
            .change(address, |current| {
                Ok(current.map(|c| Contact {
                    trust,
                    updated: now,
                    verified: if trust == ContactTrust::Trusted {
                        now
                    } else {
                        c.verified
                    },
                    ..c
                }))
            })
            .await?
            .ok_or_else(|| {
                Error::invalid(format!(
                    "{address} is not a contact (block strangers with block())"
                ))
            })?;
        let trusted = trust == ContactTrust::Trusted;
        if trust == ContactTrust::Blocked {
            self.revoke(address).await?;
        } else if self
            .issued(address)
            .await?
            .is_none_or(|g| g.scopes.iter().any(|s| s == TrustScope::Contact.name()) != trusted)
        {
            self.grant(
                address,
                if trusted { &[TrustScope::Contact] } else { &[] },
                0,
            )
            .await?;
        }
        Ok(updated)
    }

    /// Issues a trust grant, which always lets the grantee reach this account, and mails it to the grantee inside its
    /// contact reach pass.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written. Mailing the grant fails as
    /// [`Inbox::send`](crate::client::Inbox::send) does.
    pub async fn grant(
        &self,
        peer: &PeerAddress,
        scopes: &[TrustScope],
        expires: i64,
    ) -> Result<TrustGrant> {
        let (grant, fresh) = self.issue(peer, scopes, expires).await?;
        if fresh {
            let pass = self.pass_of(&grant).await?;
            Box::pin(self.client.inbox().send_grant(peer, &pass)).await?;
        }
        Ok(grant)
    }

    /// The contact pass for the first message this account writes a peer, so the peer can find and answer it. `None`
    /// for this account itself, a host, a blocked peer or one that holds a pass already.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written.
    pub async fn pass_for(&self, peer: &PeerAddress) -> Result<Option<ReachPass>> {
        let Some(me) = self.client.address() else {
            return Ok(None);
        };
        if me.is_host()
            || me == peer
            || peer.is_host()
            || self.issued(peer).await?.is_some()
            || self.is_blocked(peer).await?
        {
            return Ok(None);
        }
        // another device that issued one meanwhile hands it with its own message
        let (grant, fresh) = self.issue(peer, &[], 0).await?;
        if fresh {
            self.pass_of(&grant).await.map(Some)
        } else {
            Ok(None)
        }
    }

    pub(super) async fn pass_of(&self, grant: &TrustGrant) -> Result<ReachPass> {
        let reach = self.client.get_reach().await?;
        Ok(ReachPass::create(
            &reach.key.0,
            ReachPassType::Contact,
            grant.grant_uuid,
            Some(grant.clone()),
        ))
    }

    /// Records a new grant for a peer, replacing the one it had; `false` when another device's newer one was kept.
    pub(super) async fn issue(
        &self,
        peer: &PeerAddress,
        scopes: &[TrustScope],
        expires: i64,
    ) -> Result<(TrustGrant, bool)> {
        let me = self.client.require_address()?.clone();
        if peer == &me || peer.is_host() {
            return Err(Error::invalid("trust is granted to another account"));
        }
        self.revoke(peer).await?;
        let mut scopes = scopes.to_vec();
        if !scopes.contains(&TrustScope::Reach) {
            scopes.push(TrustScope::Reach);
        }
        let grant = TrustGrant::create(&me, peer, &scopes, expires, self.signing_key()?);
        // Another device may grant the peer at the same moment. The newest grant is kept, an older one it replaces is revoked,
        // and only a grant that is kept is sent, so every grant the peer holds has a record some device can revoke
        let encoded = msgpack(&grant)?;
        let mut replaced = None;
        let written = self
            .client
            .sync()
            .update(ISSUED, &peer.to_string(), |current| {
                let stored = current.and_then(|v| unpack::<TrustGrant>(v).ok());
                replaced = stored.clone().filter(|s| s.issued <= grant.issued);
                if replaced.is_none() && stored.is_some() {
                    current.map(<[u8]>::to_vec)
                } else {
                    Some(encoded.clone())
                }
            })
            .await?;
        if let Some(replaced) = replaced {
            self.add_revocation(&replaced.grant_uuid).await?;
        }
        match written {
            Some(w) if w != encoded => Ok((unpack(&w)?, false)),
            _ => Ok((grant, true)),
        }
    }

    /// Revokes the grant issued to a peer; `false` if there was none.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written. Recording the revocation fails as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn revoke(&self, peer: &PeerAddress) -> Result<bool> {
        let Some(issued) = self.issued(peer).await? else {
            return Ok(false);
        };
        self.add_revocation(&issued.grant_uuid).await?;
        self.client.sync().delete(ISSUED, &peer.to_string()).await?;
        Ok(true)
    }

    /// Adds a grant's or a pass's id to the account's revocation list, signed and chained, unless it is there already.
    pub(super) async fn add_revocation(&self, grant_uuid: &uuid::Uuid) -> Result<()> {
        {
            let mut lists = self.state().lists.lock().await;
            for attempt in 1.. {
                let log = self.load_list(&mut lists, false).await?;
                if log.is_revoked(grant_uuid) {
                    break;
                }
                let entry = RelationshipEntry::create(
                    &self.client.require_account_origin()?,
                    log.head().as_ref(),
                    RelationshipEntryType::Revoke,
                    None,
                    Some(*grant_uuid),
                    self.signing_key()?,
                );
                if self.append(&mut lists, false, entry, attempt).await? {
                    break;
                }
            }
        }
        Ok(())
    }

    /// The grant issued to a peer.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn issued(&self, peer: &PeerAddress) -> Result<Option<TrustGrant>> {
        self.client
            .sync()
            .get(ISSUED, &peer.to_string())
            .await?
            .map(|v| unpack(&v))
            .transpose()
    }

    /// The grant a peer issued to this account.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn held(&self, peer: &PeerAddress) -> Result<Option<TrustGrant>> {
        Ok(self.held_pass(peer).await?.and_then(|p| p.grant))
    }

    /// The contact pass a peer handed this account, with its grant.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn held_pass(&self, peer: &PeerAddress) -> Result<Option<ReachPass>> {
        self.client
            .sync()
            .get(GRANTS, &peer.to_string())
            .await?
            .map(|v| unpack(&v))
            .transpose()
    }

    /// The reach pass this account holds of a peer: the contact pass the peer handed it, or else a link pass from a
    /// contact link it opened.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn reach_pass(&self, peer: &PeerAddress) -> Result<Option<ReachPass>> {
        if let Some(held) = self.held_pass(peer).await? {
            return Ok(Some(held));
        }
        self.client
            .sync()
            .get(PASSES, &peer.to_string())
            .await?
            .map(|v| unpack(&v))
            .transpose()
    }

    /// Notes a pass somebody in a thread or space handed on, so the account can be looked up.
    pub(crate) fn lend(&self, peer: &PeerAddress, pass: Option<&ReachPass>) {
        let Some(pass) = pass.filter(|_| Some(peer) != self.client.address()) else {
            return;
        };
        let mut lent = self.state().lent.locked();
        if lent.len() >= MAX_LENT {
            lent.clear();
        }
        lent.insert(peer.clone(), pass.clone());
    }

    /// The pass to show when looking an account up: one it gave this account, else one others handed on.
    ///
    /// # Errors
    ///
    /// Fails when the sync store cannot be read.
    pub async fn shown_pass(&self, peer: &PeerAddress) -> Result<Option<ReachPass>> {
        let own = self.reach_pass(peer).await?;
        Ok(own.or_else(|| self.state().lent.locked().get(peer).cloned()))
    }

    /// The pass the members of a private space get to reach this account, limited to the space.
    ///
    /// # Errors
    ///
    /// Fails when the reach key or the sync store cannot be read.
    pub async fn space_pass(&self, space: &SpaceAddress) -> Result<Option<ReachPass>> {
        let reach = self.client.get_reach().await?;
        let make = |uuid| ReachPass::create(&reach.key, ReachPassType::Link, uuid, None);
        let sync = self.client.sync();
        let name = space.to_string();
        let held = match sync.get(SPACE_PASSES, &name).await? {
            Some(held) => held,
            None => {
                let made = msgpack(&make(crate::crypto::uuid_v7()))?;
                let keep = |c: Option<&[u8]>| Some(c.map_or_else(|| made.clone(), <[u8]>::to_vec));
                let kept = sync.update(SPACE_PASSES, &name, keep).await?;
                kept.unwrap_or(made)
            }
        };
        Ok(make(unpack::<ReachPass>(&held)?.pass_uuid).for_space())
    }

    /// Voids the pass a private space's members got, when this account leaves it.
    ///
    /// # Errors
    ///
    /// Fails when the revocation list or the sync store cannot be written.
    pub async fn revoke_space_pass(&self, space: &SpaceAddress) -> Result<()> {
        let name = space.to_string();
        if let Some(held) = self.client.sync().get(SPACE_PASSES, &name).await? {
            self.add_revocation(&unpack::<ReachPass>(&held)?.pass_uuid)
                .await?;
            self.client.sync().delete(SPACE_PASSES, &name).await?;
        }
        Ok(())
    }

    /// Whether a delivery came with a pass limited to a thread or space it does not belong to.
    ///
    /// # Errors
    ///
    /// Fails when the sync store cannot be read.
    pub async fn is_out_of_scope(
        &self,
        item: &InboxItem,
        summary: &MessageSummary,
    ) -> Result<bool> {
        let Some(scope) = item.pass_scope else {
            return Ok(false);
        };
        for (space, held) in self.client.sync().get_all(SPACE_PASSES).await? {
            let held: ReachPass = unpack(&held)?;
            if Some(held.pass_uuid) == item.pass_uuid {
                let allowed = matches!(
                    summary.kind,
                    InboxMessageType::BoardInvite
                        | InboxMessageType::ChatInvite
                        | InboxMessageType::Alert
                );
                return Ok(!allowed
                    || scope != ReachPass::scope_of(&held.pass_uuid)
                    || summary.thread_uuid != Some(SpaceAddress::parse(&space)?.alert_thread()));
            }
        }
        let mail = matches!(
            summary.kind,
            InboxMessageType::Mail | InboxMessageType::Receipt
        );
        let thread = summary.thread_uuid.as_ref().map(ReachPass::scope_of);
        Ok(!mail || thread != Some(scope))
    }

    /// Signs the grants a revoked session signed anew, so the contacts that hold them keep a valid pass.
    ///
    /// # Errors
    ///
    /// Fails when the relationship lists or the sync store cannot be written.
    pub async fn reissue_grants_of(&self, session_key: &TypedKey) -> Result<()> {
        if session_key == self.signing_key()?.public_key() {
            return Ok(());
        }
        for value in self.client.sync().get_all(ISSUED).await?.values() {
            let issued: TrustGrant = unpack(value)?;
            if &issued.signer == session_key && (issued.expires == 0 || issued.expires > now_ms()) {
                self.grant(&issued.grantee, &scopes_of(&issued), issued.expires)
                    .await?;
            }
        }
        Ok(())
    }

    /// Voids every pass this account handed out: its contact links go, and each contact is sent a new pass at once, so
    /// only who holds an old one any other way can't reach the account anymore. A failure on the way leaves some contacts
    /// without a pass until this runs again.
    ///
    /// # Errors
    ///
    /// Fails when the reach key, the relationship lists or the sync store cannot be written, or a pass cannot be sent.
    pub async fn void_passes(&self) -> Result<()> {
        self.client.set_reach_key(None).await?;
        for link in self.links().await? {
            self.revoke_link(&link.pass.pass_uuid).await?;
        }
        for value in self.client.sync().get_all(ISSUED).await?.values() {
            let issued: TrustGrant = unpack(value)?;
            if issued.expires == 0 || issued.expires > now_ms() {
                self.grant(&issued.grantee, &scopes_of(&issued), issued.expires)
                    .await?;
            }
        }
        Ok(())
    }

    /// The head of a peer's log this account pinned (a contact) or cached, which shows the peer's server that this
    /// account knew the peer already.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn known_head(&self, peer: &PeerAddress) -> Result<Option<AccountLogHead>> {
        let known = self.get(peer).await?.and_then(|c| c.account_id);
        let cached = || {
            let entry = self.state().peers.get(peer)?;
            entry.state.account_id().map(|id| Bytes(id.to_vec()))
        };
        Ok(known
            .or_else(cached)
            .map(|hash| AccountLogHead { seq: 0, hash }))
    }
}
