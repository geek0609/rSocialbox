//! Contact requests, contact links and the grants they carry.

use super::{Contacts, GRANTS, ISSUED, LINKS, PASS_REISSUE_INTERVAL_MS, PASSES, msgpack, unpack};
use crate::client::inbox::MailboxEntry;
use crate::crypto::TypedKey;
use crate::error::{Error, Result};
use crate::objects::{
    AccountState, ContactLink, ContactRequest, GrantStatus, InboxMessageType, PeerAddress,
    ReachPass, ReachPassType, TrustGrant,
};
use crate::params;
use crate::protocol::{constant, method, now_ms};

impl<'a> Contacts<'a> {
    /// Asks someone to accept mail from this account, with an optional note (at most 500 characters). The request
    /// carries this account's reach pass, so accepting it lets both write to each other.
    ///
    /// # Errors
    ///
    /// Fails when the note is too long, a pass cannot be made, or as [`Inbox::send`](crate::client::Inbox::send) does.
    pub async fn request(&self, address: &PeerAddress, note: Option<&str>) -> Result<()> {
        if self.client.require_address()? == address || address.is_host() || address.is_bot() {
            return Err(Error::invalid("contact requests go to other people"));
        }
        if note.is_some_and(|n| crate::objects::utf16_len(n) > constant::CONTACT_REQUEST_MAX_NOTE) {
            return Err(Error::invalid(format!(
                "the note is longer than {} characters",
                constant::CONTACT_REQUEST_MAX_NOTE
            )));
        }
        // asking again hands the same pass, so repeated requests never pile up revocations
        let grant = match self.issued(address).await? {
            Some(held) => held,
            None => self.issue(address, &[], 0).await?.0,
        };
        let pass = self.pass_of(&grant).await?;
        let origin = self.client.origin_of(address.domain()).await?;
        origin
            .call_bool(
                method::INBOX_REQUEST,
                params! {"recipient" => address, "pass" => pass, "note" => note},
            )
            .await
            .map(|_| ())
    }

    /// The contact requests waiting for an answer.
    pub async fn list_requests(&self) -> Vec<MailboxEntry> {
        let entries = self.client.inbox().list_entries().await;
        entries
            .into_iter()
            .filter(|e| {
                e.verification.is_verified()
                    && e.summary
                        .as_ref()
                        .is_some_and(|s| s.kind == InboxMessageType::ContactRequest)
            })
            .collect()
    }

    /// Reads a contact request, `None` for anything else. Who asks is the grantor of the pass, once accepting checked it.
    ///
    /// # Errors
    ///
    /// Fails when the message cannot be opened.
    pub async fn open_request(&self, entry: &MailboxEntry) -> Result<Option<ContactRequest>> {
        let home = PeerAddress::host(self.client.require_address()?.domain())?;
        let genuine = entry.verification.is_verified()
            && entry
                .summary
                .as_ref()
                .is_some_and(|s| s.kind == InboxMessageType::ContactRequest)
            && entry.stamp.as_ref().is_some_and(|s| s.sender == home);
        if !genuine {
            return Ok(None);
        }
        match self.client.inbox().open(entry).await {
            Err(e) if e.is_transport_failure() => Err(e),
            opened => Ok(opened
                .ok()
                .and_then(|m| m.message.content_as::<ContactRequest>().ok())
                .filter(|r| r.pass.grant.is_some())),
        }
    }

    /// Accepts a contact request: takes the requester's pass, adds them and hands them one back. `None` when the
    /// request does not hold. Either way it leaves the mailbox.
    ///
    /// # Errors
    ///
    /// Fails when the entry is not a contact request, its pass does not check, or the sync store cannot be written.
    pub async fn accept_request(&self, entry: &MailboxEntry) -> Result<Option<PeerAddress>> {
        let mut accepted = None;
        if let Some(request) = self.open_request(entry).await?
            && let Some(grant) = &request.pass.grant
            && !self.is_blocked(&grant.grantor).await?
            && self
                .accept_grant(&grant.grantor, &request.pass, Some(&grant.signer))
                .await?
        {
            accepted = Some(grant.grantor.clone());
        }
        self.client
            .inbox()
            .delete_for_good(std::slice::from_ref(entry))
            .await?;
        if let Some(requester) = &accepted {
            self.remember(requester).await?;
            if self.issued(requester).await?.is_none() {
                self.grant(requester, &[], 0).await?;
            }
        }
        Ok(accepted)
    }

    /// Declines a contact request; the requester is not told.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written.
    pub async fn decline_request(&self, entry: &MailboxEntry) -> Result<()> {
        self.client
            .inbox()
            .delete_for_good(std::slice::from_ref(entry))
            .await
    }

    /// Makes a contact link, kept in sealed `core.links` so any device can list and revoke it.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written.
    pub async fn create_link(&self) -> Result<ContactLink> {
        let address = self.client.require_address()?.clone();
        let reach = self.client.get_reach().await?;
        let pass = ReachPass::create(
            &reach.key.0,
            ReachPassType::Link,
            crate::crypto::uuid_v7(),
            None,
        );
        self.client
            .sync()
            .put(LINKS, &pass.pass_uuid.to_string(), msgpack(&pass)?)
            .await?;
        Ok(ContactLink { address, pass })
    }

    /// The contact links this account made and did not revoke.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn links(&self) -> Result<Vec<ContactLink>> {
        let address = self.client.require_address()?.clone();
        self.client
            .sync()
            .get_all(LINKS)
            .await?
            .values()
            .map(|v| {
                Ok(ContactLink {
                    address: address.clone(),
                    pass: unpack(v)?,
                })
            })
            .collect()
    }

    /// Revokes a contact link; `false` if this account did not make it.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written.
    pub async fn revoke_link(&self, pass_uuid: &uuid::Uuid) -> Result<bool> {
        if self
            .client
            .sync()
            .get(LINKS, &pass_uuid.to_string())
            .await?
            .is_none()
        {
            return Ok(false);
        }
        self.add_revocation(pass_uuid).await?;
        self.client
            .sync()
            .delete(LINKS, &pass_uuid.to_string())
            .await?;
        Ok(true)
    }

    /// Opens a contact link someone shared: keeps its pass and adds the account, since following a link is choosing to
    /// know someone.
    ///
    /// # Errors
    ///
    /// Fails when the link's account cannot be resolved, its pass does not check, or the sync store cannot be written.
    pub async fn open_link(&self, link: &ContactLink) -> Result<AccountState> {
        if self.client.address() == Some(&link.address) {
            return Err(Error::invalid("the link is this account's own"));
        }
        self.client
            .sync()
            .put(PASSES, &link.address.to_string(), msgpack(&link.pass)?)
            .await?;
        self.remember(&link.address).await
    }

    /// Checks the pass a delivery came with against its sealed sender. A contact pass this account handed another peer
    /// was leaked, so it is revoked by handing that peer a new grant; `true` when the pass was another peer's.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written.
    pub async fn take_misused_pass(
        &self,
        pass_uuid: &uuid::Uuid,
        sender: &PeerAddress,
    ) -> Result<bool> {
        for value in self.client.sync().get_all(ISSUED).await?.values() {
            let issued: TrustGrant = unpack(value)?;
            if &issued.grant_uuid == pass_uuid {
                if &issued.grantee == sender {
                    return Ok(false);
                }
                // A grantee that keeps leaking its pass gets a new one at most once a day, so a leak cannot grow the
                // revocation list or the outbox at the rate of deliveries. The user's next interaction hands one
                if now_ms() - issued.issued < PASS_REISSUE_INTERVAL_MS {
                    Box::pin(self.revoke(&issued.grantee)).await?;
                    return Ok(true);
                }
                let scopes = super::trust::scopes_of(&issued);
                Box::pin(self.grant(&issued.grantee, &scopes, issued.expires)).await?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Keeps a contact pass received from its grantor, when its grant is valid and newer than the one held. `signer` is
    /// the session key that signed the delivery, which lets a grantor that is not discoverable be read.
    ///
    /// # Errors
    ///
    /// Fails when the grant does not check, or the sync store cannot be written.
    pub async fn accept_grant(
        &self,
        grantor: &PeerAddress,
        pass: &ReachPass,
        signer: Option<&TypedKey>,
    ) -> Result<bool> {
        let me = self.client.require_address()?;
        let Some(grant) = pass
            .grant
            .as_ref()
            .filter(|_| pass.is_well_formed() && pass.pass_type == ReachPassType::Contact)
        else {
            return Ok(false);
        };
        let valid = &grant.grantor == grantor
            && &grant.grantee == me
            && grant.check(
                &self.resolve_with(grantor, true, signer).await?,
                now_ms(),
                constant::MAX_CLOCK_SKEW_MS,
            ) == GrantStatus::Valid;
        if !valid {
            return Ok(false);
        }
        // The newest grant of a grantor is kept, also when another device took one meanwhile
        let encoded = msgpack(pass)?;
        let written = self
            .client
            .sync()
            .update(GRANTS, &grantor.to_string(), |current| {
                let stored = current
                    .and_then(|v| unpack::<ReachPass>(v).ok())
                    .and_then(|p| p.grant);
                if stored.is_none_or(|s| s.issued <= grant.issued) {
                    Some(encoded.clone())
                } else {
                    current.map(<[u8]>::to_vec)
                }
            })
            .await?;
        Ok(written.as_ref() == Some(&encoded))
    }
}
