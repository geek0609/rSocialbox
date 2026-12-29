//! Contact cards, and following accounts that moved.

use super::resolve::advance;
use super::{CONTACT_MIME, Contacts, held};
use crate::encoding::Bytes;
use crate::error::{Error, Result, VerificationReason};
use crate::files::{FileKey, SocialboxFile};
use crate::objects::{
    AccountLogEntry, AccountState, Address, Contact, ContactCard, ContactTrust, FileReference,
    PeerAddress,
};
use crate::protocol::now_ms;

impl<'a> Contacts<'a> {
    /// Follows a contact that moved to another server. The log must be of the account the contact pinned (the same
    /// account id, extending or overriding the pin); the contact is then renamed to the new address, keeping everything
    /// the user set, and a blocked account stays blocked at its new address. `None` if no contact held any of the log's
    /// addresses.
    ///
    /// # Errors
    ///
    /// Fails when the log does not show a move from the contact's address, or the new address cannot be resolved.
    pub async fn follow_move(&self, log: &[AccountLogEntry]) -> Result<Option<Contact>> {
        let Some(first) = log.first() else {
            return Ok(None);
        };
        let state = AccountState::replay(first.address.clone(), log)?;
        let now = state.address().clone();
        let account_id = state.account_id().map(|id| Bytes(id.to_vec()));
        let mut former = held(&state);
        for known in self.list().await? {
            if known.account_id.is_some()
                && known.account_id == account_id
                && !former.contains(&known.address)
            {
                former.push(known.address);
            }
        }
        former.retain(|a| *a != now);
        for old in former {
            let Some(contact) = self.get(&old).await? else {
                continue;
            };
            // another account that once held the address is not the contact, whose account was deleted, not moved
            if contact.account_id.is_some() && contact.account_id != account_id {
                continue;
            }
            if let Some(pins) = &contact.pins
                && !self
                    .client
                    .is_accepted(&state, pins, self.client.get_receipts(&now, None))
                    .await?
            {
                return Err(Error::verification(
                    VerificationReason::KeyChanged,
                    format!("the account key of {old} changed"),
                ));
            }
            let moved = Contact {
                address: now.clone(),
                account_key: state.account_key().cloned(),
                pins: Some(advance(&contact, &state, now_ms())),
                updated: now_ms(),
                account_id: account_id.clone(),
                addresses: held(&state),
                replaced: 0,
                gone: 0,
                ..contact.clone()
            };
            self.put(&moved).await?;
            self.delete(&old).await?;
            self.rename_in_groups(&old, &now).await?;
            if contact.trust == ContactTrust::Blocked {
                self.block(&now).await?;
            }
            return Ok(Some(moved));
        }
        Ok(None)
    }

    /// Where an address lives now, through the address histories this account knows: its own and its contacts'. An
    /// address nobody known held is where it says.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn current_address(&self, address: &PeerAddress) -> Result<PeerAddress> {
        // anonymous and host sessions know no histories, so every address is where it says
        let Some(me) = self.client.address().filter(|a| !a.is_host()) else {
            return Ok(address.clone());
        };
        if me != address && self.client.own_log().iter().any(|e| &e.address == address) {
            return Ok(me.clone());
        }
        Ok(self
            .list()
            .await?
            .into_iter()
            .find(|c| c.addresses.contains(address))
            .map_or_else(|| address.clone(), |c| c.address))
    }

    /// The host that serves a file now, following its owner's moves.
    ///
    /// # Errors
    ///
    /// Fails when the contacts cannot be read.
    pub async fn current_host(&self, reference: &FileReference) -> Result<String> {
        Ok(match reference.address() {
            Some(Address::Peer(owner)) => self.current_address(&owner).await?.domain().to_owned(),
            _ => reference.host().to_owned(),
        })
    }

    /// A contact card of an account.
    ///
    /// # Errors
    ///
    /// Fails when the account cannot be resolved, as [`Contacts::resolve`](crate::client::Contacts::resolve) does.
    pub async fn card(&self, address: &PeerAddress) -> Result<ContactCard> {
        let state = self.resolve(address).await?;
        let contact = self.get(address).await?;
        Ok(ContactCard {
            address: address.clone(),
            account_key: state.account_key().cloned().ok_or_else(|| {
                Error::verification(
                    VerificationReason::LogInvalid,
                    format!("{address} has no account log"),
                )
            })?,
            log_seq: state.seq(),
            log_hash: Bytes(state.hash().to_vec()),
            display_name: contact.and_then(|c| c.display_name),
        })
    }

    /// A `socialbox/contact` file of an account's card.
    ///
    /// # Errors
    ///
    /// Fails when the account cannot be resolved, as [`Contacts::resolve`](crate::client::Contacts::resolve) does. Or
    /// when the file does not encode.
    pub async fn export_card(
        &self,
        address: &PeerAddress,
        password: Option<&str>,
    ) -> Result<Vec<u8>> {
        let locks: Vec<_> = password
            .map(|p| FileKey::Password(p.into()))
            .into_iter()
            .collect();
        SocialboxFile::of(CONTACT_MIME, vec![], &self.card(address).await?)?.to_bytes(&locks)
    }

    /// Imports a contact file.
    ///
    /// # Errors
    ///
    /// Fails when the bytes are not a contact file, or as [`Self::accept_card`] does.
    pub async fn import_card(&self, bytes: &[u8], password: Option<&str>) -> Result<Contact> {
        let key = password.map(|p| FileKey::Password(p.into()));
        let card: ContactCard = SocialboxFile::from_bytes(bytes, key.as_ref())?
            .require(CONTACT_MIME)?
            .object()?;
        self.accept_card(&card).await
    }

    /// Accepts a contact card checked against the account's own log.
    ///
    /// # Errors
    ///
    /// Fails when the card does not match the account's log, or the sync store cannot be written.
    pub async fn accept_card(&self, card: &ContactCard) -> Result<Contact> {
        if !card.is_well_formed() {
            return Err(Error::invalid("the contact card is malformed"));
        }
        let state = self.client.resolve_account_state(&card.address).await?;
        if state.account_key() != Some(&card.account_key)
            || !state.extends_head(card.log_seq, &card.log_hash)
        {
            return Err(Error::verification(
                VerificationReason::NotGenuine,
                format!(
                    "the contact card does not match {}'s own account log",
                    card.address
                ),
            ));
        }
        let known = self.get(&card.address).await?.is_some();
        let contact = self.pin(&state).await?;
        self.state().peers.observe(state);
        if known || card.display_name.is_none() {
            return Ok(contact);
        }
        let now = now_ms();
        let named = self
            .change(&card.address, |current| {
                Ok(current.map(|c| {
                    if c.display_name.is_some() {
                        c
                    } else {
                        Contact {
                            display_name: card.display_name.clone(),
                            updated: now,
                            ..c
                        }
                    }
                }))
            })
            .await?;
        Ok(named.unwrap_or(contact))
    }
}
