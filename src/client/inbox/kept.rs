//! Messages kept on the device after the server let them go.

use super::{
    Inbox, MailboxEntry, MessageVerification, OpenedMessage, VerificationStatus, entry_of, is_kept,
};
use crate::client::spaces::was_session;
use crate::crypto::hash;
use crate::crypto::inbox as ic;
use crate::error::{Error, Result, StandardError, VerificationReason};
use crate::objects::{
    AccountState, Alias, AliasRole, InboxCategory, InboxItem, InboxMessageType, InboxStamp,
    MailContent, Message, MessageSummary, PeerAddress, Shareable, ShareableType, Signed, Standing,
};
use crate::protocol::{constant, now_ms};
use std::collections::HashSet;
use uuid::Uuid;

impl Inbox<'_> {
    /// The messages this device kept that the server no longer lists, newest first (empty without a local history).
    ///
    /// # Errors
    ///
    /// Fails when the local history cannot be read.
    pub async fn list_kept_entries(&self) -> Result<Vec<MailboxEntry>> {
        let Some(history) = self.client.history() else {
            return Ok(vec![]);
        };
        let listed: HashSet<Uuid> = self
            .client
            .inner
            .inbox
            .mailbox
            .lock()
            .await
            .entries
            .iter()
            .map(|(_, e)| e.item.delivery_uuid)
            .collect();
        let mut kept: Vec<MailboxEntry> = history
            .all_mail()?
            .iter()
            .filter(|f| {
                f.stamp
                    .as_ref()
                    .is_some_and(|s| !listed.contains(&s.delivery_uuid))
            })
            .map(entry_of)
            .collect::<Result<_>>()?;
        kept.sort_by_key(|e| std::cmp::Reverse(e.item.received));
        Ok(kept)
    }

    pub(super) async fn finish(
        &self,
        entry: &MailboxEntry,
        stamp: &InboxStamp,
        summary: &MessageSummary,
        mut message: Message,
    ) -> Result<OpenedMessage> {
        let me = self.client.require_address()?;
        let sender = &stamp.sender;
        let addressed = sender == me
            || message.to.contains(me)
            || message.cc.contains(me)
            || message.bcc.contains(me);
        if message.message_uuid != stamp.message_uuid
            || &message.from != sender
            || message.kind != summary.kind
            || !addressed
        {
            return Err(Error::crypto(
                "the message does not match what its sender signed",
            ));
        }
        if let Some(pass_uuid) = entry
            .item
            .pass_uuid
            .filter(|_| sender != me && entry.item.pass_scope.is_none())
        {
            // a contact pass is its holder's alone, so mail with someone else's is not opened and the pass is revoked
            if Box::pin(self.client.contacts().take_misused_pass(&pass_uuid, sender)).await? {
                return Err(Error::crypto(
                    "the message came with a contact pass given to someone else",
                ));
            }
        }
        if message.aliases.len() > constant::MAX_ALIASES
            || message.aliases.iter().any(|a| !a.is_well_formed())
        {
            return Err(Error::crypto("the message's aliases are malformed"));
        }
        if !Alias::may_use(sender) {
            // only bots and hosts speak for aliases, so anyone else's are dropped, except whom a message to a bot is for
            let bot = me.is_bot();
            message
                .aliases
                .retain(|a| bot && matches!(a.role, AliasRole::To | AliasRole::Cc));
        }
        // shareables are inert: malformed ones, and any whose files are not the sender's own, are dropped
        let items: Vec<Shareable> = message
            .items
            .iter()
            .filter(|i| i.is_well_formed() && i.references().iter().all(|r| r.is_at(&sender)))
            .cloned()
            .collect();
        let attachments = items
            .iter()
            .filter(|i| i.kind == ShareableType::File)
            .filter_map(|i| i.file.clone())
            .collect();
        let mail = if message.kind == InboxMessageType::Mail {
            message.content_as::<MailContent>().ok()
        } else {
            None
        };
        if message.kind == InboxMessageType::Mail
            && sender != me
            && !sender.is_host()
            && entry.verification.is_verified()
            && !is_kept(entry)
        {
            // opening mail someone wrote to the user is a direct interaction, so they join the address book
            self.client.contacts().remember(sender).await?;
        }
        Ok(OpenedMessage {
            entry: self.attest(entry, message.standing.as_ref()).await,
            message,
            mail,
            attachments,
            items,
        })
    }

    /// Checks a deleted account's mail again, with the standing it brought along.
    async fn attest(&self, entry: &MailboxEntry, standing: Option<&Standing>) -> MailboxEntry {
        let mut entry = entry.clone();
        let held = &entry.verification;
        let created_since = held.status == VerificationStatus::Invalid && held.log_seq >= 0;
        let (Some(standing), Some(stamp)) = (standing, &entry.stamp) else {
            return entry;
        };
        if held.status != VerificationStatus::AccountGone && !created_since {
            return entry;
        }
        let standings = std::slice::from_ref(standing);
        let (sender, signer) = (&stamp.sender, &stamp.signer);
        if let Ok(true) = was_session(self.client, standings, sender, signer, stamp.time).await {
            entry.verification = MessageVerification::of(
                VerificationStatus::Deleted,
                "the sender's account is gone, and its server vouched for the key while it existed",
                Some(signer),
                held.log_seq,
            );
        }
        entry
    }

    /// Checks a message again, after what kept it from being checked may have passed.
    ///
    /// # Errors
    ///
    /// Fails on an anonymous session.
    pub async fn recheck(&self, entry: &MailboxEntry) -> Result<MailboxEntry> {
        let me = self.client.require_address()?;
        Ok(self.open_entry(me, entry.item.clone()).await)
    }

    pub(super) async fn open_entry(&self, me: &PeerAddress, item: InboxItem) -> MailboxEntry {
        let opened = async {
            let key = item
                .key
                .as_ref()
                .ok_or_else(|| Error::crypto("no message key"))?;
            let summary = item
                .summary
                .as_ref()
                .ok_or_else(|| Error::crypto("no summary"))?;
            let message_key = ic::open_key(
                me,
                &item.delivery_uuid,
                item.generation,
                key,
                &self.client.encryption_key_pair(item.generation).await?,
            )?;
            let opened = ic::open_summary(&message_key, &item.delivery_uuid, summary)?;
            Ok::<_, Error>((message_key, opened))
        }
        .await;
        match opened {
            Err(e) => MailboxEntry {
                item,
                summary: None,
                stamp: None,
                message_key: None,
                verification: MessageVerification::invalid(
                    format!("the message does not open: {e}"),
                    None,
                ),
            },
            Ok((message_key, opened)) => {
                let verification = self.verify(me, &item, &opened).await;
                MailboxEntry {
                    item,
                    summary: Some(opened.summary),
                    stamp: Some(opened.stamp),
                    message_key: Some(message_key),
                    verification,
                }
            }
        }
    }

    async fn verify(
        &self,
        me: &PeerAddress,
        item: &InboxItem,
        opened: &ic::OpenedSummary,
    ) -> MessageVerification {
        self.check(me, item, opened)
            .await
            .unwrap_or_else(|failed| failed)
    }

    /// The checks in order; the first that fails is the outcome.
    async fn check(
        &self,
        me: &PeerAddress,
        item: &InboxItem,
        opened: &ic::OpenedSummary,
    ) -> Checked<MessageVerification> {
        let stamp = &opened.stamp;
        check_stamp(me, item, opened)?;
        if stamp.is_from_host() {
            return self.check_host(stamp, &opened.summary).await;
        }
        let state = self.sender_state(me, stamp).await?;
        check_session(item, stamp, &state)?;
        self.check_transparency(me, stamp, &state).await?;
        self.check_pins(me, stamp, &state).await?;
        Ok(MessageVerification {
            status: VerificationStatus::Verified,
            reason: None,
            signer: Some(stamp.signer.clone()),
            log_seq: state.seq(),
        })
    }

    /// Hosts sign with a host key of their domain, and send only what hosts send.
    async fn check_host(
        &self,
        stamp: &InboxStamp,
        summary: &MessageSummary,
    ) -> Checked<MessageVerification> {
        let signer = Some(&stamp.signer);
        if !matches!(
            summary.kind,
            InboxMessageType::Notification
                | InboxMessageType::Alert
                | InboxMessageType::ContactRequest
        ) {
            return Err(MessageVerification::invalid(
                "hosts send notifications, alerts and contact requests only",
                signer,
            ));
        }
        match self
            .client
            .resolver()
            .is_trusted_key(stamp.sender.domain(), &stamp.signer)
            .await
        {
            Ok(true) => Ok(MessageVerification {
                status: VerificationStatus::Verified,
                reason: None,
                signer: signer.cloned(),
                log_seq: -1,
            }),
            Ok(false) => Err(MessageVerification::invalid(
                format!("not signed by a host key of {}", stamp.sender.domain()),
                signer,
            )),
            Err(e) => Err(MessageVerification::unavailable(e.to_string(), signer)),
        }
    }

    /// The sender's account as its verified log shows it.
    async fn sender_state(&self, me: &PeerAddress, stamp: &InboxStamp) -> Checked<AccountState> {
        let signer = Some(&stamp.signer);
        let state = if &stamp.sender == me {
            self.client.resolve_own_state().await
        } else {
            self.client
                .contacts()
                .resolve_with(&stamp.sender, false, signer)
                .await
        };
        match state {
            Ok(s) => Ok(s),
            Err(Error::Verification {
                reason:
                    reason @ (VerificationReason::KeyChanged | VerificationReason::AccountReplaced),
                message,
            }) => Err(MessageVerification {
                status: if reason == VerificationReason::AccountReplaced {
                    VerificationStatus::AccountReplaced
                } else {
                    VerificationStatus::KeyChanged
                },
                reason: Some(message),
                signer: signer.cloned(),
                log_seq: -1,
            }),
            Err(e) if e.is(StandardError::PeerNotFound) => {
                let gone = VerificationStatus::AccountGone;
                Err(MessageVerification::of(gone, e.to_string(), signer, -1))
            }
            Err(e) => Err(MessageVerification::unavailable(e.to_string(), signer)),
        }
    }

    /// Whether the sender's and this account's servers show everyone the same logs.
    async fn check_transparency(
        &self,
        me: &PeerAddress,
        stamp: &InboxStamp,
        state: &AccountState,
    ) -> Checked<()> {
        let signer = Some(&stamp.signer);
        let transparency = self.client.transparency();
        let disagreement = match transparency
            .disagreement(&stamp.sender, stamp.witness.as_ref(), state)
            .await
        {
            Ok(disagreement) => disagreement,
            Err(e) => {
                let status = VerificationStatus::Unavailable;
                return Err(MessageVerification::of(
                    status,
                    e.to_string(),
                    signer,
                    state.seq(),
                ));
            }
        };
        let domain = stamp.sender.domain();
        let mut forked = transparency.conflict(domain).is_some();
        if let Some(reason) = disagreement {
            for domain in [domain, me.domain()] {
                forked |= transparency.compare_again(domain).await.is_some();
            }
            if !forked {
                let status = VerificationStatus::WitnessInvalid;
                return Err(MessageVerification::of(status, reason, signer, state.seq()));
            }
        }
        if forked {
            return Err(MessageVerification::of(
                VerificationStatus::Forked,
                "a domain of this message signed two transparency histories that cannot both be true",
                signer,
                state.seq(),
            ));
        }
        transparency.compare_if_due(domain);
        Ok(())
    }

    /// Whether the address is still the account, with the keys, seen before.
    async fn check_pins(
        &self,
        me: &PeerAddress,
        stamp: &InboxStamp,
        state: &AccountState,
    ) -> Checked<()> {
        let signer = Some(&stamp.signer);
        // what cannot be checked now is not verified
        let unread = |e: Error| {
            MessageVerification::unavailable(format!("the contact could not be read: {e}"), signer)
        };
        let contacts = self.client.contacts();
        if &stamp.sender != me && contacts.is_replaced(&stamp.sender).await.map_err(unread)? {
            return Err(MessageVerification {
                status: VerificationStatus::AccountReplaced,
                reason: Some(
                    "another account holds the sender's address than the one seen before".into(),
                ),
                signer: signer.cloned(),
                log_seq: state.seq(),
            });
        }
        if &stamp.sender != me
            && contacts
                .is_key_changed(&stamp.sender)
                .await
                .map_err(unread)?
        {
            return Err(MessageVerification {
                status: VerificationStatus::KeyChanged,
                reason: Some("the sender's account log changed since it was last seen".into()),
                signer: signer.cloned(),
                log_seq: state.seq(),
            });
        }
        Ok(())
    }
}

/// The outcome of a check, or the verification of a message that failed it.
type Checked<T> = std::result::Result<T, MessageVerification>;

/// Whether the stamp is signed, covers this delivery, and the server filed the delivery as what was signed.
fn check_stamp(me: &PeerAddress, item: &InboxItem, opened: &ic::OpenedSummary) -> Checked<()> {
    let (stamp, summary) = (&opened.stamp, &opened.summary);
    let signer = Some(&stamp.signer);
    if !stamp.verify_signature() {
        return Err(MessageVerification::invalid(
            "the stamp is not signed",
            None,
        ));
    }
    if &stamp.recipient != me
        || item.delivery_uuid != stamp.delivery_uuid
        || hash(&opened.encoded).as_slice() != stamp.summary_sha256.as_slice()
        || stamp.sender != summary.from
        || Some(stamp.message_uuid) != summary.message_uuid
        || stamp.time != summary.time
    {
        return Err(MessageVerification::invalid(
            "the stamp does not cover this delivery",
            signer,
        ));
    }
    // alerts come over anonymous sessions, so nobody vouches for where they are from
    let anonymous = item.category == Some(InboxCategory::Alert)
        && item.origin.as_ref().is_none_or(String::is_empty);
    if !anonymous && item.origin.as_deref() != Some(stamp.sender.domain()) {
        return Err(MessageVerification::invalid(
            format!(
                "delivered by {}, not by the sender's domain",
                item.origin.as_deref().unwrap_or("?")
            ),
            signer,
        ));
    }
    // the clear bot flag the servers filtered by must tell the truth about the signed sender
    if item.bot != stamp.sender.is_bot() {
        let reason = if item.bot {
            "delivered as from a bot, but the sender is not one"
        } else {
            "delivered as from a person, but the sender is a bot"
        };
        return Err(MessageVerification::invalid(reason, signer));
    }
    // the category the server filed it as must be the signed category, which must be its type's category
    if Some(stamp.category) != item.category
        || (summary.kind != InboxMessageType::Unknown && stamp.category != summary.kind.category())
    {
        return Err(MessageVerification::invalid(
            "delivered as another category than its type's",
            signer,
        ));
    }
    if stamp.category == InboxCategory::Notification
        && !stamp.is_from_host()
        && !stamp.sender.is_bot()
    {
        return Err(MessageVerification::invalid(
            "only hosts and bots send notifications",
            signer,
        ));
    }
    Ok(())
}

/// Whether a session of the sender signed, while the log vouched for it.
fn check_session(item: &InboxItem, stamp: &InboxStamp, state: &AccountState) -> Checked<()> {
    let signer = Some(&stamp.signer);
    let Some(session) = state.session(&stamp.signer) else {
        if state.genesis_time() <= stamp.time.saturating_add(constant::MAX_CLOCK_SKEW_MS) {
            let reason = format!("not signed by a session of {}", stamp.sender);
            return Err(MessageVerification::invalid(reason, signer));
        }
        // the address belongs to an account created since; only what arrived before it can be of the former one
        let (status, reason) = if state.genesis_time() > item.received {
            (
                VerificationStatus::AccountGone,
                "the sender's address belongs to an account created since",
            )
        } else {
            (
                VerificationStatus::Invalid,
                "the sender's address belongs to an account created since, which did not sign this",
            )
        };
        return Err(MessageVerification::of(status, reason, signer, state.seq()));
    };
    // The server's received time is its word, so a fresh delivery counts as arriving now
    if !session.vouches_for(stamp.time, now_ms()) {
        let reason = if session.added > stamp.time.saturating_add(constant::MAX_CLOCK_SKEW_MS) {
            "dated before its session was added to the log"
        } else if session.compromised {
            "signed by a compromised session"
        } else {
            "signed by a session revoked before the signed time"
        };
        return Err(MessageVerification::invalid(reason, signer));
    }
    Ok(())
}
