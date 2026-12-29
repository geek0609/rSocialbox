//! Syncing the mailbox with the inbox on the server.

use super::receipts::is_receipt;
use super::{
    Inbox, InboxState, MUTES, MailboxEntry, STATE, VerificationStatus, decode_state, folder_of,
    mute_name,
};
use crate::client::moving::Moved;
use crate::error::Result;
use crate::locks::Lock;
use crate::objects::{
    AccountState, Contact, InboxCategory, InboxMessageType, NotificationContent, PeerAddress,
    ReachPass, TrustGrant, notification_category,
};
use uuid::Uuid;

/// The changes a sync works on, put back for the next one when it fails or is cancelled.
struct Unfinished<'a> {
    inbox: &'a InboxState,
    changed: Vec<MailboxEntry>,
}

impl<'a> Unfinished<'a> {
    fn take(inbox: &'a InboxState) -> Self {
        let changed = std::mem::take(&mut *inbox.unfinished.locked());
        Self { inbox, changed }
    }
}

impl Drop for Unfinished<'_> {
    fn drop(&mut self) {
        self.inbox.unfinished.locked().append(&mut self.changed);
    }
}

impl Inbox<'_> {
    /// Reads every change since the last call, opens and verifies new entries, drops unwanted ones and takes trust
    /// grants; returns the entries that changed.
    ///
    /// # Errors
    ///
    /// Fails for an anonymous session, when the key ring cannot be fetched, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does. Entries that do not open or
    /// verify are dropped, not errors.
    pub async fn sync(&self) -> Result<Vec<MailboxEntry>> {
        let mut mailbox = self.client.inner.inbox.mailbox.lock().await;
        self.client.require_key_ring().await?;
        let me = self.client.require_address()?.clone();
        let mut sync = Unfinished::take(&self.client.inner.inbox);
        let changed = &mut sync.changed;
        // what an unfinished sync took in may be gone since
        changed.retain(|e| mailbox.entries.iter().any(|(u, _)| *u == e.item.item_uuid));
        loop {
            let page = self.list(mailbox.cursor, None).await?;
            if page.reset {
                mailbox.entries.clear();
                mailbox.cursor = 0;
                continue;
            }
            let history = self.client.history();
            let mut missing = Vec::new();
            for item in page.items {
                if item.deleted {
                    mailbox.entries.retain(|(u, _)| *u != item.item_uuid);
                    changed.retain(|e| e.item.item_uuid != item.item_uuid);
                    if let Some(history) = &history {
                        if !item.forgotten {
                            // deleted on another device, so it is forgotten here too, kept copy included
                            history.forget_mail(&item.delivery_uuid)?;
                        } else if history.kept_mail(&item.delivery_uuid)?.is_none() {
                            // the server let it go before this device kept it; another device may have it
                            missing.push(item.delivery_uuid);
                        }
                    }
                    continue;
                }
                // a server that shows one delivery as two items repeats a message
                if mailbox.entries.iter().any(|(u, e)| {
                    e.item.delivery_uuid == item.delivery_uuid && *u != item.item_uuid
                }) {
                    continue;
                }
                mailbox.entries.retain(|(u, _)| *u != item.item_uuid);
                let entry = self.open_entry(&me, item).await;
                // newest last, so a changed entry moves to the end and the oldest beyond the window leave memory
                mailbox.entries.push((entry.item.item_uuid, entry.clone()));
                changed.retain(|e| e.item.item_uuid != entry.item.item_uuid);
                changed.push(entry);
                let window = self.client.inbox_window();
                if mailbox.entries.len() > window {
                    let excess = mailbox.entries.len() - window;
                    mailbox.entries.drain(..excess);
                }
            }
            if let (Some(history), false) = (&history, missing.is_empty()) {
                history.request_mail(&missing).await?;
            }
            mailbox.cursor = page.cursor;
            if !page.more {
                break;
            }
        }
        drop(mailbox);
        // blocked senders' messages and muted notification threads are deleted on arrival
        let dropped = if changed.is_empty() {
            vec![]
        } else {
            self.unwanted(changed).await?
        };
        if !dropped.is_empty() {
            self.delete_for_good(&dropped).await?;
            changed.retain(|e| !dropped.iter().any(|d| d.item.item_uuid == e.item.item_uuid));
        }
        // trust grants peers handed this account are taken into the sealed grants and leave the mailbox
        let grants: Vec<MailboxEntry> = changed
            .iter()
            .filter(|e| {
                e.summary
                    .as_ref()
                    .is_some_and(|s| s.kind == InboxMessageType::ContactGrant || s.pass.is_some())
                    && e.stamp.as_ref().is_some_and(|s| s.sender != me)
            })
            .cloned()
            .collect();
        // moves contacts announced rename them, and keepers answer requests to host a file again
        let of = |kind: InboxMessageType| -> Vec<MailboxEntry> {
            changed
                .iter()
                .filter(|e| {
                    e.summary.as_ref().is_some_and(|s| s.kind == kind)
                        && e.stamp.as_ref().is_some_and(|s| s.sender != me)
                })
                .cloned()
                .collect()
        };
        let (moves, requests) = (
            of(InboxMessageType::AccountMoved),
            of(InboxMessageType::FileRequest),
        );
        if !moves.is_empty() {
            self.receive_moves(&moves).await?;
        }
        if !requests.is_empty() {
            self.client.files().answer_requests(&requests).await?;
        }
        if !grants.is_empty() || !moves.is_empty() || !requests.is_empty() {
            if !grants.is_empty() {
                self.receive_grants(&grants).await?;
            }
            let mailbox = self.client.inner.inbox.mailbox.lock().await;
            changed.retain(|e| mailbox.entries.iter().any(|(u, _)| *u == e.item.item_uuid));
        }
        self.sync_receipts(&me, changed).await?;
        Ok(std::mem::take(changed))
    }

    /// Takes read receipts out of the changes, and the ones whose sender could not be checked before.
    async fn sync_receipts(&self, me: &PeerAddress, changed: &mut Vec<MailboxEntry>) -> Result<()> {
        let mut receipts: Vec<MailboxEntry> = changed.extract_if(.., |e| is_receipt(e)).collect();
        let again: Vec<MailboxEntry> = {
            let mailbox = self.client.inner.inbox.mailbox.lock().await;
            let held = mailbox.entries.iter().map(|(_, e)| e);
            held.filter(|e| {
                is_receipt(e)
                    && e.verification.status == VerificationStatus::Unavailable
                    && !receipts
                        .iter()
                        .any(|r| r.item.item_uuid == e.item.item_uuid)
            })
            .cloned()
            .collect()
        };
        for entry in again {
            receipts.push(self.open_entry(me, entry.item).await);
        }
        if receipts.is_empty() {
            return Ok(());
        }
        self.receive_receipts(&receipts).await
    }

    /// Follows the moves contacts announced. The sender must be the account at the end of the log, so nobody announces
    /// someone else's move.
    async fn receive_moves(&self, entries: &[MailboxEntry]) -> Result<Vec<Contact>> {
        let (mut moved, mut done) = (vec![], vec![]);
        for entry in entries {
            if !entry.verification.is_verified() {
                continue;
            }
            let outcome: Result<Option<Contact>> = async {
                let message = self.open(entry).await?;
                done.push(entry.clone());
                let content: Moved = message.message.content_as()?;
                let Some(first) = content.log.first() else {
                    return Ok(None);
                };
                if AccountState::replay(first.address.clone(), &content.log)?.address()
                    != &message.message.from
                {
                    return Ok(None);
                }
                self.client.contacts().follow_move(&content.log).await
            }
            .await;
            // not a move this account can follow: the contact stays as it was
            if let Ok(Some(contact)) = outcome {
                moved.push(contact);
            }
        }
        if !done.is_empty() {
            self.delete_for_good(&done).await?;
        }
        Ok(moved)
    }

    async fn receive_grants(&self, entries: &[MailboxEntry]) -> Result<Vec<TrustGrant>> {
        let me = self.client.require_address()?.clone();
        let mut taken = vec![];
        let mut done = vec![];
        for entry in entries {
            if !entry.verification.is_verified()
                || entry.stamp.as_ref().is_none_or(|s| s.sender == me)
            {
                continue;
            }
            let outcome: Result<Option<TrustGrant>> = async {
                let (Some(summary), Some(stamp)) = (&entry.summary, &entry.stamp) else {
                    return Ok(None);
                };
                if summary.kind != InboxMessageType::ContactGrant {
                    // the first message a peer writes carries its pass in the signed summary; the message stays
                    let Some(pass) = &summary.pass else {
                        return Ok(None);
                    };
                    let taken = self
                        .client
                        .contacts()
                        .accept_grant(&stamp.sender, pass, Some(&stamp.signer))
                        .await?;
                    return Ok(if taken { pass.grant.clone() } else { None });
                }
                let message = self.open(entry).await?;
                done.push(entry.clone());
                // the grant comes inside its contact reach pass, which the grantor's server checks when it is shown
                let pass: ReachPass = message.message.content_as()?;
                let grantor = message.message.from.clone();
                Ok(self
                    .client
                    .contacts()
                    .accept_grant(&grantor, &pass, entry.stamp.as_ref().map(|s| &s.signer))
                    .await?
                    .then(|| pass.grant.clone())
                    .flatten())
            }
            .await;
            // anything else stays in the mailbox like any other message
            if let Ok(Some(grant)) = outcome {
                taken.push(grant);
            }
        }
        if !done.is_empty() {
            self.delete_for_good(&done).await?;
        }
        Ok(taken)
    }

    pub(super) async fn unwanted(&self, entries: &[MailboxEntry]) -> Result<Vec<MailboxEntry>> {
        let rules = self.list_contact_rules().await?;
        let muted = self.client.sync().get_all(MUTES).await?;
        let me = self.client.require_address()?;
        let own_host = PeerAddress::host(me.domain())?;
        let warnings: Vec<Uuid> = notification_category::ALL
            .iter()
            .filter(|c| !notification_category::is_unsubscribable(c))
            .map(|c| NotificationContent::thread_uuid(&own_host, c))
            .collect();
        let mut unwanted = vec![];
        for entry in entries {
            // Unverified entries count as from the sender they claim, so breaking the stamp never gets past a block or rule
            let (Some(summary), Some(stamp)) = (&entry.summary, &entry.stamp) else {
                continue;
            };
            // the own server's warnings about the account always arrive
            if summary.thread_uuid.is_some_and(|t| warnings.contains(&t))
                && stamp.sender == own_host
                && entry.verification.is_verified()
            {
                continue;
            }
            if &stamp.sender != me
                && self
                    .client
                    .contacts()
                    .is_out_of_scope(&entry.item, summary)
                    .await?
            {
                unwanted.push(entry.clone());
                continue;
            }
            let category = entry.category();
            let muted_thread = category == InboxCategory::Notification
                && summary
                    .thread_uuid
                    .is_some_and(|t| muted.contains_key(&mute_name(&stamp.sender, &t)));
            // a blocked sender's mail is dropped here too: a server may ignore the block list
            let blocked =
                &stamp.sender != me && self.client.contacts().is_blocked(&stamp.sender).await?;
            if blocked
                || rules.get(&stamp.sender).is_some_and(|r| r.blocks(category))
                || muted_thread
            {
                unwanted.push(entry.clone());
            }
        }
        Ok(unwanted)
    }

    /// Entries in memory, newest first.
    pub async fn list_entries(&self) -> Vec<MailboxEntry> {
        let mailbox = self.client.inner.inbox.mailbox.lock().await;
        let mut entries: Vec<MailboxEntry> = mailbox
            .entries
            .iter()
            .map(|(_, e)| e)
            .filter(|e| !is_receipt(e))
            .cloned()
            .collect();
        entries.sort_by_key(|e| std::cmp::Reverse(e.item.received));
        entries
    }

    /// The messages of a thread, oldest first, with the ones only this device's history holds.
    ///
    /// # Errors
    ///
    /// Fails when the local history cannot be read.
    pub async fn thread(&self, thread_uuid: &Uuid) -> Result<Vec<MailboxEntry>> {
        let mut thread = self.list_entries().await;
        thread.extend(self.list_kept_entries().await?);
        thread.retain(|e| {
            let summary = e.summary.as_ref();
            summary.and_then(|s| s.thread_uuid).as_ref() == Some(thread_uuid)
        });
        thread.sort_by_key(|e| e.summary.as_ref().map_or(0, |s| s.time));
        Ok(thread)
    }

    /// Entries filed in a folder.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::sync`] does.
    pub async fn list_entries_in(&self, folder_uuid: &Uuid) -> Result<Vec<MailboxEntry>> {
        let states = self.client.sync().get_all(STATE).await?;
        let preferences = self.get_preferences().await?;
        let rules = self.list_contact_rules().await?;
        let filters = self.list_rules().await?;
        let folders = self
            .list_folders()
            .await?
            .iter()
            .map(|f| f.folder_uuid)
            .collect();
        let mut out = vec![];
        for entry in self.list_entries().await {
            let state = decode_state(states.get(&entry.state_name()).map(Vec::as_slice))?;
            let folder = folder_of(
                &entry,
                &state,
                &preferences,
                &rules,
                &filters,
                Some(&folders),
            );
            if &folder == folder_uuid {
                out.push(entry);
            }
        }
        Ok(out)
    }
}
