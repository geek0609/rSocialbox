//! Read receipts: what the sender of a mail asked for, and what its recipients answered.

use super::{
    Inbox, MailDraft, MailboxEntry, OpenedMessage, RECEIPTS, mail_folder, msgpack, to_map,
};
use super::{MailboxState, VerificationStatus, decode_state};
use crate::encoding::{Encoding, decode_typed};
use crate::error::{Error, Result, StandardError};
use crate::objects::{InboxMessageType, PeerAddress, ReadReceipt};
use crate::protocol::{constant, now_ms};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

/// How long a receipt whose sender cannot be checked is tried again.
const RECEIPT_RETRY: i64 = 7 * 86_400_000;

/// The read receipts of a sent mail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentReceipts {
    /// The mail.
    pub message_uuid: Uuid,
    /// When it was sent (ms).
    pub sent: i64,
    /// The recipients that were asked.
    #[serde(default)]
    pub recipients: Vec<PeerAddress>,
    /// When the recipients that answered read it (ms).
    #[serde(default)]
    pub read: BTreeMap<String, i64>,
}

impl SentReceipts {
    /// Takes a recipient's receipt, once, when its time can be true.
    fn take(&mut self, reader: &PeerAddress, receipt: &ReadReceipt, stamped: i64) -> bool {
        let timely = receipt.read >= self.sent
            && receipt.read <= stamped.saturating_add(constant::MAX_CLOCK_SKEW_MS);
        let name = reader.to_string();
        let taken = receipt.message_uuid == self.message_uuid
            && self.recipients.contains(reader)
            && !self.read.contains_key(&name)
            && timely;
        if taken {
            self.read.insert(name, receipt.read);
        }
        taken
    }
}

pub(super) fn is_receipt(entry: &MailboxEntry) -> bool {
    entry
        .summary
        .as_ref()
        .is_some_and(|s| s.kind == InboxMessageType::Receipt)
}

impl Inbox<'_> {
    /// Tells the sender of an opened mail that it was read, when they asked and were not told yet; `false` otherwise.
    ///
    /// # Errors
    ///
    /// Fails when another device told them meanwhile, or the receipt cannot be sent.
    pub async fn send_read_receipt(&self, opened: &OpenedMessage) -> Result<bool> {
        let entry = &opened.entry;
        let sender = &opened.message.from;
        let asked = opened.mail.as_ref().is_some_and(|m| m.read_receipt);
        if !asked
            || Some(sender) == self.client.address()
            || sender.is_host()
            || !entry.verification.is_verified()
            || self
                .get_state(entry)
                .await?
                .has_flag(mail_folder::FLAG_RECEIPT)
        {
            return Ok(false);
        }
        let ruled = self.ruled(entry).await?;
        let mut conflict = false;
        self.client
            .sync()
            .update(super::STATE, &entry.state_name(), |current| {
                let mut state: MailboxState = current.map_or_else(
                    || ruled.clone(),
                    |c| decode_state(Some(c)).unwrap_or_default(),
                );
                conflict = state.has_flag(mail_folder::FLAG_RECEIPT);
                if conflict {
                    return current.map(<[u8]>::to_vec);
                }
                state.flags.push(mail_folder::FLAG_RECEIPT.into());
                msgpack(&state).ok()
            })
            .await?;
        if conflict {
            return Err(Error::protocol(
                StandardError::Conflict,
                "a read receipt was already sent from another device",
            ));
        }
        let receipt = ReadReceipt {
            message_uuid: opened.message.message_uuid,
            read: now_ms(),
        };
        let sent = async {
            let draft = MailDraft {
                thread_uuid: opened.message.thread_uuid,
                ..MailDraft::of(
                    InboxMessageType::Receipt,
                    vec![sender.clone()],
                    to_map(&receipt)?,
                )
            };
            self.send(&draft).await
        }
        .await;
        if let Err(e) = sent {
            self.set_flag(entry, mail_folder::FLAG_RECEIPT, false)
                .await?;
            return Err(e);
        }
        Ok(true)
    }

    /// The receipts of a sent mail, `None` when none were asked for.
    ///
    /// # Errors
    ///
    /// Fails when the sync store cannot be read.
    pub async fn get_read_receipts(&self, sent: &MailboxEntry) -> Result<Option<SentReceipts>> {
        let Some(message_uuid) = sent.summary.as_ref().and_then(|s| s.message_uuid) else {
            return Ok(None);
        };
        self.client
            .sync()
            .get(RECEIPTS, &message_uuid.to_string())
            .await?
            .map(|v| decode_typed(Encoding::Msgpack, &v))
            .transpose()
    }

    /// Takes arrived receipts into the sent mail they answer, and deletes them.
    pub(super) async fn receive_receipts(&self, receipts: &[MailboxEntry]) -> Result<()> {
        let now = now_ms();
        let mut done = Vec::new();
        for entry in receipts {
            if entry.verification.status == VerificationStatus::Unavailable
                && now - entry.item.received < RECEIPT_RETRY
            {
                continue;
            }
            done.push(entry.clone());
            let Some(stamp) = entry.stamp.as_ref().filter(|s| {
                entry.verification.is_verified() && Some(&s.sender) != self.client.address()
            }) else {
                continue;
            };
            // a receipt that does not open says nothing
            let Ok(opened) = self.open(entry).await else {
                continue;
            };
            let Ok(receipt) = opened.message.content_as::<ReadReceipt>() else {
                continue;
            };
            if receipt.is_well_formed() {
                let take = |current: Option<&[u8]>| {
                    let current = current?;
                    let taken = decode_typed::<SentReceipts>(Encoding::Msgpack, current)
                        .ok()
                        .and_then(|mut sent| {
                            sent.take(&stamp.sender, &receipt, stamp.time)
                                .then(|| msgpack(&sent).ok())?
                        });
                    Some(taken.unwrap_or_else(|| current.to_vec()))
                };
                self.client
                    .sync()
                    .update(RECEIPTS, &receipt.message_uuid.to_string(), take)
                    .await?;
            }
        }
        self.delete_for_good(&done).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_receipt_counts_once_from_who_was_asked() {
        let bob = PeerAddress::parse("bob@example.com").unwrap();
        let eve = PeerAddress::parse("eve@example.com").unwrap();
        let id = Uuid::from_u128(7);
        let mut sent = SentReceipts {
            message_uuid: id,
            sent: 1_000,
            recipients: vec![bob.clone()],
            read: BTreeMap::new(),
        };
        let receipt = |read| ReadReceipt {
            message_uuid: id,
            read,
        };
        assert!(!sent.take(&eve, &receipt(2_000), 2_000));
        assert!(!sent.take(&bob, &receipt(999), 2_000));
        let late = 2_001 + constant::MAX_CLOCK_SKEW_MS;
        assert!(!sent.take(&bob, &receipt(late), 2_000));
        assert!(sent.take(&bob, &receipt(2_000), 2_000));
        assert!(!sent.take(&bob, &receipt(2_001), 2_001));
    }
}
