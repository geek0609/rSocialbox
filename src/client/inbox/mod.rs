//! The inbox: sealed mail, shares and notifications, a verified local mailbox, folders, drafts and filing rules kept in
//! the sync store.

mod alerts;
mod arrivals;
mod kept;
mod messages;
mod receipts;
mod rules;
mod send;
mod settings;
mod states;
mod sync;

mod drafts;
mod entries;
mod preferences;
pub use arrivals::arrival_day;
pub use drafts::*;
pub use entries::*;
pub use preferences::*;
pub use receipts::SentReceipts;
pub use rules::*;

use crate::error::{Result, StandardError};
use crate::objects::{
    CursorPage, Delivery, DeliveryResult, DeliveryStatus, InboxBody, InboxChange, InboxItem,
    InboxSettings, PeerAddress, Signed,
};
use crate::protocol::method;
use crate::{SocialboxClient, params};
use std::collections::HashMap;
use uuid::Uuid;

/// Mailbox state per delivery.
pub const STATE: &str = "inbox.state";
/// The sync collection of the account's own folders.
pub const FOLDERS: &str = "inbox.folders";
/// The sync collection of drafts.
pub const DRAFTS: &str = "inbox.drafts";
/// Recorded outcomes of sent messages.
pub const DELIVERIES: &str = "inbox.deliveries";
/// Routing and sender rules.
pub const PREFERENCES: &str = "inbox.preferences";
/// The sync collection of muted notification threads.
pub const MUTES: &str = "inbox.mutes";
/// The sync collection of the deliveries that arrived, by day.
pub const ARRIVALS: &str = "inbox.arrivals";
/// The sync collection of labels.
pub const LABELS: &str = "inbox.labels";
/// The sync collection of filter rules.
pub const RULES: &str = "inbox.rules";
/// The sync collection of the read receipts of sent mail.
pub const RECEIPTS: &str = "inbox.receipts";
const ROUTING: &str = "routing";
const CONTACT: &str = "contact:";
const SNIPPET_LENGTH: usize = 160;
/// Default number of mailbox entries kept in memory.
pub const DEFAULT_INBOX_WINDOW: usize = 10_000;

/// State of the inbox methods.
#[derive(Debug, Default)]
pub(crate) struct InboxState {
    mailbox: tokio::sync::Mutex<Mailbox>,
    /// Held while mail is archived, so no other call acknowledges what is not safe yet.
    archiving: tokio::sync::Mutex<()>,
    /// Changes a sync took in but did not finish with, for the next one.
    unfinished: std::sync::Mutex<Vec<MailboxEntry>>,
    /// The filter rules, as of a head of their collection.
    rules: std::sync::Mutex<Option<(i64, Vec<MailRule>)>>,
}

#[derive(Debug, Default)]
struct Mailbox {
    entries: Vec<(Uuid, MailboxEntry)>,
    cursor: i64,
    archived: i64,
}

/// The inbox methods of a client.
#[derive(Debug, Clone, Copy)]
pub struct Inbox<'a> {
    pub(crate) client: &'a SocialboxClient,
}

impl Inbox<'_> {
    /// `inboxSend`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn send_deliveries(&self, deliveries: &[Delivery]) -> Result<Vec<DeliveryResult>> {
        let results = self
            .client
            .call_kept(
                self.client,
                method::INBOX_SEND,
                params! {"deliveries" => deliveries},
            )
            .await?;
        Ok(self.check_receipts(results).await)
    }

    /// `inboxList`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn list(&self, after: i64, limit: Option<i64>) -> Result<CursorPage<InboxItem>> {
        self.client
            .call(
                method::INBOX_LIST,
                params! {"after" => after, "limit" => limit},
            )
            .await
    }

    /// `inboxGet`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn get(&self, item_uuids: &[Uuid]) -> Result<Vec<InboxBody>> {
        self.client
            .call(method::INBOX_GET, params! {"item_uuids" => item_uuids})
            .await
    }

    /// `inboxDelete`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn delete(&self, item_uuids: &[Uuid]) -> Result<Vec<InboxChange>> {
        self.client
            .call(method::INBOX_DELETE, params! {"item_uuids" => item_uuids})
            .await
    }

    /// `inboxListDeliveries`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn list_deliveries(&self, delivery_uuids: &[Uuid]) -> Result<Vec<DeliveryResult>> {
        let results = self
            .client
            .call(
                method::INBOX_LIST_DELIVERIES,
                params! {"delivery_uuids" => delivery_uuids},
            )
            .await?;
        Ok(self.check_receipts(results).await)
    }

    /// Fails every delivered result without a valid receipt: one for its recipient and delivery, in a tree whose root a
    /// trusted host key of the recipient's domain signed.
    async fn check_receipts(&self, results: Vec<DeliveryResult>) -> Vec<DeliveryResult> {
        let mut roots: HashMap<[u8; 32], bool> = HashMap::new();
        let mut checked = Vec::with_capacity(results.len());
        for result in results {
            let valid = match (&result.receipt, result.status) {
                (_, status) if status != DeliveryStatus::Delivered => true,
                (Some(receipt), _)
                    if receipt.recipient == result.recipient
                        && receipt.delivery_uuid == result.delivery_uuid
                        && receipt.is_well_formed() =>
                {
                    let hash = receipt.hash();
                    match roots.get(&hash) {
                        Some(&trusted) => trusted,
                        None => {
                            let trusted = receipt.verify_signature()
                                && self
                                    .client
                                    .resolver()
                                    .is_trusted_key(receipt.recipient.domain(), &receipt.host_key)
                                    .await
                                    .unwrap_or(false);
                            roots.insert(hash, trusted);
                            trusted
                        }
                    }
                }
                _ => false,
            };
            checked.push(if valid {
                result
            } else {
                DeliveryResult {
                    status: DeliveryStatus::Failed,
                    error: StandardError::InvalidSignature.code(),
                    message: Some(
                        "The delivery has no valid receipt from its recipient's domain".into(),
                    ),
                    receipt: None,
                    ..result
                }
            });
        }
        checked
    }

    /// `inboxGetSettings`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn get_settings(&self) -> Result<InboxSettings> {
        self.client
            .call(method::INBOX_GET_SETTINGS, params! {})
            .await
    }

    /// `inboxSetSettings`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn set_settings(&self, s: &InboxSettings) -> Result<InboxSettings> {
        let params = params! {"message" => s.message, "share" => s.share, "invitation" => s.invitation, "notification" => s.notification,
        "retention" => s.retention, "bots" => s.bots};
        self.client.call(method::INBOX_SET_SETTINGS, params).await
    }

    /// `inboxAck`: the server may let go of messages up to `position`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn ack(&self, position: i64) -> Result<()> {
        let cursor = self.cursor().await;
        if position > 0 {
            self.client
                .call_bool(
                    method::INBOX_ACK,
                    params! {"position" => position.min(cursor)},
                )
                .await?;
        }
        Ok(())
    }

    /// The mailbox position read up to.
    pub async fn cursor(&self) -> i64 {
        self.client.inner.inbox.mailbox.lock().await.cursor
    }
}

/// A muted thread's record name: threads are muted per sender, so another sender cannot mute one by reusing its id.
fn mute_name(sender: &PeerAddress, thread_uuid: &Uuid) -> String {
    format!("{sender}/{thread_uuid}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::InboxCategory;

    #[test]
    fn routes_and_prefixes() {
        let preferences = InboxPreferences::default()
            .with_route(InboxCategory::Message, Some(mail_folder::archive()));
        assert_eq!(
            preferences.folder_for(InboxCategory::Message),
            mail_folder::archive()
        );
        assert_eq!(
            preferences.with_route(InboxCategory::Message, None),
            InboxPreferences::default()
        );
        assert_eq!(prefixed(Some("Re: "), Some("re: hello")), "re: hello");
        assert_eq!(prefixed(Some("Re: "), Some("hello")), "Re: hello");
        assert_eq!(mail_folder::standard_folders().len(), 8);
    }
}
