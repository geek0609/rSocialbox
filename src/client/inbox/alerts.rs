//! Device alerts: what a member's device tells the devices of others about a private chat, without its server learning
//! who alerts whom.

use super::{Inbox, MailboxEntry, to_map};
use crate::BoxFuture;
use crate::crypto::random_bytes;
use crate::error::Result;
use crate::objects::{
    Delivery, InboxItem, InboxMessageType, Message, MessageSummary, NotificationContent,
    PeerAddress, ReachPass,
};
use crate::protocol::{method, now_ms};
use crate::{SocialboxClient, params};
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;
use uuid::Uuid;

const ALERT_ATTEMPTS: usize = 3;
const ALERT_SPREAD_MS: usize = 4_000;

fn random_below(limit: usize) -> usize {
    let bytes = random_bytes(4);
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize % limit
}

impl Inbox<'_> {
    /// Alerts accounts whose reach pass is held, each over an anonymous session to its server.
    pub(crate) async fn send_alerts(
        &self,
        alerts: BTreeMap<PeerAddress, NotificationContent>,
        thread_uuid: Uuid,
        passes: &HashMap<PeerAddress, ReachPass>,
    ) -> Result<()> {
        let mut deliveries: HashMap<String, Vec<Delivery>> = HashMap::new();
        for (recipient, content) in &alerts {
            let Some(pass) = passes.get(recipient) else {
                continue;
            };
            self.client.contacts().lend(recipient, Some(pass));
            // an alert that cannot be made leaves the others
            if let Ok(delivery) = self.alert(recipient, content, thread_uuid).await {
                deliveries
                    .entry(recipient.domain().to_owned())
                    .or_default()
                    .push(Delivery {
                        pass: Some(pass.without_grant()),
                        ..delivery
                    });
            }
        }
        for (domain, batch) in deliveries {
            let sending: BoxFuture<'static, ()> =
                Box::pin(send_anonymously(self.client.clone(), domain, batch));
            tokio::spawn(sending);
        }
        Ok(())
    }

    async fn alert(
        &self,
        recipient: &PeerAddress,
        content: &NotificationContent,
        thread_uuid: Uuid,
    ) -> Result<Delivery> {
        let me = self.client.require_address()?;
        let now = now_ms();
        let message_uuid = crate::crypto::uuid_v7();
        let summary = MessageSummary {
            kind: InboxMessageType::Alert,
            from: me.clone(),
            subject: content.title.clone(),
            time: now,
            snippet: None,
            attachments: 0,
            thread_uuid: Some(thread_uuid),
            message_uuid: Some(message_uuid),
            shared: None,
            pass: None,
            importance: None,
        };
        let message = Message {
            kind: InboxMessageType::Alert,
            message_uuid,
            thread_uuid: Some(thread_uuid),
            from: me.clone(),
            to: vec![recipient.clone()],
            cc: vec![],
            bcc: vec![],
            subject: content.title.clone(),
            time: now,
            in_reply_to_uuid: None,
            reference_uuids: vec![],
            content: to_map(content)?,
            items: vec![],
            aliases: vec![],
            standing: None,
            passes: vec![],
        };
        let state = self.client.contacts().resolve(recipient).await?;
        self.seal(me, recipient, &summary, &message, &state).await
    }

    /// Opens an alert; `None` when the account does not want it.
    pub(crate) async fn open_alert(&self, item: InboxItem) -> Result<Option<MailboxEntry>> {
        self.client.require_key_ring().await?;
        let me = self.client.require_address()?;
        let entry = self.open_entry(me, item).await;
        let unwanted = self.unwanted(std::slice::from_ref(&entry)).await?;
        Ok(unwanted.is_empty().then_some(entry))
    }
}

/// Hands alerts to a server over a session without an account, in random order and at random times, so it cannot tell
/// who sent them or which belong together.
async fn send_anonymously(client: SocialboxClient, domain: String, mut deliveries: Vec<Delivery>) {
    deliveries.sort_by_cached_key(|_| random_bytes(8));
    let pause = ALERT_SPREAD_MS / deliveries.len() + 1;
    let mut session: Option<SocialboxClient> = None;
    for delivery in &deliveries {
        for _ in 0..ALERT_ATTEMPTS {
            tokio::time::sleep(Duration::from_millis(random_below(pause) as u64)).await;
            if let Some(ended) = session.take_if(|s| !s.is_connected()) {
                ended.close();
            }
            if session.is_none() {
                session = SocialboxClient::builder()
                    .server(&domain)
                    .resolver(client.resolver().clone())
                    .traffic(client.traffic())
                    .via(client.proxies(&domain).then(|| client.clone()))
                    .connect()
                    .await
                    .ok();
            }
            if let Some(session) = &session {
                let sent = async {
                    let params = params! {"delivery" => delivery};
                    session.call_bool(method::INBOX_SEND_ALERT, params).await
                };
                if sent.await.is_ok() {
                    break;
                }
            }
        }
    }
    if let Some(session) = session {
        session.close();
    }
}
