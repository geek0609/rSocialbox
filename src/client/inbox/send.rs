//! Sending mail: deliveries to every recipient's server, sent copies and shares.

use super::mail_folder;
use super::{
    DELIVERIES, Inbox, MailDraft, MailboxEntry, MailboxState, RECEIPTS, SendResult, SentReceipts,
    msgpack, shared_category_of, snippet, to_map,
};
use crate::client::retries;
use crate::crypto::inbox as ic;
use crate::crypto::uuid_v7;
use crate::encoding::{Encoding, Value, decode_typed};
use crate::error::{Error, Result, StandardError, VerificationReason};
use crate::objects::{
    AccountState, Delivery, DeliveryResult, DeliveryStatus, Generation, InboxMessageType,
    MAX_REPLY_TO, MailContent, Message, MessageSummary, PeerAddress, ReachPass, Shareable,
    SharedPass, Standing, TextFormat, markup,
};
use crate::protocol::{constant, now_ms};
use std::collections::{BTreeMap, HashMap};
use uuid::Uuid;

/// Room left for the standing in a message, so that it never makes one too large.
const STANDING_ROOM: usize = 16 * 1024;
const SUBJECT_LENGTH: usize = 500;

/// The part of a subject a summary has room for, counted in UTF-16 code units.
fn cut_subject(subject: &str) -> String {
    let mut length = 0;
    let fits = |c: &char| {
        length += c.len_utf16();
        length <= SUBJECT_LENGTH
    };
    subject.chars().take_while(fits).collect()
}

fn generation_of<'s>(state: &'s AccountState, account: &PeerAddress) -> Result<&'s Generation> {
    state.current_generation().ok_or_else(|| {
        Error::protocol(
            StandardError::RecipientNotFound,
            format!("{account} cannot receive mail yet"),
        )
    })
}

/// The recipients of a draft, each once, when the draft may be sent.
fn recipients_of(draft: &MailDraft, me: &PeerAddress) -> Result<Vec<PeerAddress>> {
    let mut recipients: Vec<PeerAddress> = vec![];
    for p in draft.to.iter().chain(&draft.cc).chain(&draft.bcc) {
        if !recipients.contains(p) {
            recipients.push(p.clone());
        }
    }
    if recipients.is_empty() || recipients.iter().any(PeerAddress::is_host) {
        return Err(Error::invalid(
            "a message needs recipients, and hosts are not recipients",
        ));
    }
    let max = constant::MAX_RECIPIENTS;
    if recipients.len() + 1 > max {
        return Err(Error::invalid(format!(
            "a message may have at most {} recipients on this server",
            max - 1
        )));
    }
    // attachments are the sender's own files, so recipients never contact a third party
    if let Some(a) = draft.attachments().iter().find(|a| !a.is_at(me)) {
        return Err(Error::invalid(format!(
            "attachments must be the sender's own files: {}",
            a.name
        )));
    }
    if draft.reply_to.len() > MAX_REPLY_TO || draft.reply_to.iter().any(PeerAddress::is_host) {
        return Err(Error::invalid(format!(
            "replies go to at most {MAX_REPLY_TO} accounts, and never to hosts"
        )));
    }
    Ok(recipients)
}

/// A draft on its way: what every recipient's copy has in common.
struct Outgoing<'d> {
    draft: &'d MailDraft,
    me: PeerAddress,
    message_uuid: Uuid,
    thread_uuid: Uuid,
    time: i64,
    content: BTreeMap<String, Value>,
    summary: MessageSummary,
}

impl<'d> Outgoing<'d> {
    fn new(draft: &'d MailDraft, me: PeerAddress) -> Result<Self> {
        let time = now_ms();
        let message_uuid = uuid_v7();
        let thread_uuid = draft.thread_uuid.unwrap_or(message_uuid);
        let (format, content) = if draft.kind == InboxMessageType::Mail {
            let content = MailContent {
                text: draft.text.clone(),
                reply_to: draft.reply_to.clone(),
                read_receipt: draft.read_receipt,
            };
            (TextFormat::Rich, to_map(&content)?)
        } else {
            (TextFormat::Basic, draft.content.clone())
        };
        let summary = MessageSummary {
            kind: draft.kind,
            from: me.clone(),
            subject: draft.subject.as_deref().map(cut_subject),
            time,
            snippet: snippet(markup::plain_text(draft.text.as_deref(), format).as_deref()),
            attachments: draft.items.len() as i64,
            thread_uuid: Some(thread_uuid),
            message_uuid: Some(message_uuid),
            shared: shared_category_of(&draft.items),
            pass: None,
            importance: draft.importance,
        };
        Ok(Self {
            draft,
            me,
            message_uuid,
            thread_uuid,
            time,
            content,
            summary,
        })
    }

    /// The message with the blind recipients its reader may see, without standing and passes.
    fn message(&self, bcc: Vec<PeerAddress>) -> Message {
        let draft = self.draft;
        Message {
            kind: draft.kind,
            message_uuid: self.message_uuid,
            thread_uuid: Some(self.thread_uuid),
            from: self.me.clone(),
            to: draft.to.clone(),
            cc: draft.cc.clone(),
            bcc,
            subject: draft.subject.clone(),
            time: self.time,
            in_reply_to_uuid: draft.in_reply_to,
            reference_uuids: draft.references.clone(),
            content: self.content.clone(),
            items: draft.items.clone(),
            aliases: draft.aliases.clone(),
            standing: None,
            passes: vec![],
        }
    }
}

impl Inbox<'_> {
    /// Seals a message to every recipient (and the sender's Sent copy) and sends it.
    ///
    /// # Errors
    ///
    /// Fails for an anonymous session, when the draft has no recipient or is not valid, when a recipient cannot be
    /// resolved or has no encryption key, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn send(&self, draft: &MailDraft) -> Result<SendResult> {
        let me = self.client.require_address()?.clone();
        let recipients = recipients_of(draft, &me)?;
        let shared = self.lend_passes(draft);
        let (reached, missed) = self.reach(&me, recipients).await?;
        let others: Vec<PeerAddress> = reached
            .iter()
            .map(|(r, _)| r)
            .filter(|r| **r != me)
            .cloned()
            .collect();
        if !others.is_empty() {
            for attachment in draft.attachments() {
                self.client
                    .files()
                    .grant(&attachment.file_uuid, &others)
                    .await?;
            }
        }
        let outgoing = Outgoing::new(draft, me)?;
        let (standing, passes) = self.proofs(&outgoing, &others, &shared).await?;
        let mut deliveries = vec![];
        for (recipient, state) in &reached {
            deliveries.push(
                self.deliver(&outgoing, recipient, state, &standing, &passes, &shared)
                    .await?,
            );
        }
        let me = &outgoing.me;
        let own_uuid = match deliveries.iter().find(|d| d.recipient == *me) {
            Some(own) => own.delivery_uuid,
            None => {
                let state = self.resolve_recipient(me, me).await?;
                let sent = outgoing.message(draft.bcc.clone());
                let own = self.seal(me, me, &outgoing.summary, &sent, &state).await?;
                let uuid = own.delivery_uuid;
                deliveries.push(own);
                uuid
            }
        };
        let receipts =
            (draft.kind == InboxMessageType::Mail && draft.read_receipt && !others.is_empty())
                .then(|| outgoing.message_uuid.to_string());
        if let Some(name) = &receipts {
            let asked = SentReceipts {
                message_uuid: outgoing.message_uuid,
                sent: outgoing.time,
                recipients: others,
                read: BTreeMap::new(),
            };
            self.client
                .sync()
                .put(RECEIPTS, name, msgpack(&asked)?)
                .await?;
        }
        // the same sealed deliveries go every time: the server takes each once, so a resend cannot send it twice
        let sent = retries::idempotent(retries::DEFAULT_BUDGET, || {
            self.send_deliveries(&deliveries)
        })
        .await;
        if let (Err(_), Some(name)) = (&sent, &receipts) {
            // the send's failure is what the caller needs to see
            let _ = self.client.sync().delete(RECEIPTS, name).await;
        }
        let to_others: Vec<DeliveryResult> = sent?
            .into_iter()
            .filter(|r| r.delivery_uuid != own_uuid)
            .chain(missed)
            .collect();
        // the message went out, so failing here would make the caller send it again; the next state change restores it
        let _ = self.record_sent(&own_uuid, &to_others).await;
        Ok(SendResult {
            message_uuid: outgoing.message_uuid,
            sent_delivery_uuid: own_uuid,
            results: to_others,
        })
    }

    /// Takes in the passes others of the thread shared, which reach recipients this account holds none of.
    fn lend_passes<'d>(&self, draft: &'d MailDraft) -> HashMap<&'d PeerAddress, &'d ReachPass> {
        let mut shared = HashMap::new();
        if let Some(thread) = &draft.thread_uuid {
            for pass in draft.passes.iter().filter(|p| p.is_for(thread)) {
                self.client.contacts().lend(&pass.account, Some(&pass.pass));
                shared.insert(&pass.account, &pass.pass);
            }
        }
        shared
    }

    /// Resolves the recipients. One that cannot be reached fails alone, as a result of its own, unless nobody but the
    /// sender is left.
    async fn reach(
        &self,
        me: &PeerAddress,
        recipients: Vec<PeerAddress>,
    ) -> Result<(Vec<(PeerAddress, AccountState)>, Vec<DeliveryResult>)> {
        let mut reached = vec![];
        let mut missed = vec![];
        let mut failure = None;
        for recipient in recipients {
            let error = match self.resolve_recipient(me, &recipient).await {
                Ok(state) => {
                    reached.push((recipient, state));
                    continue;
                }
                Err(e) => e,
            };
            let code = match &error {
                Error::Protocol { error, .. } => *error,
                Error::Verification {
                    reason: VerificationReason::AccountReplaced,
                    ..
                } => StandardError::RecipientNotFound,
                e if e.is_transport_failure() => StandardError::ServerUnavailable,
                _ => return Err(error),
            };
            missed.push(DeliveryResult {
                delivery_uuid: uuid_v7(),
                recipient,
                status: DeliveryStatus::Failed,
                error: code.code(),
                message: Some(error.to_string()),
                receipt: None,
                updated: now_ms(),
            });
            failure.get_or_insert(error);
        }
        match failure {
            Some(failure) if reached.iter().all(|(r, _)| r == me) => Err(failure),
            _ => Ok((reached, missed)),
        }
    }

    /// The proof of who wrote and the passes that reach the others of the thread, when they fit in the message.
    async fn proofs(
        &self,
        outgoing: &Outgoing<'_>,
        others: &[PeerAddress],
        shared: &HashMap<&PeerAddress, &ReachPass>,
    ) -> Result<(Option<Standing>, Vec<SharedPass>)> {
        let passes = self.thread_passes(outgoing, others, shared).await?;
        let full = Message {
            passes: passes.clone(),
            ..outgoing.message(outgoing.draft.bcc.clone())
        };
        if msgpack(&full)?.len() + STANDING_ROOM > constant::MAX_CONTENT_SIZE {
            return Ok((None, vec![]));
        }
        let standing = if others.is_empty() {
            None
        } else {
            self.client.get_own_standing().await
        };
        Ok((standing, passes))
    }

    /// The passes with which the recipients of a mail to several can answer each other.
    async fn thread_passes(
        &self,
        outgoing: &Outgoing<'_>,
        others: &[PeerAddress],
        shared: &HashMap<&PeerAddress, &ReachPass>,
    ) -> Result<Vec<SharedPass>> {
        let draft = outgoing.draft;
        if draft.kind != InboxMessageType::Mail || others.len() <= 1 {
            return Ok(vec![]);
        }
        let mut named: Vec<&PeerAddress> = vec![];
        for p in draft.to.iter().chain(&draft.cc).chain(&draft.reply_to) {
            if *p != outgoing.me && !named.contains(&p) {
                named.push(p);
            }
        }
        let mut passes = vec![];
        for account in named {
            let own = self.client.contacts().reach_pass(account).await?;
            let pass = match own {
                Some(own) => own.scoped(&outgoing.thread_uuid),
                None => shared.get(account).map(|p| (*p).clone()),
            };
            passes.extend(pass.map(|pass| SharedPass {
                account: account.clone(),
                pass,
            }));
        }
        Ok(passes)
    }

    /// Seals the message to one recipient.
    async fn deliver(
        &self,
        outgoing: &Outgoing<'_>,
        recipient: &PeerAddress,
        state: &AccountState,
        standing: &Option<Standing>,
        passes: &[SharedPass],
        shared: &HashMap<&PeerAddress, &ReachPass>,
    ) -> Result<Delivery> {
        let (draft, me) = (outgoing.draft, &outgoing.me);
        // a blind recipient sees only itself; the sender's own copy keeps every blind recipient
        let bcc = if recipient == me {
            draft.bcc.clone()
        } else if draft.bcc.contains(recipient) {
            vec![recipient.clone()]
        } else {
            vec![]
        };
        // writing to someone lets them answer; a message goes out without the pass when none can be made
        let pass = if draft.kind == InboxMessageType::ContactGrant {
            None
        } else {
            self.client
                .contacts()
                .pass_for(recipient)
                .await
                .unwrap_or_default()
        };
        let summary = MessageSummary {
            pass,
            ..outgoing.summary.clone()
        };
        let message = Message {
            standing: standing.clone(),
            passes: passes.to_vec(),
            ..outgoing.message(bcc)
        };
        let delivery = self.seal(me, recipient, &summary, &message, state).await?;
        // a recipient that is not discoverable takes mail only with a pass of its own
        let pass = if recipient == me {
            None
        } else {
            let own = self.client.contacts().reach_pass(recipient).await?;
            own.or_else(|| shared.get(recipient).map(|p| (*p).clone()))
        };
        Ok(Delivery {
            pass: pass.map(|p| p.without_grant()),
            ..delivery
        })
    }

    /// Files the sender's copy under Sent, with how the deliveries to the others went.
    async fn record_sent(&self, own_uuid: &Uuid, to_others: &[DeliveryResult]) -> Result<()> {
        let state = MailboxState {
            folder_uuid: Some(mail_folder::sent()),
            flags: vec![mail_folder::FLAG_SEEN.into()],
            labels: vec![],
        };
        self.set_state_named(&own_uuid.to_string(), &state).await?;
        if !to_others.is_empty() {
            self.client
                .sync()
                .put(DELIVERIES, &own_uuid.to_string(), msgpack(&to_others)?)
                .await?;
        }
        Ok(())
    }

    async fn resolve_recipient(
        &self,
        me: &PeerAddress,
        recipient: &PeerAddress,
    ) -> Result<AccountState> {
        // writing to someone is a direct interaction, so they join the address book
        let state = if recipient == me {
            self.client.resolve_own_state().await?
        } else {
            self.client.contacts().remember(recipient).await?
        };
        generation_of(&state, recipient)?;
        Ok(state)
    }

    pub(super) async fn seal(
        &self,
        me: &PeerAddress,
        recipient: &PeerAddress,
        summary: &MessageSummary,
        message: &Message,
        state: &AccountState,
    ) -> Result<Delivery> {
        let generation = generation_of(state, recipient)?;
        let key = self.client.identity_key().ok_or_else(|| {
            Error::protocol(
                StandardError::Unauthorized,
                "anonymous sessions cannot send mail",
            )
        })?;
        let witness = self
            .client
            .transparency()
            .witness(recipient, Some(state))
            .await?;
        ic::seal_delivery(
            me,
            key,
            recipient,
            &generation.encryption_key,
            generation.number,
            summary,
            message,
            Some(witness),
        )
    }

    /// The recorded outcomes of a sent message, refreshing queued ones.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read. Refreshing a queued outcome fails as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn list_sent_deliveries(&self, sent: &MailboxEntry) -> Result<Vec<DeliveryResult>> {
        let Some(value) = self
            .client
            .sync()
            .get(DELIVERIES, &sent.state_name())
            .await?
        else {
            return Ok(vec![]);
        };
        let recorded: Vec<DeliveryResult> = decode_typed(Encoding::Msgpack, &value)?;
        let queued: Vec<Uuid> = recorded
            .iter()
            .filter(|r| r.status == DeliveryStatus::Queued)
            .map(|r| r.delivery_uuid)
            .collect();
        if queued.is_empty() {
            return Ok(recorded);
        }
        let current: HashMap<Uuid, DeliveryResult> = self
            .list_deliveries(&queued)
            .await?
            .into_iter()
            .map(|r| (r.delivery_uuid, r))
            .collect();
        Ok(recorded
            .into_iter()
            .map(|r| current.get(&r.delivery_uuid).cloned().unwrap_or(r))
            .collect())
    }

    /// Shares items with a note.
    ///
    /// # Errors
    ///
    /// Fails when there is nothing to share, or as [`Self::send`] does.
    pub async fn share(
        &self,
        recipients: Vec<PeerAddress>,
        items: Vec<Shareable>,
        note: Option<&str>,
    ) -> Result<SendResult> {
        if items.is_empty() || items.iter().any(|i| !i.is_well_formed()) {
            return Err(Error::invalid("share at least one well formed item"));
        }
        let mut content = BTreeMap::new();
        if let Some(n) = note {
            content.insert("note".into(), Value::from(n));
        }
        let draft = MailDraft {
            text: note.map(str::to_owned),
            items,
            ..MailDraft::of(InboxMessageType::Share, recipients, content)
        };
        self.send(&draft).await
    }

    /// Sends a trust grant to its grantee, inside its contact reach pass.
    pub(crate) async fn send_grant(
        &self,
        peer: &PeerAddress,
        pass: &ReachPass,
    ) -> Result<SendResult> {
        self.send(&MailDraft::of(
            InboxMessageType::ContactGrant,
            vec![peer.clone()],
            to_map(pass)?,
        ))
        .await
    }
}
