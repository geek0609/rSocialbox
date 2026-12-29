//! Drafts of mail, and what sending and opening return.

use super::entries::MailboxEntry;
use crate::encoding::{Value, to_value};
use crate::error::{Error, Result};
use crate::objects::{
    AliasRole, DeliveryResult, FileReference, Importance, InboxMessageType, MailContent, Message,
    MessageAlias, NotificationContent, PeerAddress, Shareable, SharedPass,
};
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use std::collections::BTreeMap;
use uuid::Uuid;

/// A message being written.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MailDraft {
    /// What kind of message it is.
    #[serde(rename = "type")]
    pub kind: InboxMessageType,
    /// The recipients.
    #[serde(default)]
    pub to: Vec<PeerAddress>,
    /// The recipients of copies, shown to everyone.
    #[serde(default)]
    pub cc: Vec<PeerAddress>,
    /// The recipients of blind copies, hidden from everyone else.
    #[serde(default)]
    pub bcc: Vec<PeerAddress>,
    /// The subject.
    pub subject: Option<String>,
    /// The body, rich markup for mail and basic markup for other types.
    pub text: Option<String>,
    /// Content of non-mail types.
    #[serde(default)]
    pub content: BTreeMap<String, Value>,
    /// Items shared with the message.
    #[serde(default)]
    pub items: Vec<Shareable>,
    /// The message this one answers.
    pub in_reply_to: Option<Uuid>,
    /// Earlier messages of the thread.
    #[serde(default)]
    pub references: Vec<Uuid>,
    /// The thread the message belongs to.
    pub thread_uuid: Option<Uuid>,
    /// Aliases (bots and hosts).
    #[serde(default)]
    pub aliases: Vec<MessageAlias>,
    /// Where answers go instead of to the sender.
    #[serde(default)]
    pub reply_to: Vec<PeerAddress>,
    /// Whether to ask the recipients for a read receipt.
    #[serde(default)]
    pub read_receipt: bool,
    /// How important it is.
    pub importance: Option<Importance>,
    /// Passes that reach the others in the thread.
    #[serde(default)]
    pub passes: Vec<SharedPass>,
}

impl MailDraft {
    /// A message of a type with content.
    #[must_use]
    pub fn of(
        kind: InboxMessageType,
        to: Vec<PeerAddress>,
        content: BTreeMap<String, Value>,
    ) -> Self {
        Self {
            kind,
            to,
            cc: vec![],
            bcc: vec![],
            subject: None,
            text: None,
            content,
            items: vec![],
            in_reply_to: None,
            references: vec![],
            thread_uuid: None,
            aliases: vec![],
            reply_to: vec![],
            read_receipt: false,
            importance: None,
            passes: vec![],
        }
    }

    /// A mail with a subject and plain text.
    #[must_use]
    pub fn mail(to: Vec<PeerAddress>, subject: &str, text: &str) -> Self {
        Self {
            subject: Some(subject.into()),
            text: Some(text.into()),
            ..Self::of(InboxMessageType::Mail, to, BTreeMap::new())
        }
    }

    /// A notification.
    ///
    /// # Errors
    ///
    /// Fails when the content is not valid for a notification.
    pub fn notification(
        to: Vec<PeerAddress>,
        content: &NotificationContent,
        thread_uuid: Option<Uuid>,
    ) -> Result<Self> {
        Ok(Self {
            subject: content.title.clone(),
            text: content.text.clone(),
            thread_uuid,
            ..Self::of(InboxMessageType::Notification, to, to_map(content)?)
        })
    }

    /// The draft with files attached.
    pub fn with_attachments(self, attachments: Vec<FileReference>) -> Self {
        Self {
            items: attachments.into_iter().map(Shareable::file).collect(),
            ..self
        }
    }

    /// The files it carries.
    #[must_use]
    pub fn attachments(&self) -> Vec<&FileReference> {
        Shareable::all_references(&self.items)
    }

    /// A reply (to the sender, or to everyone with `all`).
    #[must_use]
    pub fn reply_to(
        original: &Message,
        me: &PeerAddress,
        all: bool,
        subject_prefix: Option<&str>,
        text: &str,
    ) -> Self {
        let of = |role: AliasRole, to: AliasRole| {
            let held = original.aliases.iter().filter(move |a| a.role == role);
            held.map(move |a| MessageAlias {
                role: to,
                alias: a.alias.clone(),
            })
        };
        let mut aliases: Vec<MessageAlias> = vec![];
        let mut to: Vec<PeerAddress> = vec![];
        if &original.from == me {
            to.clone_from(&original.to);
            aliases.extend(of(AliasRole::To, AliasRole::To));
            if all {
                aliases.extend(of(AliasRole::Cc, AliasRole::Cc));
            }
        } else {
            let mail = Some(original)
                .filter(|o| o.kind == InboxMessageType::Mail)
                .and_then(|o| o.content_as::<MailContent>().ok());
            for target in mail.iter().flat_map(|m| m.reply_targets()) {
                if target != me && !to.contains(target) {
                    to.push(target.clone());
                }
            }
            if to.is_empty() {
                to.push(original.from.clone());
                aliases.extend(of(AliasRole::From, AliasRole::To));
            }
            if all {
                aliases.extend(of(AliasRole::To, AliasRole::Cc));
                aliases.extend(of(AliasRole::Cc, AliasRole::Cc));
            }
        }
        let mut cc = vec![];
        if all {
            for p in original.to.iter().chain(&original.cc) {
                if p != me && !to.contains(p) && !cc.contains(p) {
                    cc.push(p.clone());
                }
            }
        }
        let mut references = original.reference_uuids.clone();
        references.push(original.message_uuid);
        Self {
            cc,
            subject: Some(prefixed(subject_prefix, original.subject.as_deref())),
            text: Some(text.into()),
            in_reply_to: Some(original.message_uuid),
            references,
            aliases,
            passes: original.passes.clone(),
            thread_uuid: Some(original.thread_uuid.unwrap_or(original.message_uuid)),
            ..Self::of(InboxMessageType::Mail, to, BTreeMap::new())
        }
    }

    /// A forward with files.
    #[must_use]
    pub fn forward_of(
        original: &Message,
        subject_prefix: Option<&str>,
        text: &str,
        files: Vec<FileReference>,
    ) -> Self {
        Self {
            subject: Some(prefixed(subject_prefix, original.subject.as_deref())),
            text: Some(text.into()),
            references: vec![original.message_uuid],
            ..Self::of(InboxMessageType::Mail, vec![], BTreeMap::new()).with_attachments(files)
        }
    }
}

pub(super) fn prefixed(prefix: Option<&str>, subject: Option<&str>) -> String {
    let base = subject.unwrap_or_default();
    match prefix {
        Some(p)
            if !base
                .get(..p.len())
                .is_some_and(|b| b.eq_ignore_ascii_case(p)) =>
        {
            format!("{p}{base}")
        }
        _ => base.to_owned(),
    }
}

pub(crate) fn to_map<T: Serialize>(value: &T) -> Result<BTreeMap<String, Value>> {
    match to_value(value)? {
        Value::Map(entries) => Ok(entries
            .into_iter()
            .filter_map(|(k, v)| k.as_str().map(|k| (k.to_owned(), v)))
            .collect()),
        _ => Err(Error::invalid("content is a map")),
    }
}

/// What a sent message did.
#[derive(Debug, Clone)]
pub struct SendResult {
    /// The sent message's UUID.
    pub message_uuid: Uuid,
    /// The sender's own copy.
    pub sent_delivery_uuid: Uuid,
    /// Outcomes of the deliveries to others.
    pub results: Vec<DeliveryResult>,
}

/// A message opened and checked against what its sender signed.
#[derive(Debug, Clone)]
pub struct OpenedMessage {
    /// The mailbox entry the message came from.
    pub entry: MailboxEntry,
    /// The message (aliases only from bots and hosts).
    pub message: Message,
    /// The mail's content, `None` for other kinds of message.
    pub mail: Option<MailContent>,
    /// Attachments (files of the items).
    pub attachments: Vec<FileReference>,
    /// Items that passed the checks.
    pub items: Vec<Shareable>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(address: &str) -> PeerAddress {
        PeerAddress::parse(address).unwrap()
    }

    fn mail(from: &str, reply_to: &[&str], aliases: Vec<MessageAlias>) -> Message {
        let id = crate::crypto::uuid_v7();
        let reply_to: Vec<Value> = reply_to.iter().map(|a| Value::from(*a)).collect();
        Message {
            kind: InboxMessageType::Mail,
            message_uuid: id,
            thread_uuid: Some(id),
            from: peer(from),
            to: vec![peer("bob@teapot.com")],
            cc: vec![],
            bcc: vec![],
            subject: Some("Hello".into()),
            time: 1,
            in_reply_to_uuid: None,
            reference_uuids: vec![],
            content: BTreeMap::from([
                ("text".into(), "Hi".into()),
                ("reply_to".into(), Value::Array(reply_to)),
            ]),
            items: vec![],
            aliases,
            standing: None,
            passes: vec![],
        }
    }

    fn gmail(role: AliasRole) -> MessageAlias {
        MessageAlias {
            role,
            alias: crate::objects::Alias {
                address: "alice@gmail.com".into(),
                name: Some("Alice".into()),
                network: Some("email".into()),
                picture: None,
            },
        }
    }

    #[test]
    fn replies_go_where_the_mail_asks() {
        let bob = peer("bob@teapot.com");
        let reply = |m: &Message| MailDraft::reply_to(m, &bob, false, None, "Hello back");
        // through a bridge, the outside sender is named
        let bridged = mail("emailbot@coffee.com", &[], vec![gmail(AliasRole::From)]);
        assert_eq!(reply(&bridged).to, [peer("emailbot@coffee.com")]);
        assert_eq!(reply(&bridged).aliases, [gmail(AliasRole::To)]);

        let desk = "desk@coffee.com";
        assert_eq!(
            reply(&mail("alice@coffee.com", &[desk], vec![])).to,
            [peer(desk)]
        );
        // a malformed Reply-To is ignored
        let host = mail("alice@coffee.com", &["host@coffee.com"], vec![]);
        assert_eq!(reply(&host).to, [peer("alice@coffee.com")]);

        // never back to the one replying, and nobody twice
        let named = ["bob@teapot.com", desk, desk];
        let several = mail("emailbot@coffee.com", &named, vec![gmail(AliasRole::From)]);
        assert_eq!(reply(&several).to, [peer(desk)]);
        assert!(reply(&several).aliases.is_empty());
        let own = mail("emailbot@coffee.com", &named[..1], vec![]);
        assert_eq!(reply(&own).to, [peer("emailbot@coffee.com")]);
    }
}
