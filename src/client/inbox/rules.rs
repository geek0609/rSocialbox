//! Labels and filter rules of the mailbox. Devices apply the rules when they read, so nothing is written per message.

use super::entries::mail_folder;
use super::{
    Inbox, LABELS, MailboxEntry, MailboxState, RULES, VerificationStatus, msgpack, shared_name,
};
use crate::encoding::{Encoding, decode_typed};
use crate::error::{Error, Result};
use crate::locks::Lock;
use crate::objects::{AccentColor, Importance, is_label, named_enum, utf16_len};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use std::collections::HashSet;
use uuid::Uuid;

/// A label of the mailbox.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailLabel {
    /// The label.
    pub label_uuid: Uuid,
    /// Its name.
    pub name: String,
    /// Its color.
    pub color: Option<AccentColor>,
}

impl MailLabel {
    /// The longest name.
    pub const MAX_NAME: usize = 64;
    /// The most labels of an account.
    pub const MAX_LABELS: usize = 256;

    /// Whether the name is allowed.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        is_label(&self.name, Self::MAX_NAME)
    }
}

named_enum! {
    /// How the conditions of a rule combine.
    pub enum RuleMatch { Unknown = "unknown", All = "all", Any = "any" } default Unknown
}

named_enum! {
    /// What a condition compares.
    pub enum RuleField {
        Unknown = "unknown", Sender = "sender", Domain = "domain", Subject = "subject", Category = "category",
        Attachments = "attachments", Shared = "shared", Importance = "importance", Pass = "pass",
    } default Unknown
}

/// A condition of a rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleCondition {
    /// What it compares.
    pub field: RuleField,
    /// With what.
    pub value: String,
}

impl RuleCondition {
    fn holds(&self, entry: &MailboxEntry) -> bool {
        let Some(summary) = &entry.summary else {
            return false;
        };
        let sender = entry
            .stamp
            .as_ref()
            .filter(|_| entry.verification.is_verified())
            .map(|s| &s.sender);
        let value = self.value.as_str();
        match self.field {
            RuleField::Sender => sender.is_some_and(|s| s.to_string().eq_ignore_ascii_case(value)),
            RuleField::Domain => sender.is_some_and(|s| s.domain().eq_ignore_ascii_case(value)),
            RuleField::Subject => summary
                .subject
                .as_ref()
                .is_some_and(|s| s.to_lowercase().contains(&value.to_lowercase())),
            RuleField::Category => entry.category().name() == value,
            RuleField::Attachments => {
                (summary.attachments > 0) == value.eq_ignore_ascii_case("true")
            }
            RuleField::Shared => summary.shared.is_some_and(|s| shared_name(s) == value),
            RuleField::Importance => {
                let importance = summary
                    .importance
                    .filter(|i| *i != Importance::Unknown)
                    .unwrap_or(Importance::Normal);
                importance.name() == value
            }
            RuleField::Pass => entry
                .item
                .pass_uuid
                .is_some_and(|p| p.to_string().eq_ignore_ascii_case(value)),
            RuleField::Unknown => false,
        }
    }
}

/// A filter rule: what happens to verified messages its conditions hold for.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailRule {
    /// The rule.
    pub rule_uuid: Uuid,
    /// Its name.
    pub name: String,
    /// Its place: rules apply in ascending order.
    #[serde(default)]
    pub position: i32,
    /// Whether it applies.
    #[serde(default)]
    pub enabled: bool,
    /// How the conditions combine.
    #[serde(rename = "match")]
    pub matching: RuleMatch,
    /// The conditions.
    #[serde(default)]
    pub conditions: Vec<RuleCondition>,
    /// The folder messages go to; the first rule that names one decides.
    pub folder_uuid: Option<Uuid>,
    /// The labels messages get.
    #[serde(default)]
    pub labels: Vec<String>,
    /// The flags messages get, `seen` and `flagged` only.
    #[serde(default)]
    pub flags: Vec<String>,
    /// Whether later rules are skipped.
    #[serde(default)]
    pub stop: bool,
}

/// What the rules say of a message.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RuleOutcome {
    /// The folder it goes to.
    pub folder_uuid: Option<Uuid>,
    /// Its labels.
    pub labels: Vec<String>,
    /// Its flags.
    pub flags: Vec<String>,
}

impl MailRule {
    /// The longest name.
    pub const MAX_NAME: usize = 64;
    /// The most conditions.
    pub const MAX_CONDITIONS: usize = 32;
    /// The longest compared value.
    pub const MAX_VALUE: usize = 320;
    /// The most rules of an account.
    pub const MAX_RULES: usize = 256;

    /// Whether everything in it is allowed.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        is_label(&self.name, Self::MAX_NAME)
            && self.matching != RuleMatch::Unknown
            && (1..=Self::MAX_CONDITIONS).contains(&self.conditions.len())
            && self
                .conditions
                .iter()
                .all(|c| utf16_len(&c.value) <= Self::MAX_VALUE)
            && self.labels.len() <= MailLabel::MAX_LABELS
            && self.labels.iter().all(|l| utf16_len(l) <= Self::MAX_VALUE)
            && self
                .flags
                .iter()
                .all(|f| f == mail_folder::FLAG_SEEN || f == mail_folder::FLAG_FLAGGED)
    }

    /// Whether it applies to a message. Only verified messages match, so nobody files mail under another name.
    #[must_use]
    pub fn matches(&self, entry: &MailboxEntry) -> bool {
        if entry.verification.status != VerificationStatus::Verified
            || entry.stamp.is_none()
            || !self.enabled
            || !self.is_well_formed()
        {
            return false;
        }
        match self.matching {
            RuleMatch::All => self.conditions.iter().all(|c| c.holds(entry)),
            _ => self.conditions.iter().any(|c| c.holds(entry)),
        }
    }

    /// Puts rules in the order they apply; those past the limit are left out.
    pub fn order(rules: &mut Vec<Self>) {
        rules.sort_by_key(|r| (r.position, r.rule_uuid));
        rules.truncate(Self::MAX_RULES);
    }

    /// Applies ordered rules to a message; folders that no longer exist are passed over (`None`: not checked).
    #[must_use]
    pub fn apply(
        ordered: &[Self],
        entry: &MailboxEntry,
        folders: Option<&HashSet<Uuid>>,
    ) -> RuleOutcome {
        let mut outcome = RuleOutcome::default();
        for rule in ordered.iter().filter(|r| r.matches(entry)) {
            let folder = rule
                .folder_uuid
                .filter(|f| folders.is_none_or(|held| held.contains(f)));
            outcome.folder_uuid = outcome.folder_uuid.or(folder);
            for (from, to) in [
                (&rule.labels, &mut outcome.labels),
                (&rule.flags, &mut outcome.flags),
            ] {
                for value in from {
                    if !to.contains(value) {
                        to.push(value.clone());
                    }
                }
            }
            if rule.stop {
                break;
            }
        }
        outcome
    }
}

impl Inbox<'_> {
    /// The labels, by name.
    ///
    /// # Errors
    ///
    /// Fails when the sync store cannot be read.
    pub async fn list_labels(&self) -> Result<Vec<MailLabel>> {
        let mut labels: Vec<MailLabel> = self.decode_all(LABELS).await?;
        labels.retain(MailLabel::is_well_formed);
        labels.sort_by_key(|l| l.name.to_lowercase());
        labels.truncate(MailLabel::MAX_LABELS);
        Ok(labels)
    }

    /// Creates or changes a label.
    ///
    /// # Errors
    ///
    /// Fails when the label is not allowed, the account has too many, or the sync store cannot be written.
    pub async fn save_label(&self, label: &MailLabel) -> Result<()> {
        if !label.is_well_formed() {
            return Err(Error::invalid(format!(
                "a label needs a name of at most {} characters",
                MailLabel::MAX_NAME
            )));
        }
        let name = label.label_uuid.to_string();
        self.save_limited(LABELS, &name, MailLabel::MAX_LABELS, msgpack(label)?)
            .await
    }

    /// Deletes a label; `false` when there was none.
    ///
    /// # Errors
    ///
    /// Fails when the sync store cannot be written.
    pub async fn delete_label(&self, label_uuid: &Uuid) -> Result<bool> {
        self.client
            .sync()
            .delete(LABELS, &label_uuid.to_string())
            .await
    }

    /// Puts a label on a message, or takes it off.
    ///
    /// # Errors
    ///
    /// Fails when the sync store cannot be written.
    pub async fn set_label(
        &self,
        entry: &MailboxEntry,
        label_uuid: &Uuid,
        set: bool,
    ) -> Result<()> {
        let label = label_uuid.to_string();
        self.change_state(entry, |mut s| {
            s.labels.retain(|l| *l != label);
            if set {
                s.labels.push(label.clone());
            }
            s
        })
        .await
    }

    /// The filter rules, in the order they apply.
    ///
    /// # Errors
    ///
    /// Fails when the sync store cannot be read.
    pub async fn list_rules(&self) -> Result<Vec<MailRule>> {
        let head = self.client.sync().head(RULES).await?;
        if let Some((held, rules)) = &*self.client.inner.inbox.rules.locked()
            && *held == head
        {
            return Ok(rules.clone());
        }
        let mut rules: Vec<MailRule> = self.decode_all(RULES).await?;
        MailRule::order(&mut rules);
        *self.client.inner.inbox.rules.locked() = Some((head, rules.clone()));
        Ok(rules)
    }

    /// Creates or changes a filter rule.
    ///
    /// # Errors
    ///
    /// Fails when the rule is not allowed, the account has too many, or the sync store cannot be written.
    pub async fn save_rule(&self, rule: &MailRule) -> Result<()> {
        if !rule.is_well_formed() {
            return Err(Error::invalid(format!(
                "a rule needs a name, a match and 1 to {} conditions",
                MailRule::MAX_CONDITIONS
            )));
        }
        let name = rule.rule_uuid.to_string();
        self.save_limited(RULES, &name, MailRule::MAX_RULES, msgpack(rule)?)
            .await
    }

    /// Deletes a filter rule; `false` when there was none.
    ///
    /// # Errors
    ///
    /// Fails when the sync store cannot be written.
    pub async fn delete_rule(&self, rule_uuid: &Uuid) -> Result<bool> {
        self.client
            .sync()
            .delete(RULES, &rule_uuid.to_string())
            .await
    }

    async fn save_limited(
        &self,
        collection: &str,
        name: &str,
        max: usize,
        value: Vec<u8>,
    ) -> Result<()> {
        let held = self.client.sync().list(collection).await?;
        if held.len() >= max && !held.iter().any(|n| n == name) {
            return Err(Error::invalid(format!(
                "an account has at most {max} of these"
            )));
        }
        self.client.sync().put(collection, name, value).await
    }

    /// Every value of a collection that decodes.
    async fn decode_all<T: DeserializeOwned>(&self, collection: &str) -> Result<Vec<T>> {
        let values = self.client.sync().get_all(collection).await?;
        Ok(values
            .values()
            .filter_map(|v| decode_typed(Encoding::Msgpack, v).ok())
            .collect())
    }

    /// The state the rules give a message nobody touched yet.
    pub(super) async fn ruled(&self, entry: &MailboxEntry) -> Result<MailboxState> {
        let rules = self.list_rules().await?;
        let outcome = MailRule::apply(&rules, entry, None);
        Ok(MailboxState {
            folder_uuid: None,
            flags: outcome.flags,
            labels: outcome.labels,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::inbox::MessageVerification;
    use crate::crypto::{SigningKeyPair, uuid_v7};
    use crate::objects::{
        InboxCategory, InboxItem, InboxMessageType, InboxStamp, MessageSummary, PeerAddress,
    };

    fn entry(subject: &str, importance: Option<Importance>, verified: bool) -> MailboxEntry {
        let id = uuid_v7();
        let alice = PeerAddress::parse("alice@coffee.com").unwrap();
        MailboxEntry {
            item: InboxItem {
                item_uuid: uuid_v7(),
                delivery_uuid: id,
                generation: 0,
                key: None,
                summary: None,
                body_size: 0,
                origin: Some("coffee.com".into()),
                received: 1,
                modseq: 1,
                deleted: false,
                category: Some(InboxCategory::Message),
                bot: false,
                forgotten: false,
                pass_uuid: None,
                pass_scope: None,
                body: None,
            },
            summary: Some(MessageSummary {
                kind: InboxMessageType::Mail,
                from: alice.clone(),
                subject: Some(subject.into()),
                time: 1,
                snippet: None,
                attachments: 0,
                thread_uuid: Some(id),
                message_uuid: Some(id),
                shared: None,
                pass: None,
                importance,
            }),
            stamp: Some(InboxStamp::create(
                &alice,
                &PeerAddress::parse("bob@teapot.com").unwrap(),
                id,
                id,
                InboxCategory::Message,
                vec![0; 32],
                vec![0; 32],
                1,
                None,
                &SigningKeyPair::from_seed(&[1; 32]),
            )),
            verification: MessageVerification {
                status: if verified {
                    VerificationStatus::Verified
                } else {
                    VerificationStatus::Invalid
                },
                reason: None,
                signer: None,
                log_seq: 0,
            },
            message_key: None,
        }
    }

    fn rule(position: i32, field: RuleField, value: &str) -> MailRule {
        MailRule {
            rule_uuid: uuid_v7(),
            name: format!("Rule {position}"),
            position,
            enabled: true,
            matching: RuleMatch::All,
            conditions: vec![RuleCondition {
                field,
                value: value.into(),
            }],
            folder_uuid: None,
            labels: vec![],
            flags: vec![],
            stop: false,
        }
    }

    #[test]
    fn only_verified_mail_matches() {
        let work = rule(0, RuleField::Domain, "COFFEE.com");
        assert!(work.matches(&entry("Hi", None, true)));
        assert!(!work.matches(&entry("Hi", None, false)));
        // a forged message about an invoice is never filed where real invoices go
        let bills = rule(0, RuleField::Subject, "invoice");
        assert!(bills.matches(&entry("Invoice 7", None, true)));
        assert!(!bills.matches(&entry("Invoice 7", None, false)));
        let normal = rule(0, RuleField::Importance, "normal");
        assert!(normal.matches(&entry("Hi", None, true)));
        assert!(!normal.matches(&entry("Hi", Some(Importance::High), true)));
        let mut unknown = rule(0, RuleField::Subject, "");
        assert!(unknown.matches(&entry("Hi", None, true)));
        unknown.matching = RuleMatch::Unknown;
        assert!(!unknown.matches(&entry("Hi", None, true)));
        let mut off = rule(0, RuleField::Subject, "");
        off.enabled = false;
        assert!(!off.matches(&entry("Hi", None, true)));
    }

    #[test]
    fn rules_apply_in_order_until_one_stops() {
        let (work, later) = (uuid_v7(), uuid_v7());
        let of = |position, folder, label: &str, stop| MailRule {
            folder_uuid: folder,
            labels: vec![label.into()],
            stop,
            ..rule(position, RuleField::Subject, "REPORT")
        };
        let mut rules = vec![
            of(2, Some(later), "late", false),
            of(1, Some(work), "work", true),
            of(0, None, "first", false),
        ];
        MailRule::order(&mut rules);
        let outcome = MailRule::apply(&rules, &entry("Weekly Report", None, true), None);
        assert_eq!(outcome.folder_uuid, Some(work));
        assert_eq!(outcome.labels, ["first", "work"]);
        let lunch = MailRule::apply(&rules, &entry("Lunch", None, true), None);
        assert_eq!(lunch, RuleOutcome::default());

        // a folder that is gone is passed over
        let rules = [
            of(0, Some(later), "a", false),
            of(1, Some(work), "b", false),
        ];
        let report = entry("Report", None, true);
        let held = HashSet::from([work]);
        let outcome = MailRule::apply(&rules, &report, Some(&held));
        assert_eq!(outcome.folder_uuid, Some(work));

        let mut many: Vec<MailRule> = (0..MailRule::MAX_RULES as i32)
            .map(|i| rule(i, RuleField::Subject, "never"))
            .collect();
        many.push(of(MailRule::MAX_RULES as i32, Some(later), "x", false));
        MailRule::order(&mut many);
        assert_eq!(
            MailRule::apply(&many, &report, None),
            RuleOutcome::default()
        );
    }

    #[test]
    fn rules_and_labels_hold_only_what_is_allowed() {
        // no rule claims that something was done
        for flag in ["answer:accept", "answered", "receipt", "forwarded", "sent"] {
            let mut bad = rule(0, RuleField::Subject, "");
            bad.flags = vec![flag.into()];
            assert!(!bad.is_well_formed(), "{flag}");
            assert!(!bad.matches(&entry("Hi", None, true)), "{flag}");
        }
        let mut seen = rule(0, RuleField::Subject, "");
        seen.flags = vec![mail_folder::FLAG_SEEN.into()];
        assert!(seen.is_well_formed());
        let long = "x".repeat(MailRule::MAX_NAME + 1);
        for name in ["", "   ", "Bad\u{202E}name", "Tab\tname", &long] {
            let mut named = rule(0, RuleField::Subject, "");
            named.name = name.into();
            assert!(!named.is_well_formed(), "{name:?}");
            let label = MailLabel {
                label_uuid: uuid_v7(),
                name: name.into(),
                color: None,
            };
            assert!(!label.is_well_formed(), "{name:?}");
        }
    }
}
