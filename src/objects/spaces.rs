//! Space objects shared by boards and chats: roles, permissions, membership and sealed records.

use super::{InformationFieldName, PeerAddress, validate};
use crate::encoding::{Bytes, LpWriter};
use crate::protocol::constant;
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

named_enum! {
    /// A role in a space.
    pub enum SpaceRole { Visitor = "visitor", Owner = "owner", Admin = "admin", Member = "member", Banned = "banned" } default Visitor
}

named_enum! {
    /// An administrator's permission.
    pub enum SpacePermission {
        Unknown = "unknown", Post = "post", Moderate = "moderate", Ban = "ban", Pin = "pin", Settings = "settings", Members = "members", Promote = "promote",
    } default Unknown
}

named_enum! {
    /// Who writes in a space.
    pub enum SpacePosting { Owners = "owners", Admins = "admins", Members = "members", Everyone = "everyone" } default Owners
}

named_enum! {
    /// How a chat is joined.
    pub enum SpaceJoin { Invite = "invite", Open = "open" } default Invite
}

named_enum! {
    /// What a sealed record holds.
    pub enum RecordClass { Unknown = "unknown", Log = "log", Content = "content" } default Unknown
}

named_enum! {
    /// A property of a space that people read; a list of properties is in this order.
    pub enum SpacePropertyName {
        Title = "title", Description = "description", Topic = "topic", Rules = "rules", Url = "url", Location = "location",
        Language = "language", EmailAddress = "email_address", PhoneNumber = "phone_number", AccentColor = "accent_color",
        Unknown = "unknown",
    } default Unknown
}

impl SpacePropertyName {
    /// Whether a value suits the property.
    #[must_use]
    pub fn validate(self, value: &str) -> bool {
        match self {
            Self::Title | Self::Topic => validate::text(value, constant::SPACE_MAX_TITLE),
            Self::Description | Self::Rules => {
                validate::multiline_text(value, constant::SPACE_MAX_DESCRIPTION)
            }
            Self::Url => InformationFieldName::Url.validate(value),
            Self::Location => InformationFieldName::Location.validate(value),
            Self::Language => validate::language_tag(value),
            Self::EmailAddress => InformationFieldName::EmailAddress.validate(value),
            Self::PhoneNumber => InformationFieldName::PhoneNumber.validate(value),
            Self::AccentColor => InformationFieldName::AccentColor.validate(value),
            Self::Unknown => false,
        }
    }
}

/// A property of a space, set with its settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceProperty {
    /// Which property it is.
    pub name: SpacePropertyName,
    /// The property's value.
    pub value: String,
}

/// A property whose value changed.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpacePropertyChange {
    /// Which property changes.
    pub name: SpacePropertyName,
    /// The new value (none: the property was removed).
    pub value: Option<String>,
}

impl SpaceProperty {
    /// The properties of a title and a description.
    #[must_use]
    pub fn of(title: &str, description: Option<&str>) -> Vec<Self> {
        let titled = Self::with(Vec::new(), SpacePropertyName::Title, Some(title));
        Self::with(titled, SpacePropertyName::Description, description)
    }

    /// A property's value.
    #[must_use]
    pub fn get(properties: &[Self], name: SpacePropertyName) -> Option<&str> {
        properties
            .iter()
            .find(|p| p.name == name)
            .map(|p| p.value.as_str())
    }

    /// The properties with one set, or removed by a blank value, in their order.
    #[must_use]
    pub fn with(
        mut properties: Vec<Self>,
        name: SpacePropertyName,
        value: Option<&str>,
    ) -> Vec<Self> {
        properties.retain(|p| p.name != name);
        if let Some(value) = value.filter(|v| !v.trim().is_empty()) {
            let at = properties.partition_point(|p| p.name < name);
            properties.insert(
                at,
                Self {
                    name,
                    value: value.to_owned(),
                },
            );
        }
        properties
    }

    /// The properties whose values differ.
    #[must_use]
    pub fn changes(before: &[Self], after: &[Self]) -> Vec<SpacePropertyChange> {
        SpacePropertyName::ALL
            .iter()
            .filter(|name| Self::get(before, **name) != Self::get(after, **name))
            .map(|name| SpacePropertyChange {
                name: *name,
                value: Self::get(after, *name).map(str::to_owned),
            })
            .collect()
    }

    /// Whether the properties start with a title, are in order without repeats, and have valid values.
    #[must_use]
    pub fn are_valid(properties: &[Self]) -> bool {
        properties
            .first()
            .is_some_and(|p| p.name == SpacePropertyName::Title)
            && properties.windows(2).all(|p| p[0].name < p[1].name)
            && properties.iter().all(|p| p.name.validate(&p.value))
    }

    /// Writes the signed layout: the count, then each name and value.
    #[must_use]
    pub fn write(w: LpWriter, properties: &[Self]) -> LpWriter {
        properties
            .iter()
            .fold(w.int(properties.len() as i64), |w, p| {
                w.str(p.name.name()).str(&p.value)
            })
    }
}

/// The readers and setters of a space's properties, the same for boards and group chats.
macro_rules! space_properties {
    ($settings:ty) => {
        impl $settings {
            /// A property's value.
            pub fn property(&self, name: $crate::objects::SpacePropertyName) -> Option<&str> {
                $crate::objects::SpaceProperty::get(&self.properties, name)
            }

            /// With a property set, or removed by no value or a blank one.
            pub fn with_property(
                mut self,
                name: $crate::objects::SpacePropertyName,
                value: Option<&str>,
            ) -> Self {
                self.properties = $crate::objects::SpaceProperty::with(
                    std::mem::take(&mut self.properties),
                    name,
                    value,
                );
                self
            }

            /// The title.
            pub fn title(&self) -> Option<&str> {
                self.property($crate::objects::SpacePropertyName::Title)
            }

            /// The description.
            pub fn description(&self) -> Option<&str> {
                self.property($crate::objects::SpacePropertyName::Description)
            }

            /// With a picture.
            pub fn with_picture(mut self, picture: Option<$crate::objects::Picture>) -> Self {
                self.picture = picture;
                self
            }
        }
    };
}
pub(crate) use space_properties;

/// A member's proof of membership in a private space, sent with update cursors and reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceProof {
    /// The epoch of the key (an owner proof names the epoch the owner knows, which may be behind if an administrator moved the board on without it; the owner key is not bound to an epoch).
    pub epoch: i64,
    /// Whether signed with the admin key.
    #[serde(default)]
    pub admin: bool,
    /// When it happened, in milliseconds since the Unix epoch.
    pub time: i64,
    /// The signature over its signing bytes.
    pub signature: Bytes,
    /// Whether signed with the owner key.
    #[serde(default)]
    pub owner: bool,
}

/// A private space's secrets of one epoch.
#[skip_serializing_none]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceSecrets {
    /// The epoch, from 1.
    pub epoch: i64,
    /// The member secret (32 bytes).
    pub member: Bytes,
    /// Admin secret (administrators only).
    pub admin: Option<Bytes>,
}

impl std::fmt::Debug for SpaceSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpaceSecrets")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// A record sealed in a private space.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedRecord {
    /// 16 random bytes chosen by the writer.
    pub record_uuid: Uuid,
    /// Epoch it is sealed under.
    pub epoch: i64,
    /// Governance or content, in the clear for the origin's cleanup.
    #[serde(default = "content_class")]
    pub record_class: RecordClass,
    /// The sealed, padded record.
    pub sealed: Bytes,
    /// The modification sequence of its last change. It only grows, so a client can ask for what changed after one it knows.
    #[serde(default)]
    pub modseq: i64,
    /// When the origin stored it (ms, 0 when submitting), members refuse a record whose signed time lies further after it than the clock skew, so nobody dates what it writes past a mute's or ban's end.
    #[serde(default)]
    pub stored: i64,
    /// The files of the space's container it uses, which the origin keeps as long as the record.
    #[serde(default)]
    pub files: Vec<Uuid>,
}

/// A private space's secrets of one epoch, sealed to one account at the space's origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceKeySlot {
    /// By what the account finds the slot, which tells nobody else whose it is.
    pub tag: Bytes,
    /// The key encapsulation ciphertext.
    pub encapsulation: Bytes,
    /// The secrets, sealed under the encapsulated key.
    pub wrapped_key: Bytes,
}

impl SpaceKeySlot {
    /// The length of a tag, in bytes.
    pub const TAG_LENGTH: usize = 16;
    /// The length of the sealed secrets, in bytes: an epoch, two secrets, a flag and the tag.
    pub const WRAPPED_LENGTH: usize = 12 + 36 + 36 + 12 + 16;

    /// Whether every part has its length.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.tag.len() == Self::TAG_LENGTH
            && self.encapsulation.len() == crate::crypto::Algorithm::X25519MlKem768.output_length()
            && self.wrapped_key.len() == Self::WRAPPED_LENGTH
    }
}

/// An epoch's key slots, as `spacesGetKeys` answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceKeys {
    /// The epoch the slots open to.
    pub epoch: i64,
    /// The epoch the rekey started from, whose member secret the tags derive from.
    pub base: i64,
    /// The space's current epoch.
    pub current: i64,
    /// The slots found.
    #[serde(default)]
    pub slots: Vec<SpaceKeySlot>,
}

/// How far into a space's log an author had read when writing, which reveals an origin that shows two logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceLogHead {
    /// The position, -1 for an empty log.
    pub position: i64,
    /// The hash at that position, empty for an empty log.
    #[serde(default)]
    pub hash: Bytes,
}

impl SpaceLogHead {
    /// The head of an empty log.
    pub const EMPTY: Self = Self {
        position: -1,
        hash: Bytes(Vec::new()),
    };

    /// Whether the hash has the length its position asks for.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        if self.position >= 0 {
            self.hash.len() == crate::crypto::HASH_LENGTH
        } else {
            self.position == -1 && self.hash.is_empty()
        }
    }

    /// Whether this is the head of a log at a position.
    #[must_use]
    pub fn is(&self, position: i64, hash: Option<&[u8]>) -> bool {
        self.position == position && self.hash.as_slice() == hash.unwrap_or_default()
    }
}

fn content_class() -> RecordClass {
    RecordClass::Content
}

/// Longest join request note.
pub const MAX_JOIN_NOTE: usize = 500;

/// A request to join a space.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinRequest {
    /// The account that asks.
    pub address: PeerAddress,
    /// What it wrote, `None` if nothing.
    pub note: Option<String>,
    /// When it was created, in milliseconds since the Unix epoch.
    pub created: i64,
}

/// An open invitation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceInvitation {
    /// The inviting account.
    pub by: PeerAddress,
    /// Offered role (member or admin).
    pub role: SpaceRole,
    /// The administrator permissions, empty for a member.
    pub permissions: BTreeSet<SpacePermission>,
}

impl SpaceInvitation {
    /// Whether it offers the admin role.
    #[must_use]
    pub fn is_admin(&self) -> bool {
        self.role == SpaceRole::Admin
    }
}

/// A ban or mute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceRestriction {
    /// The owner or administrator that placed it.
    pub by: PeerAddress,
    /// When it was placed (the entry's time, ms).
    pub since: i64,
    /// When it ends (ms), 0 for never.
    pub until: i64,
}

impl SpaceRestriction {
    /// Whether it holds at a time.
    #[must_use]
    pub fn holds_at(&self, now: i64) -> bool {
        now >= self.since && (self.until <= 0 || now < self.until)
    }
}

/// Who holds which role in a space, replayed from its log.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SpaceMembership {
    /// The owner, `None` before the space is created.
    pub owner: Option<PeerAddress>,
    /// Administrators and their permissions.
    pub admins: BTreeMap<PeerAddress, BTreeSet<SpacePermission>>,
    /// The members the log keeps (a private space's; public spaces keep none in the log).
    pub members: BTreeSet<PeerAddress>,
    /// The pending invitations.
    pub invited: BTreeMap<PeerAddress, SpaceInvitation>,
    /// The bans, including ones that have ended (callers ask with a time).
    pub banned: BTreeMap<PeerAddress, SpaceRestriction>,
    /// The mutes, including ones that have ended.
    pub muted: BTreeMap<PeerAddress, SpaceRestriction>,
    /// A private space's epoch-key commitments by epoch, from its create and rekey entries.
    pub epochs: BTreeMap<i64, Vec<u8>>,
    /// Since when each account holds its role or invitation, which a later holder of the address does not inherit.
    pub since: BTreeMap<PeerAddress, i64>,
    /// When the newest epoch started.
    pub rekeyed: i64,
}

impl SpaceMembership {
    /// The membership with an epoch's committed keys.
    #[must_use]
    pub fn with_epoch(&self, epoch_keys: &[u8], time: i64) -> Self {
        let mut next = self.clone();
        next.rekeyed = time;
        next.epochs.insert(
            crate::crypto::spaces::epoch_of(epoch_keys),
            epoch_keys.to_vec(),
        );
        next
    }

    /// The newest committed epoch, 0 for none.
    #[must_use]
    pub fn last_epoch(&self) -> i64 {
        self.epochs.keys().next_back().copied().unwrap_or(0)
    }

    /// Why an entry's epoch-key commitment is refused: only a private space's create (epoch 1) and rekeys (each a
    /// later epoch) name an epoch's keys, and they always do.
    #[must_use]
    pub fn check_epoch(
        &self,
        private: bool,
        kind: &str,
        epoch_keys: &[u8],
    ) -> Option<&'static str> {
        let commits = kind == "create" || kind == "rekey";
        if !private || !commits {
            return (!epoch_keys.is_empty())
                .then_some("Only a private space's create and rekey entries name an epoch's keys");
        }
        let epoch = crate::crypto::spaces::epoch_of(epoch_keys);
        let refused = if kind == "create" {
            epoch != 1
        } else {
            epoch <= self.last_epoch()
        };
        refused.then_some(
            "A private space's create names epoch 1, and each rekey a later epoch, with its keys",
        )
    }

    /// A space owned by an account.
    #[must_use]
    pub fn owned(owner: PeerAddress) -> Self {
        Self {
            owner: Some(owner),
            ..Default::default()
        }
    }

    /// The membership after an entry of type `kind` (the entry type's wire name).
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn apply(
        &self,
        kind: &str,
        actor: &PeerAddress,
        target: Option<&PeerAddress>,
        role: Option<SpaceRole>,
        permissions: &[SpacePermission],
        time: i64,
        until: i64,
        keeps_members: bool,
    ) -> Self {
        let mut next = self.clone();
        next.banned.retain(|_, r| r.holds_at(time));
        next.muted.retain(|_, r| r.holds_at(time));
        let restriction = SpaceRestriction {
            by: actor.clone(),
            since: time,
            until,
        };
        match (kind, target) {
            ("create", _) => {
                next.owner = Some(actor.clone());
                next.since.insert(actor.clone(), time);
            }
            ("role", Some(t)) => {
                next.since.remove(t);
                next.admins.remove(t);
                next.members.remove(t);
                next.invited.remove(t);
                if role == Some(SpaceRole::Admin) {
                    next.admins
                        .insert(t.clone(), Self::permissions(permissions));
                    next.since.insert(t.clone(), time);
                } else if role == Some(SpaceRole::Member) && keeps_members {
                    next.members.insert(t.clone());
                    next.since.insert(t.clone(), time);
                }
            }
            ("transfer", Some(t)) => {
                next.admins.remove(t);
                next.members.remove(t);
                if let Some(owner) = next.owner.take() {
                    next.admins.insert(
                        owner,
                        SpacePermission::ALL
                            .iter()
                            .copied()
                            .filter(|p| *p != SpacePermission::Unknown)
                            .collect(),
                    );
                }
                next.owner = Some(t.clone());
                next.since.insert(t.clone(), time);
            }
            ("invite", Some(t)) => {
                let admin = role == Some(SpaceRole::Admin);
                let invitation = SpaceInvitation {
                    by: actor.clone(),
                    role: if admin {
                        SpaceRole::Admin
                    } else {
                        SpaceRole::Member
                    },
                    permissions: if admin {
                        Self::permissions(permissions)
                    } else {
                        BTreeSet::new()
                    },
                };
                next.invited.insert(t.clone(), invitation);
                next.since.insert(t.clone(), time);
            }
            ("withdraw", Some(t)) => {
                next.since.remove(t);
                next.invited.remove(t);
            }
            ("decline", _) => {
                next.since.remove(actor);
                next.invited.remove(actor);
            }
            ("join", _) => {
                next.since.insert(actor.clone(), time);
                match next.invited.remove(actor) {
                    Some(i) if i.is_admin() => {
                        next.admins.insert(actor.clone(), i.permissions);
                    }
                    _ if keeps_members => {
                        next.members.insert(actor.clone());
                    }
                    _ => {
                        next.since.remove(actor);
                    }
                }
            }
            ("leave", _) => {
                next.since.remove(actor);
                next.admins.remove(actor);
                next.members.remove(actor);
            }
            ("ban", Some(t)) => {
                next.admins.remove(t);
                next.members.remove(t);
                next.invited.remove(t);
                next.muted.remove(t);
                next.since.remove(t);
                next.banned.insert(t.clone(), restriction);
            }
            ("unban", Some(t)) => {
                next.banned.remove(t);
            }
            ("mute", Some(t)) => {
                next.muted.insert(t.clone(), restriction);
            }
            ("unmute", Some(t)) => {
                next.muted.remove(t);
            }
            _ => {}
        }
        next
    }

    /// An account's role at a time.
    #[must_use]
    pub fn role_of(&self, account: Option<&PeerAddress>, now: i64) -> SpaceRole {
        let Some(account) = account else {
            return SpaceRole::Visitor;
        };
        if self.owner.as_ref() == Some(account) {
            SpaceRole::Owner
        } else if self.banned_by(account, now).is_some() {
            SpaceRole::Banned
        } else if self.admins.contains_key(account) {
            SpaceRole::Admin
        } else if self.members.contains(account) {
            SpaceRole::Member
        } else {
            SpaceRole::Visitor
        }
    }

    /// Who banned an account, if a ban holds.
    #[must_use]
    pub fn banned_by(&self, account: &PeerAddress, now: i64) -> Option<&PeerAddress> {
        self.banned
            .get(account)
            .filter(|r| r.holds_at(now))
            .map(|r| &r.by)
    }

    /// Who muted an account, if a mute holds.
    #[must_use]
    pub fn muted_by(&self, account: &PeerAddress, now: i64) -> Option<&PeerAddress> {
        self.muted
            .get(account)
            .filter(|r| r.holds_at(now))
            .map(|r| &r.by)
    }

    /// Bans holding at a time.
    #[must_use]
    pub fn bans_at(&self, now: i64) -> BTreeMap<PeerAddress, SpaceRestriction> {
        self.banned
            .iter()
            .filter(|(_, r)| r.holds_at(now))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    /// Mutes holding at a time.
    #[must_use]
    pub fn mutes_at(&self, now: i64) -> BTreeMap<PeerAddress, SpaceRestriction> {
        self.muted
            .iter()
            .filter(|(_, r)| r.holds_at(now))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    /// Owner, administrators and members.
    #[must_use]
    pub fn size(&self) -> usize {
        self.owner.is_some() as usize + self.admins.len() + self.members.len()
    }

    /// A permission set without `unknown`.
    #[must_use]
    pub fn permissions(permissions: &[SpacePermission]) -> BTreeSet<SpacePermission> {
        permissions
            .iter()
            .copied()
            .filter(|p| *p != SpacePermission::Unknown)
            .collect()
    }
}

/// Most key tags of one `spaces.getKeys` call.
pub const MAX_KEY_TAGS: usize = 64;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_not_printed() {
        let secrets = SpaceSecrets {
            epoch: 3,
            member: Bytes(vec![7; 32]),
            admin: Some(Bytes(vec![8; 32])),
        };
        assert_eq!(format!("{secrets:?}"), "SpaceSecrets { epoch: 3, .. }");
    }

    #[test]
    fn properties_keep_their_order_and_signed_form() {
        use SpacePropertyName as N;
        let properties = SpaceProperty::of("Coffee", Some("Beans"));
        let properties = SpaceProperty::with(properties, N::AccentColor, Some("AMBER"));
        let properties = SpaceProperty::with(properties, N::Topic, Some("Espresso"));
        assert_eq!(
            properties.iter().map(|p| p.name).collect::<Vec<_>>(),
            [N::Title, N::Description, N::Topic, N::AccentColor]
        );
        assert!(SpaceProperty::are_valid(&properties));
        // int(count) || str(name) || str(value) …
        let signed =
            SpaceProperty::write(LpWriter::new(), &SpaceProperty::of("Coffee", None)).finish();
        assert_eq!(
            signed,
            LpWriter::new().int(1).str("title").str("Coffee").finish()
        );

        let after = SpaceProperty::with(
            SpaceProperty::with(properties.clone(), N::Topic, Some(" ")),
            N::Url,
            Some("https://coffee.com"),
        );
        assert_eq!(
            SpaceProperty::changes(&properties, &after),
            [
                SpacePropertyChange {
                    name: N::Topic,
                    value: None
                },
                SpacePropertyChange {
                    name: N::Url,
                    value: Some("https://coffee.com".into())
                }
            ]
        );

        let property = |name, value: &str| SpaceProperty {
            name,
            value: value.into(),
        };
        assert!(!SpaceProperty::are_valid(&[]), "a title is required");
        assert!(
            !SpaceProperty::are_valid(&[property(N::Topic, "x")]),
            "a title is required"
        );
        assert!(
            !SpaceProperty::are_valid(&[property(N::Title, "x"), property(N::Title, "y")]),
            "no repeats"
        );
        assert!(
            !SpaceProperty::are_valid(&[
                property(N::Title, "x"),
                property(N::Topic, "y"),
                property(N::Description, "z")
            ]),
            "in order"
        );
        assert!(
            !SpaceProperty::are_valid(&[property(N::Title, "x"), property(N::Url, "coffee")]),
            "valid values"
        );
        assert!(
            !SpaceProperty::are_valid(&[property(N::Title, "x\ny")]),
            "a title is one line"
        );
    }

    #[test]
    fn settings_round_trip_through_the_schema() {
        let settings = crate::objects::ChatSettings::group("Coffee", None)
            .with_property(SpacePropertyName::Language, Some("pt-BR"))
            .with_picture(Some(crate::objects::Picture::describe(
                b"\xFF\x0Aimage",
                Some(vec![7; 32]),
            )));
        let encoded =
            crate::encoding::schema::encode_typed("objects/chats.capnp:ChatSettings", &settings)
                .unwrap();
        let decoded: crate::objects::ChatSettings = crate::encoding::schema::decode_typed(
            "objects/chats.capnp:ChatSettings",
            &encoded,
            1 << 16,
        )
        .unwrap();
        assert_eq!(decoded, settings);
        assert!(decoded.is_valid());
    }
}
