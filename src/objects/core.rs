//! Core objects: session state, challenges, peers, profiles and usage.

use super::boards::utf16_len;
use super::{PeerAddress, validate};
use crate::crypto::{HASH_LENGTH, KEY_LENGTH, TypedKey, hash, pad, seal, unpad, unseal};
use crate::encoding::{Bytes, LpWriter, Value};
use crate::error::{Error, Result};
use crate::objects::BotProfile;
use crate::protocol::{constant, label, now_ms};
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use uuid::Uuid;

/// Session flags: states and the challenges that clear them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum SessionFlag {
    RegistrationRequired,
    AuthenticationRequired,
    RateLimited,
    SetPassword,
    SetOtp,
    SetDisplayName,
    SetFirstName,
    SetMiddleName,
    SetLastName,
    SetEmail,
    SetPhone,
    SetBirthday,
    SetUrl,
    VerPrivacyPolicy,
    VerTermsOfService,
    VerCommunityGuidelines,
    VerEmail,
    VerSms,
    VerPhoneCall,
    VerImageCaptcha,
    VerTextCaptcha,
    VerExternalUrl,
    VerPassword,
    VerOtp,
    VerProofOfWork,
    LogSession,
    LogImport,
    VerInvitation,
    #[serde(other)]
    Unknown,
}

/// The kind of input a challenge asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum InputType {
    None,
    Text,
    Password,
    Otp,
    #[serde(other)]
    Unknown,
}

/// A generic input description.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChallengeInput {
    /// What the challenge asks for.
    #[serde(rename = "type")]
    pub kind: InputType,
    /// The parameter the answer goes in.
    pub parameter: Option<String>,
    /// How long the answer is, when the challenge says.
    pub length: Option<i64>,
    /// Content type of `url` (an image captcha, say).
    pub content_type: Option<String>,
    /// A URL to show or open.
    pub url: Option<String>,
}

/// A pending challenge of a session.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Challenge {
    /// The flag it clears.
    pub flag: SessionFlag,
    /// The method that answers it.
    pub method: Option<String>,
    /// Parameters to send with the answer.
    pub parameters: Option<Value>,
    /// Whether it may be skipped.
    #[serde(default)]
    pub optional: bool,
    /// What to ask the user.
    pub input: Option<ChallengeInput>,
}

/// A session's state (`getSessionState`).
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionInfo {
    /// The session.
    pub session_uuid: Uuid,
    /// Who it is for.
    pub address: Option<PeerAddress>,
    /// Whether it is authenticated.
    #[serde(default)]
    pub authenticated: bool,
    /// Its flags.
    #[serde(default)]
    pub flags: Vec<SessionFlag>,
    /// Challenges still to answer.
    #[serde(default)]
    pub challenges: Vec<Challenge>,
    /// When it was created, in milliseconds since the Unix epoch.
    #[serde(default)]
    pub created: i64,
    /// When it expires, in milliseconds since the Unix epoch.
    #[serde(default)]
    pub expires: i64,
}

/// Profile field names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum InformationFieldName {
    DisplayName,
    FirstName,
    MiddleName,
    LastName,
    EmailAddress,
    PhoneNumber,
    Birthday,
    Url,
    Status,
    LastSeen,
    AccentColor,
    Biography,
    Location,
    #[serde(other)]
    Unknown,
}

named_enum! {
    /// A colour a profile or space is drawn in. The `accent_color` field and property take the name in upper case.
    pub enum AccentColor {
        Red = "red", Orange = "orange", Amber = "amber", Yellow = "yellow", Lime = "lime", Green = "green", Teal = "teal", Cyan = "cyan",
        Blue = "blue", Indigo = "indigo", Violet = "violet", Purple = "purple", Pink = "pink", Rose = "rose", Brown = "brown", Gray = "gray",
    }
}

named_enum! {
    /// A presence, the value of the `status` field.
    pub enum PresenceStatus { Online = "ONLINE", Offline = "OFFLINE", Away = "AWAY", Busy = "BUSY" }
}

impl InformationFieldName {
    /// Longest value of any field.
    pub const MAX_VALUE_LENGTH: usize = 8192;
    /// The longest name, in characters.
    pub const MAX_NAME_LENGTH: usize = 50;
    /// The longest biography, in characters.
    pub const MAX_BIOGRAPHY_LENGTH: usize = 2000;
    /// The longest location, in characters.
    pub const MAX_LOCATION_LENGTH: usize = 100;

    /// Whether a value suits the field.
    #[must_use]
    pub fn validate(self, value: &str) -> bool {
        let length = utf16_len(value);
        if value.trim().is_empty() || length > Self::MAX_VALUE_LENGTH {
            return false;
        }
        match self {
            Self::DisplayName => length >= 3 && validate::text(value, Self::MAX_NAME_LENGTH),
            Self::FirstName | Self::MiddleName | Self::LastName => {
                length >= 2 && validate::text(value, Self::MAX_NAME_LENGTH)
            }
            Self::EmailAddress => validate::email_address(value),
            Self::PhoneNumber => validate::telephone_number(value),
            Self::Birthday => validate::past_date(value),
            Self::Url => validate::http_url(value),
            Self::Status => PresenceStatus::from_name(value).is_some(),
            Self::AccentColor => AccentColor::ALL
                .iter()
                .any(|c| c.name().to_uppercase() == value),
            Self::LastSeen => {
                value.len() <= 15
                    && value.bytes().all(|b| b.is_ascii_digit())
                    && value
                        .parse()
                        .is_ok_and(|t: i64| t <= now_ms() + constant::MAX_CLOCK_SKEW_MS)
            }
            Self::Biography => validate::multiline_text(value, Self::MAX_BIOGRAPHY_LENGTH),
            Self::Location => validate::text(value, Self::MAX_LOCATION_LENGTH),
            Self::Unknown => false,
        }
    }
}

/// A display picture, which is no file: its subject's server keeps the image and hands it to whoever names its
/// identifier.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Picture {
    /// Identifier, new for every image.
    pub picture_uuid: Uuid,
    /// Hash of the image.
    pub hash: Bytes,
    /// Length of the image in bytes.
    pub size: i64,
    /// Key of a private space's picture.
    pub key: Option<Bytes>,
}

impl Picture {
    /// Describes an image, with the key a private space's picture is sealed under.
    pub fn describe(image: &[u8], key: Option<Vec<u8>>) -> Self {
        Self {
            picture_uuid: crate::crypto::uuid_v7(),
            hash: hash(image).to_vec().into(),
            size: image.len() as i64,
            key: key.map(Bytes),
        }
    }

    /// Whether it is well formed.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        !self.picture_uuid.is_nil()
            && self.hash.len() == HASH_LENGTH
            && (3..=constant::MAX_PICTURE_SIZE).contains(&self.size)
            && self.key.as_ref().is_none_or(|k| k.len() == KEY_LENGTH)
    }

    /// Whether an image is the one it describes.
    #[must_use]
    pub fn matches(&self, image: &[u8]) -> bool {
        image.len() as i64 == self.size && hash(image)[..] == self.hash[..]
    }

    /// Writes the signed layout of an optional picture.
    #[must_use]
    pub fn write_optional(w: LpWriter, picture: Option<&Self>) -> LpWriter {
        let Some(p) = picture else {
            return w.bool(false);
        };
        let w = w
            .bool(true)
            .uuid(Some(&p.picture_uuid))
            .lp(&p.hash)
            .int(p.size)
            .bool(p.key.is_some());
        match &p.key {
            Some(key) => w.lp(key),
            None => w,
        }
    }

    fn aad(&self) -> Vec<u8> {
        LpWriter::label(label::PICTURE)
            .uuid(Some(&self.picture_uuid))
            .finish()
    }

    /// Seals a private space's image under the picture's key.
    ///
    /// # Errors
    ///
    /// Fails when the picture carries no key.
    pub fn seal(&self, image: &[u8]) -> Result<Vec<u8>> {
        let key = self
            .key
            .as_ref()
            .ok_or_else(|| Error::crypto("the picture has no key"))?;
        seal(key, &pad(image), &self.aad())
    }

    /// Opens a private space's sealed image.
    ///
    /// # Errors
    ///
    /// Fails when the picture carries no key, or the image does not open with it.
    pub fn open(&self, sealed: &[u8]) -> Result<Vec<u8>> {
        let key = self
            .key
            .as_ref()
            .ok_or_else(|| Error::crypto("the picture has no key"))?;
        unpad(&unseal(key, sealed, &self.aad())?)
    }
}

/// Who may see a profile field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum PrivacyState {
    Public,
    Contacts,
    Private,
    #[serde(other)]
    Unknown,
}

/// A profile field.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InformationField {
    /// Which field it is.
    pub name: InformationFieldName,
    /// The field's value.
    pub value: String,
    /// Who may see the field, `None` for the server's default.
    pub privacy: Option<PrivacyState>,
}

/// Flags a server attaches to peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum PeerFlag {
    Administrator,
    Moderator,
    Verified,
    Bot,
    #[serde(other)]
    Unknown,
}

/// A resolved peer.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Peer {
    /// The address.
    pub address: PeerAddress,
    /// The account key.
    pub account_key: Option<TypedKey>,
    /// The information fields the viewer may see.
    #[serde(default)]
    pub information: Vec<InformationField>,
    /// The peer's flags.
    #[serde(default)]
    pub flags: Vec<PeerFlag>,
    /// When the account registered (ms).
    #[serde(default)]
    pub registered: i64,
    /// The bot's profile, `None` for people.
    pub bot: Option<BotProfile>,
    /// The display picture, `None` if none.
    pub picture: Option<Picture>,
    /// Where the account moved to, when this server only keeps its tombstone. Claimed by the server: follow it only
    /// when the new home's log holds the old address.
    pub moved_to: Option<PeerAddress>,
}

impl Peer {
    /// The value of a profile field.
    #[must_use]
    pub fn field(&self, name: InformationFieldName) -> Option<&str> {
        self.information
            .iter()
            .find(|f| f.name == name)
            .map(|f| f.value.as_str())
    }

    /// The display name, if public.
    #[must_use]
    pub fn display_name(&self) -> Option<&str> {
        self.field(InformationFieldName::DisplayName)
    }
}

/// Usage of one quota scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageEntry {
    /// What is counted: `sync`, `files`, `inbox`, `direct`, a space's address, or `files/<container>` for the account's own uploads into a container.
    pub scope: String,
    /// The bytes used.
    pub bytes: i64,
    /// The byte limit, 0 if none of its own.
    pub bytes_limit: i64,
    /// The items used (records, files, messages), 0 where not counted.
    pub items: i64,
    /// The item limit, 0 if none of its own.
    pub items_limit: i64,
}

/// What a cleanup freed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupFreed {
    /// What was cleaned up.
    pub scope: String,
    /// How many bytes were freed.
    pub bytes: i64,
    /// How many items were freed.
    pub items: i64,
}

/// The result of `requestCleanup`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupResult {
    /// What each scope cleaned up freed, one entry per scope asked for.
    #[serde(default)]
    pub freed: Vec<CleanupFreed>,
    /// The account's usage after the cleanup, as `accountsGetUsage` reports it.
    #[serde(default)]
    pub usage: Vec<UsageEntry>,
}

/// What a cleanup clears.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum CleanupScope {
    Inbox,
    Direct,
    Sync,
    Files,
    #[serde(other)]
    Unknown,
}

/// The outcome of a signature check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum SignatureStatus {
    Verified,
    Invalid,
    NotFound,
    Revoked,
    Expired,
    ResolutionError,
    #[serde(other)]
    Unknown,
}

/// The answer of `verifySignature`.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignatureVerification {
    /// The outcome.
    pub status: SignatureStatus,
    /// The session that signed, when known.
    pub session: Option<super::AccountSession>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enum_fields_are_upper_case() {
        use InformationFieldName::{AccentColor, Status};
        assert!(AccentColor.validate("VIOLET") && Status.validate("AWAY"));
        assert!(!AccentColor.validate("violet") && !Status.validate("away"));
        assert!(!AccentColor.validate("BEIGE"));
    }

    #[test]
    fn a_private_picture_is_sealed_under_its_own_key_and_name() {
        let image = b"\xFF\x0A an image";
        let picture = Picture::describe(image, Some(vec![7; KEY_LENGTH]));
        assert!(
            picture.is_well_formed()
                && picture.matches(image)
                && !picture.matches(b"\xFF\x0A an imagE")
        );
        let sealed = picture.seal(image).unwrap();
        assert_eq!(picture.open(&sealed).unwrap(), image);
        let renamed = Picture {
            picture_uuid: crate::crypto::uuid_v7(),
            ..picture.clone()
        };
        assert!(
            renamed.open(&sealed).is_err(),
            "an image cannot be moved to another identifier"
        );
        assert!(Picture::describe(image, None).seal(image).is_err());
        let signed = |p: Option<&Picture>| Picture::write_optional(LpWriter::new(), p).finish();
        assert_eq!(signed(None), LpWriter::new().bool(false).finish());
        assert_ne!(
            signed(Some(&picture)),
            signed(Some(&Picture {
                key: None,
                ..picture.clone()
            }))
        );
    }
}
