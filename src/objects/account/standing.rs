//! An account's standing on its server, signed by the server.

use crate::crypto::{SigningKeyPair, TypedKey};
use crate::encoding::{Bytes, LpWriter};
use crate::objects::{PeerAddress, Signed};
use crate::protocol::{constant, label, now_ms};
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;

/// Where an account stands with its server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum StandingStatus {
    Active,
    Disabled,
    NotFound,
    SessionExpired,
    #[serde(other)]
    Unknown,
}

impl StandingStatus {
    fn name(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Disabled => "disabled",
            Self::NotFound => "not_found",
            Self::SessionExpired => "session_expired",
            Self::Unknown => "unknown",
        }
    }
}

/// A home server's signed statement that an account (and session) is in good standing.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Standing {
    /// The account.
    pub address: PeerAddress,
    /// The session, if asked about one.
    pub session_key: Option<TypedKey>,
    /// The account status.
    pub status: StandingStatus,
    /// The seq of the account log head the server holds, -1 if it holds none.
    pub log_seq: i64,
    /// The hash of that head, empty if none.
    pub log_hash: Bytes,
    /// When it was signed, in milliseconds since the Unix epoch.
    pub issued: i64,
    /// When it expires, in milliseconds since the Unix epoch.
    pub expires: i64,
    /// The host key that signed it, one of the server's published keys.
    pub host_key: TypedKey,
    /// The signature over its signing bytes.
    pub signature: Bytes,
}

impl Signed for Standing {
    fn tbs(&self) -> Vec<u8> {
        LpWriter::label(label::STANDING)
            .str(&self.address.to_string())
            .key(self.session_key.as_ref())
            .str(self.status.name())
            .int(self.log_seq)
            .lp(&self.log_hash)
            .int(self.issued)
            .int(self.expires)
            .key(Some(&self.host_key))
            .finish()
    }
    fn signer(&self) -> Option<&TypedKey> {
        Some(&self.host_key)
    }
    fn signature(&self) -> &[u8] {
        &self.signature
    }
    fn is_well_formed(&self) -> bool {
        self.expires - self.issued <= constant::MAX_STANDING_LIFETIME_MS
    }
}

impl Standing {
    /// A standing signed now, valid for at most [`constant::MAX_STANDING_LIFETIME_MS`]. `head` is the account log's head.
    #[must_use]
    pub fn create(
        address: &PeerAddress,
        session_key: Option<&TypedKey>,
        status: StandingStatus,
        head: (i64, &[u8]),
        lifetime_ms: i64,
        host: &SigningKeyPair,
    ) -> Self {
        let issued = now_ms();
        let mut standing = Self {
            address: address.clone(),
            session_key: session_key.cloned(),
            status,
            log_seq: head.0,
            log_hash: head.1.into(),
            issued,
            expires: issued + lifetime_ms.min(constant::MAX_STANDING_LIFETIME_MS),
            host_key: host.public_key().clone(),
            signature: Bytes::default(),
        };
        standing.signature = Bytes(host.sign(&standing.tbs()));
        standing
    }

    /// Whether the standing is current and its signature verifies (the host key's trust is checked separately).
    #[must_use]
    pub fn verify(&self, now: i64) -> bool {
        self.issued <= now + constant::MAX_CLOCK_SKEW_MS
            && self.expires > now
            && self.verify_signature()
    }

    /// Whether the account is active.
    #[must_use]
    pub fn is_good(&self) -> bool {
        self.status == StandingStatus::Active
    }
}

/// The standings that attest a session of an account, apart from whether their host keys were the server's.
pub fn attesting<'s>(
    standings: &'s [Standing],
    address: &PeerAddress,
    session_key: &TypedKey,
) -> impl Iterator<Item = &'s Standing> {
    let latest = now_ms() + constant::MAX_STANDING_LIFETIME_MS;
    standings.iter().filter(move |s| {
        s.is_good()
            && s.address == *address
            && s.session_key.as_ref() == Some(session_key)
            && s.issued <= latest
            && s.verify_signature()
    })
}

/// Whether trusted standings cover a time: they prove a session of a deleted account that was open then.
#[must_use]
pub fn attest_time<'s>(trusted: impl IntoIterator<Item = &'s Standing>, time: i64) -> bool {
    let margin = constant::MAX_STANDING_LIFETIME_MS;
    let (from, to) = trusted
        .into_iter()
        .fold((i64::MAX, i64::MIN), |(from, to), s| {
            (from.min(s.issued), to.max(s.issued))
        });
    from != i64::MAX && time >= from - margin && time <= to + margin
}

/// What a client knows of the author of a message, post, comment or mail, best first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorStatus {
    /// The author's account log proves the session that signed.
    Verified,
    /// The account is deleted, and a standing from before proves the session.
    Deleted,
    /// The session is proven, but the transparency witness it names is not.
    WitnessInvalid,
    /// Nothing proves the author: the log does not name the session.
    Unconfirmed,
    /// The author's server did not answer, so nothing is known yet.
    Unavailable,
}

impl AuthorStatus {
    /// Whether the author is proven.
    #[must_use]
    pub fn is_proven(self) -> bool {
        self <= Self::WitnessInvalid
    }

    /// The weaker of two statuses.
    #[must_use]
    pub fn weaker(self, other: Self) -> Self {
        self.max(other)
    }
}
