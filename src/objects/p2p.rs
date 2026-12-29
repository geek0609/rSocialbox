//! Calls between devices (the p2p function set): signals signed by a device's session, the envelopes servers carry
//! them in, and the state of a scope's group call. The media itself travels between the devices, never through this
//! crate.

use super::boards::is_label;
use super::{MAX_ADDRESS_LENGTH, PeerAddress, Signed};
use crate::crypto::{Algorithm, SealedKey, SigningKeyPair, TypedKey, hash};
use crate::encoding::content::content;
use crate::encoding::{Bytes, LpWriter, Received, encode_content};
use crate::error::Result;
use crate::protocol::{label, now_ms};
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use uuid::Uuid;

named_enum! {
    /// What a signal says.
    pub enum P2pSignalType {
        Unknown = "unknown", Ring = "ring", Accept = "accept", Decline = "decline", Busy = "busy", Cancel = "cancel", Join = "join",
        Heartbeat = "heartbeat", Leave = "leave", Hangup = "hangup", Media = "media", Settings = "settings", Control = "control", Offer = "offer",
        Answer = "answer", Renegotiate = "renegotiate", Candidate = "candidate", Key = "key", Forward = "forward",
    } default Unknown
}

impl P2pSignalType {
    /// Whether the signal goes to one device (sealed to its key) rather than to the whole call.
    #[must_use]
    pub fn is_directed(self) -> bool {
        matches!(
            self,
            Self::Offer
                | Self::Answer
                | Self::Renegotiate
                | Self::Candidate
                | Self::Key
                | Self::Forward
        )
    }

    /// The envelope type servers carry it in.
    #[must_use]
    pub fn envelope_type(self) -> P2pEnvelopeType {
        match self {
            Self::Ring => P2pEnvelopeType::Ring,
            Self::Join => P2pEnvelopeType::Join,
            Self::Heartbeat => P2pEnvelopeType::Heartbeat,
            Self::Leave => P2pEnvelopeType::Leave,
            Self::Settings => P2pEnvelopeType::Settings,
            Self::Control => P2pEnvelopeType::Control,
            _ => P2pEnvelopeType::Signal,
        }
    }
}

named_enum! {
    /// How servers treat an envelope.
    pub enum P2pEnvelopeType {
        Unknown = "unknown", Ring = "ring", Join = "join", Heartbeat = "heartbeat", Leave = "leave", Settings = "settings", Control = "control",
        Signal = "signal",
    } default Unknown
}

named_enum! {
    /// A kind of media.
    pub enum P2pMediaType { Unknown = "unknown", Audio = "audio", Video = "video", Screen = "screen", Data = "data" } default Unknown
}

named_enum! {
    /// Who may use something in a group call.
    pub enum P2pPolicy { Unknown = "unknown", Everyone = "everyone", Admins = "admins", Off = "off" } default Unknown
}

named_enum! {
    /// A moderator's action.
    pub enum P2pControlType { Unknown = "unknown", Mute = "mute", Unmute = "unmute", Volume = "volume", Remove = "remove" } default Unknown
}

named_enum! {
    /// A step of asking for a forwarded stream.
    pub enum P2pForwardType { Unknown = "unknown", Subscribe = "subscribe", Accept = "accept", Full = "full", Cancel = "cancel" } default Unknown
}

named_enum! {
    /// How a direct call ended.
    pub enum P2pCallOutcome {
        Unknown = "unknown", Answered = "answered", Missed = "missed", Declined = "declined", Cancelled = "cancelled", Failed = "failed",
    } default Unknown
}

/// A group call's settings.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pCallSettings {
    /// The call's title, empty for none.
    pub title: Option<String>,
    /// Who may send video.
    pub video: Option<P2pPolicy>,
    /// Who shares a screen.
    pub screen: Option<P2pPolicy>,
    /// Who may send audio.
    pub speak: Option<P2pPolicy>,
}

impl P2pCallSettings {
    /// The longest title.
    pub const MAX_TITLE: usize = 300;

    /// Whether the settings are well formed.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        let known = |p: Option<P2pPolicy>| p.is_some_and(|p| p != P2pPolicy::Unknown);
        self.title
            .as_deref()
            .is_none_or(|t| t.is_empty() || is_label(t, Self::MAX_TITLE))
            && known(self.video)
            && known(self.screen)
            && known(self.speak)
    }
}

/// A moderator's action on a group call's participant.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pControl {
    /// What it does.
    #[serde(rename = "type")]
    pub kind: Option<P2pControlType>,
    /// The participant's account.
    pub target: Option<PeerAddress>,
    /// One device of the participant, `None` for all of them.
    pub target_key: Option<TypedKey>,
    /// Volume in percent (volume).
    #[serde(default)]
    pub volume: i32,
}

impl P2pControl {
    /// The loudest volume.
    pub const MAX_VOLUME: i32 = 200;

    /// Whether the action is well formed.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.kind.is_some_and(|k| k != P2pControlType::Unknown)
            && self.target.as_ref().is_some_and(|t| !t.is_host())
            && (0..=Self::MAX_VOLUME).contains(&self.volume)
    }
}

/// What a device of a group call sends and forwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct P2pCapacity {
    /// Whether it sends media.
    #[serde(default)]
    pub send: bool,
    /// Devices it sends to directly.
    #[serde(default)]
    pub direct_slots: i32,
    /// Streams it forwards for others.
    #[serde(default)]
    pub forward_slots: i32,
}

impl P2pCapacity {
    /// The most slots of either kind.
    pub const MAX_SLOTS: i32 = 1_000;

    /// Whether it is well formed.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        (0..=Self::MAX_SLOTS).contains(&self.direct_slots)
            && (0..=Self::MAX_SLOTS).contains(&self.forward_slots)
    }
}

/// A device's own microphone, camera and screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct P2pMediaState {
    /// Whether the microphone is on.
    #[serde(default)]
    pub audio: bool,
    /// Whether the camera is on.
    #[serde(default)]
    pub video: bool,
    /// Whether a screen is shared.
    #[serde(default)]
    pub screen: bool,
}

/// A sender's `SFrame` key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pSframeKey {
    /// The SFrame key id.
    #[serde(default)]
    pub key_id: i64,
    /// The base key.
    #[serde(default)]
    pub key: Bytes,
}

impl std::fmt::Debug for P2pSframeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("P2pSframeKey")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl P2pSframeKey {
    /// The shortest key.
    pub const MIN_KEY: usize = 32;
    /// The longest key.
    pub const MAX_KEY: usize = 64;

    /// Whether it is well formed.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.key_id >= 0 && (Self::MIN_KEY..=Self::MAX_KEY).contains(&self.key.len())
    }
}

/// A step of asking for a forwarded stream.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pForward {
    /// The step.
    #[serde(rename = "type")]
    pub kind: Option<P2pForwardType>,
    /// The device whose stream is forwarded.
    pub sender_key: Option<TypedKey>,
    /// Devices that forward it.
    #[serde(default)]
    pub forwarders: Vec<TypedKey>,
}

impl P2pForward {
    /// The most forwarders.
    pub const MAX_FORWARDERS: usize = 64;

    /// Whether it is well formed.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.kind.is_some_and(|k| k != P2pForwardType::Unknown)
            && self.sender_key.is_some()
            && self.forwarders.len() <= Self::MAX_FORWARDERS
    }
}

/// What a signal carries; each type uses its own members.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct P2pPayload {
    /// Media offered or accepted.
    #[serde(default)]
    pub media: Vec<P2pMediaType>,
    /// The call key devices seal directed signals to.
    pub call_key: Option<TypedKey>,
    /// The joining device's session.
    pub session_uuid: Option<Uuid>,
    /// A WebRTC session description (`offer`, `answer`, `renegotiate`).
    pub sdp: Option<String>,
    /// ICE candidates (`candidate`), none to end them.
    #[serde(default)]
    pub candidates: Vec<String>,
    /// A group call's settings (`join` that starts a call, `settings`).
    pub settings: Option<P2pCallSettings>,
    /// A moderator's action (`control`).
    pub control: Option<P2pControl>,
    /// Sending and forwarding capacity.
    pub capacity: Option<P2pCapacity>,
    /// The device's own media (`media`).
    pub state: Option<P2pMediaState>,
    /// The sender's SFrame key (`key`).
    pub sframe_key: Option<P2pSframeKey>,
    /// A forwarding step (`forward`).
    pub forward: Option<P2pForward>,
    /// Why (decline, hangup, leave).
    pub reason: Option<String>,
    /// The bytes the payload was read from.
    #[serde(skip)]
    pub received: Received,
}

content!(P2pPayload, "objects/p2p.capnp:P2pPayload");

impl P2pPayload {
    /// The most media.
    pub const MAX_MEDIA: usize = 8;
    /// The longest session description.
    pub const MAX_SDP: usize = 32_768;
    /// The most candidates.
    pub const MAX_CANDIDATES: usize = 64;
    /// The longest candidate.
    pub const MAX_CANDIDATE: usize = 1_024;
    /// The longest reason.
    pub const MAX_REASON: usize = 256;

    /// Whether a key may be a call key.
    #[must_use]
    pub fn is_call_key(key: Option<&TypedKey>) -> bool {
        key.is_some_and(|k| k.algorithm() == Algorithm::X25519MlKem768)
    }

    /// Whether the payload is well formed for a signal type.
    #[must_use]
    pub fn is_well_formed_for(&self, kind: P2pSignalType) -> bool {
        let len = super::utf16_len;
        if self.media.len() > Self::MAX_MEDIA
            || self.media.contains(&P2pMediaType::Unknown)
            || self.candidates.len() > Self::MAX_CANDIDATES
            || self.candidates.iter().any(|c| len(c) > Self::MAX_CANDIDATE)
            || self.sdp.as_deref().is_some_and(|s| len(s) > Self::MAX_SDP)
            || self
                .reason
                .as_deref()
                .is_some_and(|r| len(r) > Self::MAX_REASON)
            || self.session_uuid.is_some_and(|u| u.is_nil())
            || self.settings.as_ref().is_some_and(|s| !s.is_well_formed())
            || self.control.as_ref().is_some_and(|c| !c.is_well_formed())
            || self.capacity.as_ref().is_some_and(|c| !c.is_well_formed())
            || self
                .sframe_key
                .as_ref()
                .is_some_and(|k| !k.is_well_formed())
            || self.forward.as_ref().is_some_and(|f| !f.is_well_formed())
        {
            return false;
        }
        use P2pSignalType as T;
        match kind {
            T::Ring | T::Accept => {
                !self.media.is_empty() && Self::is_call_key(self.call_key.as_ref())
            }
            T::Join => {
                Self::is_call_key(self.call_key.as_ref())
                    && self.session_uuid.is_some()
                    && self.capacity.is_some()
            }
            T::Settings => self.settings.is_some(),
            T::Control => self.control.is_some(),
            T::Media => self.state.is_some(),
            T::Offer | T::Answer | T::Renegotiate => {
                self.sdp.as_deref().is_some_and(|s| !s.is_empty())
            }
            T::Key => self.sframe_key.is_some(),
            T::Forward => self.forward.is_some(),
            T::Unknown => false,
            _ => true,
        }
    }

    /// The encoded payload a signal hashes.
    ///
    /// # Errors
    ///
    /// Fails when the payload does not encode.
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode_content(self)
    }
}

/// A signal of a device's session to the devices of a call, signed by the session.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pSignal {
    /// The call's scope: a chat or board address, or `direct:<uuid>`.
    pub scope: String,
    /// The call.
    pub call_uuid: Uuid,
    /// What it says.
    #[serde(rename = "type")]
    pub kind: Option<P2pSignalType>,
    /// The sending account.
    pub from: PeerAddress,
    /// The account of the device a directed signal goes to.
    pub to: Option<PeerAddress>,
    /// That device's session key.
    pub to_key: Option<TypedKey>,
    /// The sender's sequence within the call, from 1.
    pub seq: i64,
    /// When it happened, in milliseconds since the Unix epoch.
    pub time: i64,
    /// What the signal carries.
    #[serde(with = "crate::encoding::content::required")]
    pub payload: P2pPayload,
    /// The sending session.
    pub signer: TypedKey,
    /// The signature over its signing bytes.
    #[serde(default)]
    pub signature: Bytes,
}

impl P2pSignal {
    /// A signal signed by a session.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn create(
        scope: &str,
        call_uuid: Uuid,
        kind: P2pSignalType,
        from: &PeerAddress,
        to: Option<&PeerAddress>,
        to_key: Option<&TypedKey>,
        seq: i64,
        payload: Option<P2pPayload>,
        session: &SigningKeyPair,
    ) -> Self {
        let mut signal = Self {
            scope: scope.to_owned(),
            call_uuid,
            kind: Some(kind),
            from: from.clone(),
            to: to.cloned(),
            to_key: to_key.cloned(),
            seq,
            time: now_ms(),
            payload: payload.unwrap_or_default(),
            signer: session.public_key().clone(),
            signature: Bytes::default(),
        };
        signal.signature = Bytes(session.sign(&signal.tbs()));
        signal
    }
}

impl Signed for P2pSignal {
    fn tbs(&self) -> Vec<u8> {
        let payload = self.payload.encode().unwrap_or_default();
        LpWriter::label(label::P2P_SIGNAL)
            .str(&self.scope)
            .uuid(Some(&self.call_uuid))
            .str(self.kind.map_or("", P2pSignalType::name))
            .str(&self.from.to_string())
            .str(
                &self
                    .to
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_default(),
            )
            .key(self.to_key.as_ref())
            .int(self.seq)
            .int(self.time)
            .lp(&hash(&payload))
            .key(Some(&self.signer))
            .finish()
    }
    fn signer(&self) -> Option<&TypedKey> {
        Some(&self.signer)
    }
    fn signature(&self) -> &[u8] {
        &self.signature
    }
    fn is_well_formed(&self) -> bool {
        let Some(kind) = self.kind else { return false };
        if self.scope.is_empty()
            || self.scope.len() > MAX_ADDRESS_LENGTH
            || self.call_uuid.is_nil()
            || self.from.is_host()
            || self.seq < 1
            || !self.payload.is_well_formed_for(kind)
        {
            return false;
        }
        if kind.is_directed() {
            self.to.as_ref().is_some_and(|t| !t.is_host()) && self.to_key.is_some()
        } else {
            self.to.is_none() && self.to_key.is_none()
        }
    }
}

/// A signal as servers carry it: a public signal in the clear, or a directed one sealed to its device.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pEnvelope {
    /// The call's scope.
    pub scope: String,
    /// The call.
    pub call_uuid: Uuid,
    /// How servers treat it.
    #[serde(rename = "type")]
    pub kind: Option<P2pEnvelopeType>,
    /// The sending account, stamped by its server.
    pub sender: Option<PeerAddress>,
    /// A peer that forwards it (mesh forwarding).
    pub route: Option<Uuid>,
    /// The device a directed signal goes to.
    pub to_key: Option<TypedKey>,
    /// The space key epoch a sealed group signal uses.
    #[serde(default)]
    pub epoch: i64,
    /// The sealed key of a directed signal.
    pub seal: Option<SealedKey>,
    /// The sealed signal.
    pub sealed: Option<Bytes>,
    /// The signal in the clear, for a broadcast signal of a public scope.
    pub signal: Option<P2pSignal>,
    /// Position in the call, stamped by the server.
    #[serde(default)]
    pub position: i64,
    /// Time, stamped by the server.
    #[serde(default)]
    pub time: i64,
}

impl P2pEnvelope {
    /// Whether it goes to one device.
    #[must_use]
    pub fn is_directed(&self) -> bool {
        self.to_key.is_some()
    }

    /// The bytes it carries.
    #[must_use]
    pub fn size(&self) -> usize {
        let mut size = self.sealed.as_ref().map_or(0, |s| s.len());
        if let Some(seal) = &self.seal {
            size += seal.encapsulation.len() + seal.wrapped_key.len();
        }
        if let Some(signal) = &self.signal {
            size += crate::encoding::schema::encode_typed("objects/p2p.capnp:P2pSignal", signal)
                .map_or(0, |b| b.len());
        }
        size
    }

    /// Whether it is well formed, carrying at most `max_size` bytes.
    #[must_use]
    pub fn is_well_formed(&self, max_size: usize) -> bool {
        let Some(kind) = self.kind else { return false };
        if self.scope.is_empty()
            || self.scope.len() > MAX_ADDRESS_LENGTH
            || self.call_uuid.is_nil()
            || kind == P2pEnvelopeType::Unknown
            || self.epoch < 0
            || self.route.is_some_and(|r| r.is_nil())
            || self.size() > max_size
        {
            return false;
        }
        let sealed = self.sealed.as_ref().is_some_and(|s| !s.is_empty());
        if self.is_directed() {
            return kind == P2pEnvelopeType::Signal
                && self.seal.is_some()
                && sealed
                && self.signal.is_none();
        }
        if let Some(signal) = &self.signal {
            return self.sealed.is_none()
                && self.seal.is_none()
                && self.route.is_none()
                && self.scope == signal.scope
                && self.call_uuid == signal.call_uuid
                && signal
                    .kind
                    .is_some_and(|t| !t.is_directed() && t.envelope_type() == kind);
        }
        self.seal.is_none() && self.route.is_none() && sealed
    }
}

/// A direct chat's envelope handed from the sender's server to the recipient's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pDelivery {
    /// The sending account, of the delivering domain.
    pub sender: PeerAddress,
    /// The receiving account, of the receiving server.
    pub recipient: PeerAddress,
    /// The direct chat.
    pub chat_uuid: Uuid,
    /// The envelope.
    pub envelope: P2pEnvelope,
}

impl P2pDelivery {
    /// The most deliveries in one call.
    pub const MAX_PER_CALL: usize = 256;
}

/// A scope's current group call.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pCall {
    /// The scope.
    pub scope: String,
    /// The call.
    pub call_uuid: Uuid,
    /// When the origin saw it start (ms).
    #[serde(default)]
    pub started: i64,
    /// The settings envelopes, newest first: the current one in a public scope, each session's latest and then the
    /// starting join in a private one.
    #[serde(default)]
    pub settings: Vec<P2pEnvelope>,
    /// Each participating device's newest join or heartbeat.
    #[serde(default)]
    pub participants: Vec<P2pEnvelope>,
    /// Moderator actions in force.
    #[serde(default)]
    pub controls: Vec<P2pEnvelope>,
}

/// A STUN or TURN server and its credentials.
#[skip_serializing_none]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IceServer {
    /// The server's `stun:`, `stuns:`, `turn:` or `turns:` URLs.
    #[serde(default)]
    pub urls: Vec<String>,
    /// The TURN username, `None` for STUN.
    pub username: Option<String>,
    /// The TURN password, `None` for STUN.
    pub credential: Option<String>,
    /// When the credential expires (ms).
    #[serde(default)]
    pub expires: i64,
}

impl std::fmt::Debug for IceServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IceServer")
            .field("urls", &self.urls)
            .field("expires", &self.expires)
            .finish_non_exhaustive()
    }
}

impl IceServer {
    /// The most entries of a list, and URLs of an entry.
    pub const MAX_SERVERS: usize = 8;
    /// The longest URL, username or credential.
    pub const MAX_FIELD: usize = 512;

    /// Whether a device may use the entry now.
    #[must_use]
    pub fn is_usable(&self, now: i64) -> bool {
        let fits = |f: &Option<String>| {
            f.as_deref()
                .is_none_or(|f| super::utf16_len(f) <= Self::MAX_FIELD)
        };
        let is_ice = |url: &String| {
            let lower = url.to_lowercase();
            let mut schemes = ["stun:", "stuns:", "turn:", "turns:"].iter();
            super::utf16_len(url) <= Self::MAX_FIELD
                && schemes.any(|s| lower.starts_with(s) && url.len() > s.len())
        };
        (1..=Self::MAX_SERVERS).contains(&self.urls.len())
            && self.urls.iter().all(is_ice)
            && fits(&self.username)
            && fits(&self.credential)
            && (self.expires == 0 || self.expires > now)
    }

    /// The entries a device may use. Nobody trusts their server's list, so a bad entry is dropped and the call goes on
    /// with the paths left.
    #[must_use]
    pub fn usable(mut servers: Vec<Self>, now: i64) -> Vec<Self> {
        servers.retain(|s| s.is_usable(now));
        servers.truncate(Self::MAX_SERVERS);
        servers
    }
}

/// The digests of media frames a sender sent, signed by its session, which SFrame's shared key does not prove.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pMediaSeal {
    /// The SFrame key the frames were sealed under.
    pub key_id: i64,
    /// The counter of the first frame.
    pub first: i64,
    /// The first 16 bytes of each frame's hash, in order.
    pub digests: Bytes,
    /// The session's signature.
    pub signature: Bytes,
}

impl P2pMediaSeal {
    /// The length of one digest, in bytes.
    pub const DIGEST_LENGTH: usize = 16;
    /// The most frames one seal lists.
    pub const MAX_FRAMES: usize = 2048;

    /// Whether the list has whole digests, and not too many.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.key_id >= 0
            && (0..=i64::MAX - Self::MAX_FRAMES as i64).contains(&self.first)
            && !self.digests.is_empty()
            && self.digests.len().is_multiple_of(Self::DIGEST_LENGTH)
            && self.digests.len() <= Self::MAX_FRAMES * Self::DIGEST_LENGTH
    }

    /// The counter after the last listed frame.
    #[must_use]
    pub fn next(&self) -> i64 {
        self.first + (self.digests.len() / Self::DIGEST_LENGTH) as i64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_usable_ice_servers_are_kept() {
        let server = |url: &str, expires| IceServer {
            urls: vec![url.into()],
            username: None,
            credential: None,
            expires,
        };
        let list = vec![
            server("stun:a.example", 0),
            server("TURNS:b.example", 11),
            server("turn:late.example", 10),
            server("https://c.example", 0),
            server("stun:", 0),
            IceServer {
                urls: vec![],
                ..server("stun:x", 0)
            },
        ];
        let kept = IceServer::usable(list, 10);
        let urls: Vec<&str> = kept.iter().map(|s| s.urls[0].as_str()).collect();
        assert_eq!(urls, ["stun:a.example", "TURNS:b.example"]);
        let many = vec![server("stun:a.example", 0); IceServer::MAX_SERVERS + 1];
        assert_eq!(IceServer::usable(many, 10).len(), IceServer::MAX_SERVERS);
    }
}
