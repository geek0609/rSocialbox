//! Calls (the `p2p` function set): signals for direct chat calls and space group calls.
//!
//! The media itself (WebRTC, `SFrame`) stays the app's job; this signs, seals, sends and opens the signals that set it
//! up.

use crate::client::spaces::PrivateSpaces;
use crate::client::{Hold, PrivateSpaceSession};
use crate::crypto::{KexKeyPair, TypedKey, p2p as p2p_crypto, spaces as space_crypto};
use crate::encoding::{LpWriter, from_value};
use crate::error::{Error, Result, StandardError};
use crate::locks::Lock;
use crate::objects::{
    BoardRecord, ChatRecord, DirectChat, IceServer, P2pCall, P2pCallSettings, P2pCapacity,
    P2pControl, P2pControlType, P2pEnvelope, P2pMediaType, P2pPayload, P2pSignal, P2pSignalType,
    PeerAddress, Signed, SpaceAddress, SpaceProof, SpaceSecrets, SpaceType, UpdateCursor,
    UpdatePage, direct_chat, is_direct_chat, parse_direct_chat, stream,
};
use crate::protocol::{constant, method, now_ms};
use crate::verify::p2p_rules;
use crate::verify::space_roles::SpaceState;
use crate::{SocialboxClient, params};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::Mutex;
use uuid::Uuid;

const MAX_SEEN: usize = 16_384;

/// What a client keeps of its calls: the per-call device keys, signal counters and the signals already taken in.
#[derive(Default)]
pub(crate) struct P2pState {
    call_keys: Mutex<HashMap<Uuid, KexKeyPair>>,
    seqs: Mutex<HashMap<Uuid, i64>>,
    seen: Mutex<SeenSignals>,
    /// The others reach this device by its session at a call's origin, which stays the same until the call ended.
    holds: Mutex<HashMap<Uuid, Hold>>,
}

/// The digests of the signals taken in, the oldest forgotten past [`MAX_SEEN`].
#[derive(Default)]
struct SeenSignals {
    digests: HashSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
}

/// A participant of a group call, from its join.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2pParticipant {
    /// The participant's account.
    pub account: PeerAddress,
    /// The session (device) that joined.
    pub device_key: TypedKey,
    /// The call key directed signals seal to.
    pub call_key: Option<TypedKey>,
    /// The session at the scope's origin that routes to it.
    pub route: Option<Uuid>,
    /// The media the participant sends.
    pub media: Vec<P2pMediaType>,
    /// What it can send and forward.
    pub capacity: Option<P2pCapacity>,
}

/// A group call as its signals, verified against the space's governance, show it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2pCallView {
    /// The space the call belongs to.
    pub scope: String,
    /// The call's UUID.
    pub call_uuid: Uuid,
    /// When the call started, in milliseconds since the Unix epoch.
    pub started: i64,
    /// Settings, from the starting join or a later change by an account allowed to.
    pub settings: Option<P2pCallSettings>,
    /// Who is in the call.
    pub participants: Vec<P2pParticipant>,
    /// The accounts a moderator muted.
    pub muted: BTreeSet<PeerAddress>,
    /// The volumes moderators set, by account, in percent.
    pub volumes: BTreeMap<PeerAddress, i32>,
    /// The accounts a moderator removed.
    pub removed: BTreeSet<PeerAddress>,
    /// What the participants and this account may send: the settings, the space's own mutes and the call's together.
    /// Receivers play nothing else.
    pub may_send: BTreeMap<PeerAddress, Vec<P2pMediaType>>,
    /// The participants this account may moderate.
    pub moderated: BTreeSet<PeerAddress>,
    /// Whether this account may change the call's settings.
    pub may_change_settings: bool,
}

/// A signal received, with the envelope that carried it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2pReceived {
    /// The envelope as received.
    pub envelope: P2pEnvelope,
    /// The signal, opened and verified.
    pub signal: P2pSignal,
}

/// The `p2p` methods: calls in direct chats and spaces.
#[derive(Debug, Clone, Copy)]
pub struct P2p<'a> {
    pub(crate) client: &'a SocialboxClient,
}

impl P2p<'_> {
    fn state(&self) -> &P2pState {
        &self.client.inner.p2p
    }

    /// `p2pGetIceServers`: STUN and TURN servers, with short-lived credentials.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn ice_servers(&self) -> Result<Vec<IceServer>> {
        let servers = self
            .client
            .call(method::P2P_GET_ICE_SERVERS, params! {})
            .await?;
        Ok(IceServer::usable(servers, now_ms()))
    }

    /// This device's key pair for a call, made on first use.
    pub fn call_key(&self, call_uuid: Uuid) -> KexKeyPair {
        self.state()
            .call_keys
            .locked()
            .entry(call_uuid)
            .or_insert_with(KexKeyPair::generate)
            .clone()
    }

    /// Forgets a call's key and counter.
    pub fn end_call(&self, call_uuid: &Uuid) {
        self.state().call_keys.locked().remove(call_uuid);
        self.state().seqs.locked().remove(call_uuid);
        self.state().holds.locked().remove(call_uuid);
    }

    /// The update stream a scope's calls ride on.
    #[must_use]
    pub fn stream(scope: &str) -> String {
        if is_direct_chat(scope) {
            stream::P2P.to_owned()
        } else {
            format!("{}{scope}", stream::P2P_CALL_PREFIX)
        }
    }

    /// Rings the peer of a direct chat; returns the new call.
    ///
    /// # Errors
    ///
    /// Fails when the direct chat is not known or its key is missing, or the signal cannot be sent.
    pub async fn ring(&self, chat_uuid: &Uuid, media: Vec<P2pMediaType>) -> Result<Uuid> {
        let call_uuid = crate::crypto::uuid_v7();
        let payload = P2pPayload {
            media,
            call_key: Some(self.call_key(call_uuid).public_key().clone()),
            ..Default::default()
        };
        self.signal_direct(chat_uuid, call_uuid, P2pSignalType::Ring, payload)
            .await?;
        Ok(call_uuid)
    }

    /// Accepts a ring.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::ring`] does.
    pub async fn accept(
        &self,
        chat_uuid: &Uuid,
        call_uuid: Uuid,
        media: Vec<P2pMediaType>,
    ) -> Result<()> {
        let payload = P2pPayload {
            media,
            call_key: Some(self.call_key(call_uuid).public_key().clone()),
            ..Default::default()
        };
        self.signal_direct(chat_uuid, call_uuid, P2pSignalType::Accept, payload)
            .await
    }

    /// Sends a broadcast signal in a direct chat, sealed under the chat's current key.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::ring`] does.
    pub async fn signal_direct(
        &self,
        chat_uuid: &Uuid,
        call_uuid: Uuid,
        kind: P2pSignalType,
        payload: P2pPayload,
    ) -> Result<()> {
        let chat = self.client.chats().require_active(chat_uuid).await?;
        let scope = direct_chat(chat_uuid);
        let key = chat.current().ok_or_else(|| {
            Error::protocol(StandardError::NotFound, "The direct chat has no key")
        })?;
        let signal = self.sign(&scope, call_uuid, kind, None, None, payload)?;
        send(
            self.client,
            &scope,
            &[p2p_crypto::broadcast(&key.key.0, key.epoch, &signal)?],
            None,
        )
        .await
    }

    /// Joins (or, with settings, starts) a space's call.
    ///
    /// # Errors
    ///
    /// Fails when the space's session cannot be opened, or the signal cannot be sent.
    pub async fn join(
        &self,
        space: &SpaceAddress,
        call_uuid: Uuid,
        media: Vec<P2pMediaType>,
        capacity: Option<P2pCapacity>,
        settings: Option<P2pCallSettings>,
    ) -> Result<()> {
        let origin = self.origin_of(space).await?;
        let hold = origin.hold();
        let route = origin.session_uuid().ok_or_else(|| {
            Error::protocol(
                StandardError::SessionNotFound,
                "Not connected to the scope's origin",
            )
        })?;
        self.state().holds.locked().insert(call_uuid, hold);
        let payload = P2pPayload {
            media,
            call_key: Some(self.call_key(call_uuid).public_key().clone()),
            session_uuid: Some(route),
            settings,
            capacity,
            ..Default::default()
        };
        self.signal_group(space, call_uuid, P2pSignalType::Join, payload)
            .await
    }

    /// Sends a broadcast signal in a space's call: in the clear for a public space, sealed under the space key otherwise.
    ///
    /// # Errors
    ///
    /// Fails when the space's session cannot be opened, or the signal cannot be sent.
    pub async fn signal_group(
        &self,
        space: &SpaceAddress,
        call_uuid: Uuid,
        kind: P2pSignalType,
        payload: P2pPayload,
    ) -> Result<()> {
        let scope = space.to_string();
        let signal = self.sign(&scope, call_uuid, kind, None, None, payload)?;
        if !space.is_private() {
            return send(
                &self.origin_of(space).await?,
                &scope,
                &[p2p_crypto::clear(&signal)?],
                None,
            )
            .await;
        }
        let session = self.private_session(space).await?;
        let current = session.current().await;
        let key = space_crypto::content_key(
            space.kind(),
            session.nonce(),
            current.epoch,
            &current.member,
        );
        let envelope = p2p_crypto::broadcast(&key, current.epoch, &signal)?;
        send(
            &session.client().await?,
            &scope,
            &[envelope],
            Some(
                &session
                    .proof(method::P2P_SIGNAL, &digest(space), false)
                    .await?,
            ),
        )
        .await
    }

    /// Sends a signal to one device of a call, sealed to its call key and routed through `route` when a peer forwards it.
    ///
    /// # Errors
    ///
    /// Fails when the call key is not a key exchange key, or the signal cannot be sent.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_directed(
        &self,
        scope: &str,
        call_uuid: Uuid,
        kind: P2pSignalType,
        to: &PeerAddress,
        device_key: &TypedKey,
        call_key: &TypedKey,
        route: Option<Uuid>,
        payload: P2pPayload,
    ) -> Result<()> {
        let signal = self.sign(scope, call_uuid, kind, Some(to), Some(device_key), payload)?;
        let envelope = p2p_crypto::directed(call_key, route, &signal)?;
        if is_direct_chat(scope) {
            let chat_uuid = parse_direct_chat(scope)
                .ok_or_else(|| Error::invalid("Not a direct chat's scope"))?;
            self.client.chats().require_active(&chat_uuid).await?;
            return send(self.client, scope, &[envelope], None).await;
        }
        let space = space_of(scope)?;
        if space.is_private() {
            let session = self.private_session(&space).await?;
            send(
                &session.client().await?,
                scope,
                &[envelope],
                Some(
                    &session
                        .proof(method::P2P_SIGNAL, &digest(&space), false)
                        .await?,
                ),
            )
            .await
        } else {
            send(&self.origin_of(&space).await?, scope, &[envelope], None).await
        }
    }

    /// `p2pGetCall`: the space's call as its verified signals show it, `None` when no call runs.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does; signals that do not
    /// verify are left out, not errors.
    pub async fn get_call(&self, space: &SpaceAddress) -> Result<Option<P2pCallView>> {
        let call = self.fetch_call(space).await?;
        let Some(call) = call.filter(|c| c.scope == space.to_string() && !c.call_uuid.is_nil())
        else {
            return Ok(None);
        };
        let state = self.governance(space).await?;
        let state = state.as_ref();
        let settings = self.call_settings(space, &call, state).await;
        let controls = self.replay_controls(space, &call, state).await;
        let (participants, removed) = self.call_participants(space, &call, state, &controls).await;
        let me = self.client.require_address()?;
        let may_send = participants
            .iter()
            .map(|p| &p.account)
            .chain([me])
            .map(|account| {
                let muted = controls.muted.contains(account);
                let media = p2p_rules::sendable(state, settings.as_ref(), account)
                    .into_iter()
                    .filter(|_| !muted)
                    .collect();
                (account.clone(), media)
            })
            .collect();
        let moderated = participants
            .iter()
            .map(|p| p.account.clone())
            .filter(|target| {
                let control = P2pControl {
                    kind: Some(P2pControlType::Mute),
                    target: Some(target.clone()),
                    target_key: None,
                    volume: 0,
                };
                p2p_rules::check_control(state, Some(me), &control).is_none()
            })
            .collect();
        let may_change_settings = p2p_rules::check_settings(state, Some(me)).is_none();
        Ok(Some(P2pCallView {
            may_send,
            moderated,
            may_change_settings,
            scope: call.scope,
            call_uuid: call.call_uuid,
            started: call.started,
            settings,
            participants,
            muted: controls.muted,
            volumes: controls.volumes,
            removed,
        }))
    }

    async fn fetch_call(&self, space: &SpaceAddress) -> Result<Option<P2pCall>> {
        if !space.is_private() {
            let origin = self.origin_of(space).await?;
            return origin
                .call(method::P2P_GET_CALL, params! {"scope" => space})
                .await;
        }
        let session = self.private_session(space).await?;
        let proof = session
            .proof(method::P2P_GET_CALL, &digest(space), false)
            .await?;
        session
            .client()
            .await?
            .call(
                method::P2P_GET_CALL,
                params! {"scope" => space, "proof" => proof},
            )
            .await
    }

    /// The newest settings the space's rules allow. Only the last envelope, the join that started the call, carries
    /// settings without the settings permission.
    async fn call_settings(
        &self,
        space: &SpaceAddress,
        call: &P2pCall,
        state: &(dyn SpaceState + Send + Sync),
    ) -> Option<P2pCallSettings> {
        for (i, envelope) in call.settings.iter().enumerate() {
            let Some(signal) = self.open_group_broadcast(space, Some(envelope)).await else {
                continue;
            };
            let starting = i + 1 == call.settings.len() && signal.kind == Some(P2pSignalType::Join);
            if signal.call_uuid == call.call_uuid
                && signal.payload.settings.is_some()
                && (starting
                    || (signal.kind == Some(P2pSignalType::Settings)
                        && p2p_rules::check_settings(state, Some(&signal.from)).is_none()))
            {
                return signal.payload.settings;
            }
        }
        None
    }

    /// Applies the moderator actions the space's rules allow, in order.
    async fn replay_controls(
        &self,
        space: &SpaceAddress,
        call: &P2pCall,
        state: &(dyn SpaceState + Send + Sync),
    ) -> CallControls {
        let mut controls = CallControls::default();
        for envelope in &call.controls {
            let Some(signal) = self.open_group_broadcast(space, Some(envelope)).await else {
                continue;
            };
            let Some(control) = signal.payload.control.as_ref() else {
                continue;
            };
            if signal.kind != Some(P2pSignalType::Control)
                || signal.call_uuid != call.call_uuid
                || p2p_rules::check_control(state, Some(&signal.from), control).is_some()
            {
                continue;
            }
            controls.apply(control, signal.time);
        }
        controls
    }

    /// The devices in the call, and the accounts of those removed from it.
    async fn call_participants(
        &self,
        space: &SpaceAddress,
        call: &P2pCall,
        state: &(dyn SpaceState + Send + Sync),
        controls: &CallControls,
    ) -> (Vec<P2pParticipant>, BTreeSet<PeerAddress>) {
        let mut participants = Vec::new();
        let mut removed = BTreeSet::new();
        for envelope in &call.participants {
            let Some(join) = self.open_group_broadcast(space, Some(envelope)).await else {
                continue;
            };
            if join.kind != Some(P2pSignalType::Join)
                || join.call_uuid != call.call_uuid
                || state.banned_by(&join.from).is_some()
            {
                continue;
            }
            if controls.removed(&join) {
                removed.insert(join.from);
                continue;
            }
            participants.push(P2pParticipant {
                account: join.from,
                device_key: join.signer,
                call_key: join.payload.call_key,
                route: join.payload.session_uuid,
                media: join.payload.media,
                capacity: join.payload.capacity,
            });
        }
        (participants, removed)
    }

    /// Whether the space muted this account, which then joins its call only as a listener.
    ///
    /// # Errors
    ///
    /// Fails when the space's state cannot be read.
    pub async fn is_muted(&self, space: &SpaceAddress) -> Result<bool> {
        let state = self.governance(space).await?;
        Ok(state.muted_by(self.client.require_address()?).is_some())
    }

    /// Polls a scope's call stream once.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn poll(&self, scope: &str, after: i64) -> Result<Option<UpdatePage>> {
        let cursor = |stream: String| {
            vec![UpdateCursor {
                stream,
                after: Some(after),
                proof: None,
                pass: None,
            }]
        };
        let batch = if is_direct_chat(scope) {
            self.client
                .updates()
                .poll(&cursor(stream::P2P.to_owned()), None, None)
                .await?
        } else {
            let space = space_of(scope)?;
            // a private space's anonymous session joined the call with a proof, which is what lets it follow the stream
            let target = if space.is_private() {
                self.private_session(&space).await?.client().await?
            } else {
                self.origin_of(&space).await?
            };
            target
                .updates()
                .poll(&cursor(Self::stream(scope)), None, None)
                .await?
        };
        Ok(batch.streams.into_iter().next())
    }

    /// Follows a group call's stream at its origin from `after` (`None`: from where it stands), as pushes rather than
    /// polls, so signals reach the device as soon as the origin has them.
    ///
    /// # Errors
    ///
    /// Fails when the space's session cannot be opened.
    pub async fn follow(
        &self,
        scope: &str,
        after: Option<i64>,
    ) -> Result<crate::client::UpdateStream> {
        let space = space_of(scope)?;
        // a private space's anonymous session joined the call with a proof, which is what lets it follow the stream
        let origin = self.origin_of(&space).await?;
        Ok(crate::client::UpdateStream::start(
            &origin,
            vec![(Self::stream(scope), after)],
        ))
    }

    /// Opens the signals of a call stream's page, keeping only genuine, fresh, unseen ones.
    pub async fn open(&self, page: &UpdatePage) -> Vec<P2pReceived> {
        let mut received = Vec::new();
        if page.stream != stream::P2P && !page.stream.starts_with(stream::P2P_CALL_PREFIX) {
            return received;
        }
        for item in &page.items {
            let Ok(envelope) = from_value::<P2pEnvelope>(item.clone()) else {
                continue;
            };
            if let Some(signal) = self.open_envelope(&page.stream, &envelope).await {
                received.push(P2pReceived { envelope, signal });
            }
        }
        received
    }

    async fn open_envelope(&self, stream_name: &str, envelope: &P2pEnvelope) -> Option<P2pSignal> {
        let signal = if stream_name == stream::P2P {
            let chat_uuid = parse_direct_chat(&envelope.scope)?;
            let chat = self.client.chats().require_active(&chat_uuid).await.ok()?;
            let signal = if envelope.is_directed() {
                self.open_directed(envelope).await?
            } else {
                self.open_direct_broadcast(&chat, envelope).await?
            };
            let me = self.client.require_address().ok()?;
            if (signal.from != *me && signal.from != chat.peer)
                || envelope.sender.as_ref().is_some_and(|s| *s != signal.from)
                || (signal.from != *me
                    && self
                        .client
                        .contacts()
                        .is_blocked(&signal.from)
                        .await
                        .unwrap_or(true))
            {
                return None;
            }
            signal
        } else {
            let space = space_of(stream_name.strip_prefix(stream::P2P_CALL_PREFIX)?).ok()?;
            if space.to_string() != envelope.scope {
                return None;
            }
            if envelope.is_directed() {
                self.open_directed(envelope).await?
            } else {
                self.open_group_broadcast(&space, Some(envelope)).await?
            }
        };
        self.is_fresh(&signal).then_some(signal)
    }

    async fn open_directed(&self, envelope: &P2pEnvelope) -> Option<P2pSignal> {
        let session = self.client.identity_key()?;
        let call_key = self
            .state()
            .call_keys
            .locked()
            .get(&envelope.call_uuid)
            .cloned()?;
        if Some(session.public_key()) != envelope.to_key.as_ref() {
            return None;
        }
        let signal = p2p_crypto::open_directed(&call_key, envelope).ok()?;
        let me = self.client.require_address().ok()?;
        (signal.to.as_ref() == Some(me) && self.is_genuine(&signal).await).then_some(signal)
    }

    async fn open_direct_broadcast(
        &self,
        chat: &DirectChat,
        envelope: &P2pEnvelope,
    ) -> Option<P2pSignal> {
        let opened = chat
            .candidates(envelope.epoch)
            .into_iter()
            .find_map(|key| p2p_crypto::open_broadcast(key, envelope).ok())?;
        self.is_genuine(&opened).await.then_some(opened)
    }

    async fn open_group_broadcast(
        &self,
        space: &SpaceAddress,
        envelope: Option<&P2pEnvelope>,
    ) -> Option<P2pSignal> {
        let envelope = envelope.filter(|e| !e.is_directed() && e.scope == space.to_string())?;
        let signal = if !space.is_private() {
            p2p_crypto::open_clear(envelope).ok()?
        } else {
            let session = self.private_session(space).await.ok()?;
            let secrets = session
                .secrets()
                .await
                .into_iter()
                .find(|s| s.epoch == envelope.epoch)?;
            let key = space_crypto::content_key(
                space.kind(),
                session.nonce(),
                envelope.epoch,
                &secrets.member,
            );
            p2p_crypto::open_broadcast(&key, envelope).ok()?
        };
        self.is_genuine(&signal).await.then_some(signal)
    }

    async fn is_genuine(&self, signal: &P2pSignal) -> bool {
        signal.verify_signature()
            && self
                .client
                .contacts()
                .signed_by_session(&signal.from, &signal.signer, signal.time, true)
                .await
                .unwrap_or(false)
    }

    /// Whether a signal is recent, not this device's own, and not taken in before.
    fn is_fresh(&self, signal: &P2pSignal) -> bool {
        let now = now_ms();
        let skew = constant::MAX_CLOCK_SKEW_MS;
        let ring_ttl = constant::P2P_RING_TTL_MS;
        if signal.time > now + skew
            || signal.time < now - ring_ttl - skew
            || self
                .client
                .identity_key()
                .is_some_and(|s| *s.public_key() == signal.signer)
        {
            return false;
        }
        let key = crate::crypto::hash(
            &LpWriter::new()
                .key(Some(&signal.signer))
                .uuid(Some(&signal.call_uuid))
                .int(signal.seq)
                .finish(),
        );
        let mut seen = self.state().seen.locked();
        if !seen.digests.insert(key) {
            return false;
        }
        seen.order.push_back(key);
        if seen.order.len() > MAX_SEEN
            && let Some(oldest) = seen.order.pop_front()
        {
            seen.digests.remove(&oldest);
        }
        true
    }

    fn sign(
        &self,
        scope: &str,
        call_uuid: Uuid,
        kind: P2pSignalType,
        to: Option<&PeerAddress>,
        to_key: Option<&TypedKey>,
        payload: P2pPayload,
    ) -> Result<P2pSignal> {
        let session = self.client.identity_key().ok_or_else(|| {
            Error::protocol(
                StandardError::Unauthorized,
                "Only a session of the account signs call signals",
            )
        })?;
        let seq = {
            let mut seqs = self.state().seqs.locked();
            let seq = seqs.entry(call_uuid).or_insert(0);
            *seq += 1;
            *seq
        };
        Ok(P2pSignal::create(
            scope,
            call_uuid,
            kind,
            self.client.require_address()?,
            to,
            to_key,
            seq,
            Some(payload),
            session,
        ))
    }

    async fn origin_of(&self, space: &SpaceAddress) -> Result<SocialboxClient> {
        if space.is_private() {
            return self.private_session(space).await?.client().await;
        }
        self.client.for_domain(space.domain()).await
    }

    async fn private_session(&self, space: &SpaceAddress) -> Result<CallSession> {
        Ok(match space.kind() {
            SpaceType::Chat => CallSession::Chat(self.client.chats().private_session(space).await?),
            SpaceType::Board => {
                CallSession::Board(self.client.boards().private_session(space).await?)
            }
        })
    }

    async fn governance(&self, space: &SpaceAddress) -> Result<Box<dyn SpaceState + Send + Sync>> {
        Ok(match (space.kind(), space.is_private()) {
            (SpaceType::Chat, true) => Box::new(self.client.chats().private_state(space).await?),
            (SpaceType::Chat, false) => Box::new(self.client.chats().get_state(space).await?),
            (SpaceType::Board, true) => {
                Box::new(self.client.boards().read_private(space).await?.state)
            }
            (SpaceType::Board, false) => Box::new(self.client.boards().get_state(space).await?),
        })
    }
}

/// What moderators did in a call.
#[derive(Default)]
struct CallControls {
    muted: BTreeSet<PeerAddress>,
    volumes: BTreeMap<PeerAddress, i32>,
    /// When accounts and single devices were last removed.
    accounts: HashMap<PeerAddress, i64>,
    devices: HashMap<TypedKey, i64>,
}

impl CallControls {
    fn apply(&mut self, control: &P2pControl, time: i64) {
        let Some(target) = control.target.clone() else {
            return;
        };
        match control.kind {
            Some(P2pControlType::Mute) => {
                self.muted.insert(target);
            }
            Some(P2pControlType::Unmute) => {
                self.muted.remove(&target);
            }
            Some(P2pControlType::Volume) => {
                self.volumes.insert(target, control.volume);
            }
            Some(P2pControlType::Remove) => {
                let at = match &control.target_key {
                    None => self.accounts.entry(target).or_insert(time),
                    Some(key) => self.devices.entry(key.clone()).or_insert(time),
                };
                *at = (*at).max(time);
            }
            _ => {}
        }
    }

    /// Whether a join was removed: one from before its removal stays removed, and a later one is back in the call.
    fn removed(&self, join: &P2pSignal) -> bool {
        let before = |at: Option<&i64>| at.is_some_and(|t| join.time <= *t);
        before(self.accounts.get(&join.from)) || before(self.devices.get(&join.signer))
    }
}

/// A private chat's or board's session, for what calls use of it.
enum CallSession {
    Chat(Arc<PrivateSpaceSession<ChatRecord>>),
    Board(Arc<PrivateSpaceSession<BoardRecord>>),
}

macro_rules! each {
    ($session:expr, $s:ident => $body:expr) => {
        match $session {
            CallSession::Chat($s) => $body,
            CallSession::Board($s) => $body,
        }
    };
}

impl CallSession {
    fn nonce(&self) -> &[u8] {
        each!(self, s => s.nonce())
    }
    async fn client(&self) -> Result<SocialboxClient> {
        each!(self, s => s.client().await)
    }
    async fn current(&self) -> SpaceSecrets {
        each!(self, s => s.current().await)
    }
    async fn secrets(&self) -> Vec<SpaceSecrets> {
        each!(self, s => s.secrets().await)
    }
    async fn proof(&self, method: &str, digest: &[u8], admin: bool) -> Result<SpaceProof> {
        each!(self, s => s.proof(method, digest, admin).await)
    }
}

async fn send(
    target: &SocialboxClient,
    scope: &str,
    envelopes: &[P2pEnvelope],
    proof: Option<&SpaceProof>,
) -> Result<()> {
    target
        .call_bool(
            method::P2P_SIGNAL,
            params! {"scope" => scope, "envelopes" => envelopes, "proof" => proof},
        )
        .await
        .map(|_| ())
}

fn digest(space: &SpaceAddress) -> [u8; 32] {
    space_crypto::digest_container(&space.to_string())
}

fn space_of(scope: &str) -> Result<SpaceAddress> {
    SpaceAddress::parse(scope)
        .map_err(|_| Error::invalid(format!("Not a group call's scope: {scope}")))
}
