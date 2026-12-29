//! Taking in direct events: opening envelopes, holding those that do not open yet, and the ledger of arrivals.

use crate::client::chats::{ARRIVALS, CACHE_CAPACITY, Chats, DirectPosition, Unopened};
use crate::client::inbox::arrival_day;
use crate::client::spaces::{Space, unless_unreachable};
use crate::crypto::hash;
use crate::crypto::spaces as space_crypto;
use crate::encoding::{b64, from_value};
use crate::error::{Error, Result, StandardError};
use crate::locks::Lock;
use crate::objects::{
    AuthorStatus, ChatEnvelope, ChatMessage, ChatMessageType, DirectChat, DirectEvent,
    KeptDirectEvent, PeerAddress, Signed, UpdateCursor, direct_chat, stream,
};
use crate::params;
use crate::protocol::{constant, method, now_ms};
use crate::verify::chat_rules;
use std::collections::{BTreeSet, HashMap};

/// Unopened envelopes are held this long for their chat or key to arrive.
const UNOPENED_HOLD: i64 = 24 * 3_600_000;
const MAX_UNOPENED: usize = 1_000;
const MAX_ARRIVALS_PER_DAY: usize = 20_000;
const ARRIVALS_KEPT: i64 = 90 * 86_400_000;

/// What the account's devices know a direct event by: its ledger entry and its key in the history.
pub(crate) fn arrival_id(envelope: &ChatEnvelope) -> String {
    let ids = [
        envelope.chat_uuid.as_bytes().as_slice(),
        envelope.event_uuid.as_bytes(),
    ];
    b64(&hash(&ids.concat())[..16])
}

impl DirectPosition {
    /// Gives up on events held for too long.
    fn expire(&mut self) {
        let now = now_ms();
        self.unopened
            .retain(|_, held| now - held.since <= UNOPENED_HOLD);
    }

    /// Holds an event for later, as long as there is room.
    fn hold(&mut self, event: KeptDirectEvent, tried: usize, generation: i64) {
        if self.unopened.len() < MAX_UNOPENED {
            let seq = event.envelope.seq;
            self.unopened.entry(seq).or_insert_with(|| Unopened {
                event,
                since: now_ms(),
                tried,
                generation,
            });
        }
    }
}

impl Chats<'_> {
    /// Reads, opens and applies the direct envelopes relayed since the last call; returns the messages applied.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or as the sync store
    /// does. Envelopes that do not open or verify are dropped, not errors.
    pub async fn sync_direct(&self) -> Result<Vec<ChatMessage>> {
        let mut position = self.state().direct.lock().await;
        let limit = constant::MAX_PAGE;
        let mut applied = self.retry_unopened(&mut position).await?;
        position.expire();
        loop {
            let cursor = [UpdateCursor::of(stream::DIRECT, Some(position.cursor))];
            let batch = self
                .client
                .updates()
                .poll(&cursor, None, Some(limit))
                .await?;
            let page = batch
                .streams
                .into_iter()
                .next()
                .ok_or_else(|| Error::invalid("The server answered no direct stream"))?;
            let envelopes: Vec<ChatEnvelope> = page
                .items
                .into_iter()
                .map(from_value)
                .collect::<Result<_>>()?;
            // A floor past the page's own cursor would skip events that arrive later, so it never counts beyond it
            let floor = page.floor.unwrap_or(0).min(page.cursor);
            if position.cursor < floor {
                self.request_handoff(position.cursor).await?;
                position.cursor = floor;
            }
            let mut kept = Vec::new();
            for envelope in &envelopes {
                let blocked = match self.get_direct(&envelope.chat_uuid).await? {
                    Some(c) => self.client.contacts().is_blocked(&c.peer).await?,
                    None => false,
                };
                if !blocked {
                    kept.push(KeptDirectEvent::sealed(envelope.clone()));
                }
            }
            applied.extend(self.apply_envelopes(kept, &mut position, false).await?);
            // A rekey of this page may open events held from it or earlier
            applied.extend(self.retry_unopened(&mut position).await?);
            position.cursor = position.cursor.max(page.cursor);
            if !envelopes.is_empty() {
                let ackable = self.ackable_position(&mut position, &envelopes).await?;
                if ackable > position.acked {
                    self.record_arrivals(&envelopes).await?;
                    self.client
                        .call::<bool>(method::CHATS_ACK, params! {"position" => ackable})
                        .await?;
                    position.acked = ackable;
                }
            }
            if !page.more {
                return Ok(applied);
            }
        }
    }

    /// The direct stream position read so far.
    pub async fn direct_cursor(&self) -> i64 {
        self.state().direct.lock().await.cursor
    }

    /// Applies the newest `limit` direct events the local history kept, and continues from where it stands; returns the
    /// messages received since a time.
    ///
    /// # Errors
    ///
    /// Fails when the history cannot be read.
    pub async fn restore_kept(&self, limit: usize, since: i64) -> Result<Vec<ChatMessage>> {
        let mut received = Vec::new();
        let Some(history) = self.client.history() else {
            return Ok(received);
        };
        if !history.has(stream::DIRECT)? {
            return Ok(received);
        }
        let kept = history.with_archive(stream::DIRECT, |a| a.before(i64::MAX, limit))?;
        let mut position = self.state().direct.lock().await;
        for record in kept.iter().rev() {
            let Some(event) = record.object::<KeptDirectEvent>()? else {
                continue;
            };
            let applied = self
                .apply_envelopes(vec![event], &mut position, false)
                .await?;
            if record.time >= since {
                received.extend(applied);
            }
        }
        let cursor = history.cursors().get(stream::DIRECT).copied();
        position.cursor = position.cursor.max(cursor.unwrap_or(0));
        Ok(received)
    }

    /// Notes what arrived where the account's other devices see it, before the server may forget it.
    async fn record_arrivals(&self, envelopes: &[ChatEnvelope]) -> Result<()> {
        let ids: Vec<String> = envelopes.iter().map(arrival_id).collect();
        let max = MAX_ARRIVALS_PER_DAY.min(constant::MAX_CONTENT_SIZE / 48);
        self.client
            .inbox()
            .add_arrivals(ARRIVALS, arrival_day(now_ms()), &ids, max)
            .await
    }

    /// The arrival ids of the direct events this account received, by day since the Unix epoch.
    ///
    /// # Errors
    ///
    /// Fails when they cannot be read.
    pub async fn list_arrivals(&self) -> Result<HashMap<i64, Vec<String>>> {
        let inbox = self.client.inbox();
        inbox
            .expire_arrivals_of(ARRIVALS, now_ms() - ARRIVALS_KEPT)
            .await?;
        inbox.arrivals_of(ARRIVALS).await
    }

    async fn ackable_position(
        &self,
        position: &mut DirectPosition,
        envelopes: &[ChatEnvelope],
    ) -> Result<i64> {
        for envelope in envelopes {
            let chat = self.get_direct(&envelope.chat_uuid).await?;
            if chat.is_none_or(|c| c.key(envelope.epoch).is_none()) {
                position.hold(KeptDirectEvent::sealed(envelope.clone()), 0, 0);
            }
        }
        position.expire();
        let mut ackable = match position.unopened.keys().next() {
            Some(first) => position.cursor.min(first - 1),
            None => position.cursor,
        };
        // what the local history has not kept yet stays on the server
        if let Some(history) = self.client.history() {
            history.flush()?;
            if let Some(kept) = history.cursors().get(stream::DIRECT) {
                ackable = ackable.min(*kept);
            }
        }
        Ok(ackable)
    }

    async fn retry_unopened(&self, position: &mut DirectPosition) -> Result<Vec<ChatMessage>> {
        let mut ready = Vec::new();
        for (seq, held) in position.unopened.clone() {
            let envelope = &held.event.envelope;
            let Some(chat) = self.get_direct(&envelope.chat_uuid).await? else {
                continue;
            };
            let opens = if held.generation > 0 {
                self.client.inner.key_ring.locked().generation() >= held.generation
            } else {
                held.event.event.is_some() || chat.candidates(envelope.epoch).len() > held.tried
            };
            if opens {
                ready.push((seq, held));
            }
        }
        let mut applied = Vec::new();
        for (seq, held) in ready {
            // it stays held until it was applied, so a failure or a dropped future does not lose it
            let mut again = DirectPosition {
                acked: position.acked,
                ..Default::default()
            };
            let events = vec![held.event];
            applied.extend(self.apply_envelopes(events, &mut again, true).await?);
            position.unopened.remove(&seq);
            if let Some(kept) = again.unopened.remove(&seq) {
                let since = held.since;
                position.unopened.insert(seq, Unopened { since, ..kept });
            }
        }
        Ok(applied)
    }

    /// Whether this session holds a key generation, asking for the newest keys when it does not yet.
    async fn holds_generation(&self, generation: i64) -> bool {
        let held = || self.client.inner.key_ring.locked().generation() >= generation;
        if !held() {
            self.client.invalidate_own_state();
            let _ = self.client.require_key_ring().await;
        }
        held()
    }

    /// The event of an envelope, still sealed when no key of its chat opens it.
    pub(crate) async fn open_direct(&self, envelope: ChatEnvelope) -> KeptDirectEvent {
        if let Ok(Some(chat)) = self.get_direct(&envelope.chat_uuid).await {
            for key in chat.candidates(envelope.epoch) {
                if let Ok(event) = space_crypto::open_event(key, &envelope) {
                    return KeptDirectEvent::opened(&envelope, event);
                }
            }
        }
        KeptDirectEvent::sealed(envelope)
    }

    /// Keeps an event for the account's other devices that ask for it.
    fn note_relayed(&self, event: KeptDirectEvent, retried: bool) {
        let mut relayed = self.state().relayed.locked();
        if retried {
            let id = arrival_id(&event.envelope);
            relayed.retain(|noted| arrival_id(&noted.envelope) != id);
        }
        relayed.push_back(event);
        while relayed.len() > CACHE_CAPACITY {
            relayed.pop_front();
        }
    }

    async fn direct_author(
        &self,
        chat: &DirectChat,
        message: &ChatMessage,
    ) -> Result<Option<AuthorStatus>> {
        let (author, signer, time) = (&message.author, &message.signer, message.time);
        let peer = *author == chat.peer;
        if !peer && *author != self.own_address()? {
            return Ok(None);
        }
        let contacts = self.client.contacts();
        let check = async {
            if contacts
                .signed_by_session(author, signer, time, true)
                .await?
            {
                return Ok(Some(AuthorStatus::Verified));
            }
            let gone = peer && contacts.is_gone(author, signer, time).await?;
            Ok(gone.then_some(AuthorStatus::Deleted))
        };
        unless_unreachable(self.client, author, check).await
    }

    pub(super) async fn apply_envelopes(
        &self,
        received: Vec<KeptDirectEvent>,
        position: &mut DirectPosition,
        retried: bool,
    ) -> Result<Vec<ChatMessage>> {
        let me = self.own_address()?;
        let mut applied = Vec::new();
        for item in received {
            let envelope = item.envelope.clone();
            let chat = self.get_direct(&envelope.chat_uuid).await?;
            let keys = chat
                .as_ref()
                .filter(|_| !envelope.sealed.is_empty())
                .map_or(vec![], |c| c.candidates(envelope.epoch));
            let opened = keys.iter().find_map(|key| {
                let event = space_crypto::open_event(key, &envelope).ok()?;
                Some((event, key.to_vec()))
            });
            let (event, opened_by) = match opened {
                Some((event, key)) => (Some(event), Some(key)),
                None => (item.event.clone().filter(|_| chat.is_some()), None),
            };
            let noted = match &event {
                Some(event) => KeptDirectEvent::opened(&envelope, event.clone()),
                None => item.clone(),
            };
            self.note_relayed(noted, retried);
            let (Some(event), Some(chat)) = (event, &chat) else {
                if !envelope.sealed.is_empty() && envelope.seq > position.acked {
                    position.hold(item, keys.len(), 0);
                }
                continue;
            };
            let DirectEvent { message, content } = event;
            if message.chat != direct_chat(&chat.chat_uuid)
                || !message.verify_signature()
                || !message.matches_content(content.as_ref())
            {
                continue;
            }
            let author = match self.direct_author(chat, &message).await? {
                Some(AuthorStatus::Unavailable) => {
                    if position.unopened.len() >= MAX_UNOPENED {
                        return Err(Error::protocol(
                            StandardError::ServerUnavailable,
                            format!(
                                "The server of {} does not answer, and no more events can be held",
                                message.author
                            ),
                        ));
                    }
                    position.hold(item, 0, 0);
                    continue;
                }
                Some(author) => author,
                None => continue,
            };
            let participants: BTreeSet<PeerAddress> = [me.clone(), chat.peer.clone()].into();
            let target = self.with_cache(&message.chat, |c| c.target(message.target_uuid));
            if chat_rules::check_direct(&participants, &message, content.as_ref(), target.as_ref())
                .is_some()
            {
                continue;
            }
            match message.kind {
                ChatMessageType::Join => {
                    if chat.state == DirectChat::PENDING && message.author == chat.peer {
                        self.put_direct(&chat.clone().with_state(DirectChat::ACTIVE))
                            .await?;
                    }
                }
                ChatMessageType::Rekey => {
                    // a rekey starts the epoch after the one it is sealed under, so a key cannot be planted for another
                    let Some(content) = content.as_ref().filter(|c| c.epoch == envelope.epoch + 1)
                    else {
                        continue;
                    };
                    let seal = content.seals.iter().find(|s| s.seal.recipient == me);
                    if let (Some(opened_by), Some(seal)) = (opened_by, seal) {
                        if !self.holds_generation(seal.generation).await {
                            if envelope.seq > position.acked {
                                position.hold(item, 0, seal.generation);
                            }
                            continue;
                        }
                        let id = &chat.chat_uuid;
                        let pair = self.client.encryption_key_pair(seal.generation).await;
                        let secret = pair
                            .and_then(|p| space_crypto::open_rekey(id, content.epoch, seal, &p));
                        let Ok(secret) = secret else { continue };
                        let key = space_crypto::rekey(&opened_by, id, content.epoch, &secret);
                        self.put_direct(&chat.clone().with_key(content.epoch, &key))
                            .await?;
                    }
                }
                _ => self.with_cache(&message.chat, |c| {
                    c.apply(&message, content.as_ref(), envelope.seq, author);
                }),
            }
            if message.kind == ChatMessageType::Message {
                self.state()
                    .typists
                    .stopped(&message.chat, &message.author, message.time);
            }
            applied.push(message);
        }
        Ok(applied)
    }
}
