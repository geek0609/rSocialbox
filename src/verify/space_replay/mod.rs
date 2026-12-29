//! Replaying private spaces.
//!
//! Members hold every record; the log entries are replayed in seq order, then items and messages are folded when their
//! signer was genuine and they were stored in time (a removed member cannot backdate).

mod board;
mod cache;
mod chat;
mod timeline;

pub use board::BoardReplay;
pub use cache::{ArchivedChatMessage, ChatCache, ChatCacheSnapshot};
pub use chat::ChatReplay;
pub use timeline::{SpaceTimeline, SpaceVouchers};

use crate::BoxFuture;
use crate::crypto::{SealedKey, TypedKey};
use crate::error::{Error, Result};
use crate::objects::{
    AccountLogHead, AccountSession, AuthorStatus, BoardEntry, BoardRecord, ChatEntry, ChatRecord,
    FileReference, PeerAddress, ReachPass, Signed, SpaceAddress, SpaceLogHead, Standing,
};
use crate::protocol::constant as limits;
use crate::verify::SpaceState;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use uuid::Uuid;

/// An entry of a board's or chat's log.
pub trait SpaceEntry: Signed + Clone + Send + Sync + 'static {
    /// The position, from 0.
    fn seq(&self) -> i64;
    /// The hash of the previous entry, empty at 0.
    fn prev(&self) -> &[u8];
    /// The account that acted.
    fn actor(&self) -> &PeerAddress;
    /// Whom it acts on.
    fn target(&self) -> Option<&PeerAddress>;
    /// When it happened, in milliseconds since the Unix epoch.
    fn time(&self) -> i64;
}

/// A record of a private space.
pub trait SpaceRecord: Serialize + DeserializeOwned + Send + Sync + 'static {
    /// The log entry type.
    type Entry: SpaceEntry;

    /// The log entry it holds.
    fn entry(&self) -> Option<&Self::Entry>;
    /// The files its content names.
    fn files(&self) -> Vec<&FileReference>;
    /// The standing that proves the author's session after the account is deleted.
    fn standing(&self) -> Option<&Standing>;
    /// The pass that reaches the author from this space.
    fn pass(&self) -> Option<&ReachPass>;
    /// Secrets sealed to the account an entry names.
    fn keys(&self) -> Option<&SealedKey>;
    /// Whether what it holds is validly signed by this key.
    fn is_signed_by(&self, signer: &TypedKey) -> bool;
    /// A record of an entry alone.
    fn of(entry: Self::Entry) -> Self;
    /// Sets what comes beside the content.
    fn attach(
        &mut self,
        standing: Option<Standing>,
        pass: Option<ReachPass>,
        keys: Option<SealedKey>,
    );
}

fn signs(signer: &TypedKey, signed: &impl Signed) -> bool {
    signed.signer() == Some(signer) && signed.verify_signature()
}

macro_rules! space_types {
    ($entry:ty, $record:ty, $files:ident, |$r:ident, $signer:ident| $signed:expr) => {
        impl SpaceEntry for $entry {
            fn seq(&self) -> i64 {
                self.seq
            }
            fn prev(&self) -> &[u8] {
                &self.prev
            }
            fn actor(&self) -> &PeerAddress {
                &self.actor
            }
            fn target(&self) -> Option<&PeerAddress> {
                self.target.as_ref()
            }
            fn time(&self) -> i64 {
                self.time
            }
        }
        impl SpaceRecord for $record {
            type Entry = $entry;
            fn entry(&self) -> Option<&$entry> {
                self.entry.as_ref()
            }
            fn files(&self) -> Vec<&FileReference> {
                self.content.as_ref().map_or_else(Vec::new, |c| c.$files())
            }
            fn standing(&self) -> Option<&Standing> {
                self.standing.as_ref()
            }
            fn pass(&self) -> Option<&ReachPass> {
                self.pass.as_ref()
            }
            fn keys(&self) -> Option<&SealedKey> {
                self.keys.as_ref()
            }
            fn is_signed_by(&self, $signer: &TypedKey) -> bool {
                let $r = self;
                match &$r.entry {
                    Some(entry) => signs($signer, entry),
                    None => $signed,
                }
            }
            fn of(entry: $entry) -> Self {
                Self {
                    entry: Some(entry),
                    ..Self::default()
                }
            }
            fn attach(
                &mut self,
                standing: Option<Standing>,
                pass: Option<ReachPass>,
                keys: Option<SealedKey>,
            ) {
                self.standing = standing;
                self.pass = pass;
                self.keys = keys;
            }
        }
    };
}

space_types!(BoardEntry, BoardRecord, media, |r, signer| match &r.item {
    Some(item) => signs(signer, item),
    None => r.vote.as_ref().is_some_and(|v| signs(signer, v)),
});

space_types!(ChatEntry, ChatRecord, files, |r, signer| r
    .message
    .as_ref()
    .is_some_and(|m| signs(signer, m)));

/// A record opened from a private space, with the server's modification sequence and store time.
#[derive(Debug)]
pub struct Opened<R> {
    /// The opened record.
    pub record: Arc<R>,
    /// The modification sequence of its last change. It only grows, so a client can ask for what changed after one it knows.
    pub modseq: i64,
    /// When the server stored it (0 unknown).
    pub stored: i64,
}

impl<R> Clone for Opened<R> {
    fn clone(&self) -> Self {
        Self {
            record: self.record.clone(),
            modseq: self.modseq,
            stored: self.stored,
        }
    }
}

impl<R> Opened<R> {
    /// Whether it was stored no earlier than `time` allows (unknown store times pass).
    #[must_use]
    pub fn is_stored_after(&self, time: i64, skew: i64) -> bool {
        self.stored <= 0 || time <= self.stored.saturating_add(skew)
    }
}

/// Resolves the accounts of a private space for its replay. An error means that a server did not answer, and only that.
pub trait Signers: Sync {
    /// Whether a session of the account signed a log entry at the time. `standing` came with the entry.
    fn is_genuine<'b>(
        &'b self,
        account: &'b PeerAddress,
        signer: &'b TypedKey,
        time: i64,
        standing: Option<&'b Standing>,
    ) -> BoxFuture<'b, Result<bool>>;

    /// What is known of the author of a message, post, comment or vote, `None` when it is refused. `standings` are the
    /// ones the space's records carry for the signer.
    fn status_of<'b>(
        &'b self,
        account: &'b PeerAddress,
        signer: &'b TypedKey,
        time: i64,
        standings: &'b [Standing],
    ) -> BoxFuture<'b, Result<Option<AuthorStatus>>>;

    /// The account's session when it was revoked as compromised, for what its owner vouched for.
    fn compromised<'b>(
        &'b self,
        account: &'b PeerAddress,
        signer: &'b TypedKey,
    ) -> BoxFuture<'b, Result<Option<AccountSession>>>;
}

/// What one update of a replay judges records with.
#[allow(
    missing_debug_implementations,
    reason = "holds opened content or secrets"
)]
pub struct ReplayContext<'x> {
    /// Resolves the space's accounts.
    pub signers: &'x dyn Signers,
    /// The hashes of the space's record stream, by position, `None` to compare nothing.
    pub heads: Option<&'x [[u8; 32]]>,
    /// Up to which entry this account saw the log before, -1 for none. Those entries need no signer again when the
    /// signer's server does not answer.
    pub pinned: i64,
    /// The time, in milliseconds since the Unix epoch.
    pub now: i64,
}

/// A record found with its author, waiting for the author to be resolved.
#[allow(
    missing_debug_implementations,
    reason = "holds opened content or secrets"
)]
pub struct Marking<'r> {
    /// The author.
    pub author: &'r PeerAddress,
    /// The key that signed.
    pub signer: &'r TypedKey,
    /// When it says it was written.
    pub time: i64,
    /// The log head its content names: `Some(None)` for content without one, `None` for a record without content.
    pub head: Option<Option<&'r SpaceLogHead>>,
}

/// What differs between boards and chats in a replay: how a record is read, applied and folded.
pub trait ReplayKind: Send + Sync + 'static {
    /// The record type.
    type Record: SpaceRecord;
    /// The space's state.
    type State: SpaceState + Clone + Send + Sync;

    /// The space.
    fn space(&self) -> &SpaceAddress;
    /// The head of the log a state was replayed from.
    fn head(state: &Self::State) -> Option<AccountLogHead>;
    /// The space's title.
    fn title(state: &Self::State) -> Option<&str>;
    /// The state before the first entry.
    fn empty(&self) -> Self::State;
    /// Forgets what the log showed.
    fn reset_log(&mut self);
    /// Forgets what the records folded into.
    fn reset_fold(&mut self);
    /// The item an entry acts on, if any.
    fn acted_on(entry: &EntryOf<Self>) -> Option<Uuid>;
    /// The item a record writes, which later entries may act on.
    fn written_uuid(&self, record: &Self::Record) -> Option<Uuid>;
    /// Whether the rules let an entry act on the record it names.
    fn allows(&self, entry: &EntryOf<Self>, target: Option<&Self::Record>) -> bool;
    /// The state after an entry, or `None` when the log's rules refuse it.
    fn apply(state: &Self::State, entry: &EntryOf<Self>) -> Option<Self::State>;
    /// An entry was applied to the log.
    fn applied(&mut self, entry: &EntryOf<Self>, modseq: i64, before: &Self::State);
    /// A record's author, or `None` when it is no content or not validly signed.
    fn mark<'r>(&self, opened: &'r Opened<Self::Record>) -> Option<Marking<'r>>;
    /// Folds a record into the shown content. `timely` is whether its time can be trusted.
    fn fold(
        &mut self,
        state: &Self::State,
        opened: &Opened<Self::Record>,
        status: AuthorStatus,
        timely: bool,
    );
}

/// The log entry type of a kind of space.
pub type EntryOf<K> = <<K as ReplayKind>::Record as SpaceRecord>::Entry;

struct Mark<R> {
    opened: Opened<R>,
    author: PeerAddress,
    time: i64,
    status: AuthorStatus,
}

const FULL_INTERVAL: i64 = 10 * 60_000;

/// A private space's log and content, replayed from its opened records and extended as records arrive.
pub struct SpaceReplay<K: ReplayKind> {
    /// The board or chat part.
    pub kind: K,
    skew: i64,
    generation: i64,
    consumed: usize,
    replayed: i64,
    last_modseq: i64,
    full_replays: usize,
    #[allow(clippy::type_complexity)]
    entries: HashMap<i64, Vec<(Opened<K::Record>, i64)>>,
    log: Vec<Arc<K::Record>>,
    written: HashMap<Uuid, Arc<K::Record>>,
    missing: HashSet<Uuid>,
    entry_marks: HashMap<PeerAddress, Vec<(i64, i64)>>,
    entry_max: HashMap<PeerAddress, i64>,
    state: Option<K::State>,
    genuine: Vec<Mark<K::Record>>,
    timely_max: HashMap<PeerAddress, i64>,
    future_at: i64,
    signer_standings: HashMap<Vec<u8>, Vec<Standing>>,
    passes: HashMap<PeerAddress, (ReachPass, i64)>,
    disagreeing: HashMap<(i64, Vec<u8>), HashSet<PeerAddress>>,
    vouchers: SpaceVouchers,
    fallback: bool,
    unreachable: Option<Error>,
}

impl<K: ReplayKind> std::fmt::Debug for SpaceReplay<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpaceReplay")
            .field("generation", &self.generation)
            .field("replayed", &self.replayed)
            .finish_non_exhaustive()
    }
}

impl<K: ReplayKind> SpaceReplay<K> {
    /// An empty replay.
    pub fn new(kind: K) -> Self {
        Self {
            kind,
            skew: limits::MAX_CLOCK_SKEW_MS,
            generation: -1,
            consumed: 0,
            replayed: 0,
            last_modseq: i64::MIN,
            full_replays: 0,
            entries: HashMap::new(),
            log: Vec::new(),
            written: HashMap::new(),
            missing: HashSet::new(),
            entry_marks: HashMap::new(),
            entry_max: HashMap::new(),
            state: None,
            genuine: Vec::new(),
            timely_max: HashMap::new(),
            future_at: i64::MAX,
            signer_standings: HashMap::new(),
            passes: HashMap::new(),
            disagreeing: HashMap::new(),
            vouchers: SpaceVouchers::default(),
            fallback: false,
            unreachable: None,
        }
    }

    /// The replayed state, `None` before the first update.
    pub fn state(&self) -> Option<&K::State> {
        self.state.as_ref()
    }

    /// How often everything was replayed from the start.
    pub fn full_replays(&self) -> usize {
        self.full_replays
    }

    /// The applied entries, in order.
    pub fn log(&self) -> impl Iterator<Item = &EntryOf<K>> {
        self.log.iter().filter_map(|r| r.entry())
    }

    /// Whether an entry this account saw before was applied without its signer.
    pub fn used_pinned_fallback(&self) -> bool {
        self.fallback
    }

    /// Why a pinned entry's signer could not be checked. The next update then replays everything again.
    pub fn take_unreachable(&mut self) -> Option<Error> {
        if self.unreachable.is_some() {
            self.generation = -1;
        }
        self.unreachable.take()
    }

    /// The pass that reaches a member from this space, from the newest record that carries one.
    pub fn pass_of(&self, account: &PeerAddress) -> Option<&ReachPass> {
        self.passes.get(account).map(|(pass, _)| pass)
    }

    /// Whether more than one author names a log head that this account's record stream does not have, which shows an
    /// origin that serves two logs.
    pub fn is_forked(&self) -> bool {
        self.disagreeing.values().any(|authors| authors.len() > 1)
    }

    /// The standings the space's records carry about an account, newest first.
    pub fn standings_about(&self, account: &PeerAddress) -> Vec<Standing> {
        let mut found: Vec<Standing> = self
            .signer_standings
            .values()
            .flatten()
            .filter(|s| s.address == *account)
            .cloned()
            .collect();
        found.sort_by_key(|s| std::cmp::Reverse(s.issued));
        found
    }

    /// Brings the replay up to date with all the opened records. Only new records are read, unless something about the
    /// old ones changed.
    ///
    /// # Errors
    ///
    /// Fails when a server that must be asked does not answer; the next update starts from the beginning.
    pub async fn advance(
        &mut self,
        generation: i64,
        all: &[Opened<K::Record>],
        context: &ReplayContext<'_>,
    ) -> Result<()> {
        let advanced = self.try_advance(generation, all, context).await;
        if advanced.is_err() {
            self.state = None;
            self.generation = -1;
        }
        advanced
    }

    async fn try_advance(
        &mut self,
        generation: i64,
        all: &[Opened<K::Record>],
        context: &ReplayContext<'_>,
    ) -> Result<()> {
        // a call dropped halfway leaves no generation, so the next one replays everything
        let replayed = std::mem::replace(&mut self.generation, -1);
        let extends = self.state.is_some()
            && generation == replayed
            && all.len() >= self.consumed
            && context.now - self.replayed < FULL_INTERVAL;
        if !extends || !self.extend(&all[self.consumed..], context).await? {
            self.replay(all, context).await?;
            self.replayed = context.now;
            self.full_replays += 1;
        }
        self.generation = generation;
        self.consumed = all.len();
        Ok(())
    }

    async fn replay(
        &mut self,
        records: &[Opened<K::Record>],
        context: &ReplayContext<'_>,
    ) -> Result<()> {
        self.entries.clear();
        self.log.clear();
        self.written.clear();
        self.missing.clear();
        self.entry_marks.clear();
        self.entry_max.clear();
        self.genuine.clear();
        self.signer_standings.clear();
        self.passes.clear();
        self.disagreeing.clear();
        self.fallback = false;
        self.unreachable = None;
        self.state = Some(self.kind.empty());
        self.last_modseq = i64::MIN;
        self.kind.reset_log();
        for opened in records {
            let written = self.kind.written_uuid(&opened.record);
            self.index(opened, written);
        }
        self.replay_log(context).await?;
        for opened in records {
            if let Some(mark) = self.mark(opened, context).await? {
                self.genuine.push(mark);
            }
        }
        self.refold(context.now);
        Ok(())
    }

    async fn extend(
        &mut self,
        records: &[Opened<K::Record>],
        context: &ReplayContext<'_>,
    ) -> Result<bool> {
        let now = context.now;
        let mut written = Vec::with_capacity(records.len());
        for opened in records {
            let uuid = self.kind.written_uuid(&opened.record);
            if uuid.is_some_and(|u| !self.written.contains_key(&u) && self.missing.contains(&u)) {
                return Ok(false);
            }
            written.push(uuid);
        }
        let same_modseq = records
            .first()
            .is_some_and(|r| r.modseq <= self.last_modseq);
        for (opened, uuid) in records.iter().zip(written) {
            self.index(opened, uuid);
        }
        let applied = self.replay_log(context).await?;
        let mut marks = Vec::new();
        for opened in records {
            marks.extend(self.mark(opened, context).await?);
        }
        if applied || same_modseq || now >= self.future_at {
            self.genuine.extend(marks);
            self.refold(now);
            return Ok(true);
        }
        let mut marks = marks.into_iter();
        while let Some(mark) = marks.next() {
            if !mark.status.is_proven() {
                let timely = self.fits_entries(&mark, now);
                self.judge(&mark, timely, now);
                self.genuine.push(mark);
                continue;
            }
            let bound = self.entry_max.get(&mark.author);
            let counted = bound.is_none_or(|b| *b <= mark.time + self.skew);
            if counted
                && self
                    .timely_max
                    .get(&mark.author)
                    .is_some_and(|t| mark.time < t - self.skew)
            {
                self.genuine.push(mark);
                self.genuine.extend(marks);
                self.refold(now);
                return Ok(true);
            }
            let timely = counted && mark.time <= now + self.skew;
            self.judge(&mark, timely, now);
            self.genuine.push(mark);
        }
        Ok(true)
    }

    fn index(&mut self, opened: &Opened<K::Record>, written: Option<Uuid>) {
        self.last_modseq = self.last_modseq.max(opened.modseq);
        if let Some(entry) = opened.record.entry() {
            self.entries
                .entry(entry.seq())
                .or_default()
                .push((opened.clone(), opened.modseq));
        }
        if let Some(standing) = opened.record.standing()
            && let Some(session) = &standing.session_key
            && opened.record.is_signed_by(session)
        {
            let held = self
                .signer_standings
                .entry(session.raw().to_vec())
                .or_default();
            held.push(standing.clone());
            held.sort_by_key(|s| s.issued);
            // the first and the last tell how long the session is attested
            if held.len() > 2 {
                held.drain(1..held.len() - 1);
            }
        }
        if let Some(u) = written {
            self.written
                .entry(u)
                .or_insert_with(|| opened.record.clone());
        }
    }

    fn keep_pass(&mut self, account: &PeerAddress, time: i64, pass: Option<&ReachPass>) {
        if let Some(pass) = pass
            && self
                .passes
                .get(account)
                .is_none_or(|(_, held)| time >= *held)
        {
            self.passes.insert(account.clone(), (pass.clone(), time));
        }
    }

    async fn mark(
        &mut self,
        opened: &Opened<K::Record>,
        context: &ReplayContext<'_>,
    ) -> Result<Option<Mark<K::Record>>> {
        let Some(found) = self.kind.mark(opened) else {
            return Ok(None);
        };
        let standings = self
            .signer_standings
            .get(found.signer.raw())
            .map_or(&[][..], Vec::as_slice);
        let status = context
            .signers
            .status_of(found.author, found.signer, found.time, standings)
            .await?;
        let Some(status) =
            status.and_then(|s| self.witnessed(found.author, s, found.head, context))
        else {
            return Ok(None);
        };
        let record = &opened.record;
        // a copied record hands out no pass: only the first record that writes an item does
        if status.is_proven()
            && record.entry().is_none()
            && let Some(id) = self.kind.written_uuid(record)
            && self
                .written
                .get(&id)
                .is_some_and(|w| Arc::ptr_eq(w, record))
        {
            self.keep_pass(found.author, found.time, record.pass());
        }
        Ok(Some(Mark {
            opened: opened.clone(),
            author: found.author.clone(),
            time: found.time,
            status,
        }))
    }

    fn witnessed(
        &mut self,
        author: &PeerAddress,
        status: AuthorStatus,
        head: Option<Option<&SpaceLogHead>>,
        context: &ReplayContext<'_>,
    ) -> Option<AuthorStatus> {
        let Some(head) = head else {
            return Some(status);
        };
        let head = head.filter(|h| h.is_well_formed())?;
        // position -1 names the empty log, whose hash is not sent
        let agrees = context.heads.is_none_or(|heads| {
            usize::try_from(head.position).is_ok_and(|at| {
                heads
                    .get(at)
                    .is_some_and(|h| head.is(head.position, Some(h)))
            })
        });
        if !status.is_proven() || agrees {
            return Some(status);
        }
        self.disagreeing
            .entry((head.position, head.hash.to_vec()))
            .or_default()
            .insert(author.clone());
        Some(AuthorStatus::WitnessInvalid)
    }

    async fn is_signed(
        &mut self,
        record: &K::Record,
        entry: &EntryOf<K>,
        context: &ReplayContext<'_>,
    ) -> Result<bool> {
        let Some(signer) = entry.signer() else {
            return Ok(false);
        };
        if context
            .signers
            .is_genuine(entry.actor(), signer, entry.time(), record.standing())
            .await?
        {
            return Ok(true);
        }
        let Some(session) = context.signers.compromised(entry.actor(), signer).await? else {
            return Ok(false);
        };
        let log = self
            .entries
            .values()
            .flatten()
            .filter_map(|(o, _)| o.record.entry());
        Ok(self
            .vouchers
            .covers(self.kind.space(), entry, &session, log))
    }

    async fn replay_log(&mut self, context: &ReplayContext<'_>) -> Result<bool> {
        self.vouchers = SpaceVouchers::default();
        let mut applied = false;
        let mut silent = HashSet::new();
        while let Some(candidates) = self.entries.get(&(self.log.len() as i64)).cloned() {
            let covered = self.log.len() as i64 <= context.pinned;
            let mut next = None;
            let mut allowed = Vec::new();
            for (opened, modseq) in &candidates {
                let entry = opened.record.entry().expect("indexed as an entry");
                let acted = K::acted_on(entry);
                let target = acted.and_then(|a| self.written.get(&a)).cloned();
                if let (Some(a), None) = (acted, &target) {
                    self.missing.insert(a);
                }
                let state = self.state.as_ref().expect("replay has a state");
                let Some(after) = self
                    .kind
                    .allows(entry, target.as_deref())
                    .then(|| K::apply(state, entry))
                    .flatten()
                else {
                    continue;
                };
                let domain = entry.actor().domain();
                let signed = if covered && silent.contains(domain) {
                    false
                } else {
                    match self.is_signed(&opened.record, entry, context).await {
                        Err(e) if covered => {
                            silent.insert(domain.to_owned());
                            self.unreachable = Some(e);
                            self.fallback = true;
                            false
                        }
                        signed => signed?,
                    }
                };
                allowed.push((after, opened.record.clone(), *modseq));
                if signed {
                    next = allowed.pop();
                    break;
                }
            }
            // an entry this account saw before is applied without its signer when no candidate proves its own
            if next.is_none() && covered && !allowed.is_empty() {
                next = Some(allowed.swap_remove(0));
                self.fallback = true;
            }
            let Some((after, record, modseq)) = next else {
                break;
            };
            let entry = record.entry().expect("indexed as an entry");
            let before = self.state.replace(after).expect("replay has a state");
            self.kind.applied(entry, modseq, &before);
            let time = entry.time();
            self.keep_pass(entry.actor(), time, record.pass());
            if let Some(account) = entry.target() {
                self.entry_marks
                    .entry(account.clone())
                    .or_default()
                    .push((modseq, time));
                let max = self.entry_max.entry(account.clone()).or_insert(time);
                *max = (*max).max(time);
            }
            self.log.push(record);
            applied = true;
        }
        Ok(applied)
    }

    fn refold(&mut self, now: i64) {
        self.kind.reset_fold();
        self.timely_max.clear();
        self.future_at = i64::MAX;
        let mut timelines: HashMap<PeerAddress, SpaceTimeline> = HashMap::new();
        for (account, marks) in &self.entry_marks {
            let timeline = timelines.entry(account.clone()).or_default();
            for (modseq, time) in marks {
                timeline.add(*modseq, *time, true);
            }
        }
        // what nobody proves must not make its supposed author's own messages look late
        for mark in self.genuine.iter().filter(|m| m.status.is_proven()) {
            timelines.entry(mark.author.clone()).or_default().add(
                mark.opened.modseq,
                mark.time,
                false,
            );
        }
        let genuine = std::mem::take(&mut self.genuine);
        for mark in &genuine {
            let timely = if mark.status.is_proven() {
                timelines
                    .get_mut(&mark.author)
                    .is_some_and(|t| t.is_timely(mark.opened.modseq, mark.time, now, self.skew))
            } else {
                self.fits_entries(mark, now)
            };
            self.judge(mark, timely, now);
        }
        self.genuine = genuine;
    }

    fn fits_entries(&self, mark: &Mark<K::Record>, now: i64) -> bool {
        mark.time <= now + self.skew
            && self.entry_marks.get(&mark.author).is_none_or(|marks| {
                marks.iter().all(|(modseq, time)| {
                    *modseq >= mark.opened.modseq || *time <= mark.time + self.skew
                })
            })
    }

    fn judge(&mut self, mark: &Mark<K::Record>, timely: bool, now: i64) {
        if mark.time > now + self.skew {
            self.future_at = self.future_at.min(mark.time - self.skew);
        }
        if timely && mark.status.is_proven() {
            let max = self
                .timely_max
                .entry(mark.author.clone())
                .or_insert(mark.time);
            *max = (*max).max(mark.time);
        }
        let state = self.state.as_ref().expect("replay has a state");
        self.kind.fold(state, &mark.opened, mark.status, timely);
    }
}

#[cfg(test)]
mod tests;
