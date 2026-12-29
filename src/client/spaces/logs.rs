//! Checking a public space's log against the heads others saw.

use super::authors::Authors;
use super::follow::Following;
use super::kind::{PublicHeads, Space, SpaceSubscription, StateOf};
use super::log_invalid;
use super::private::PrivateSpaces;
use super::session::merge_subscription;
use crate::crypto::TypedKey;
use crate::crypto::spaces as space_crypto;
use crate::encoding::Bytes;
use crate::error::{Error, Result, StandardError};
use crate::locks::Lock;
use crate::objects::{AccountLogHead, AuthorStatus, Signed, SpaceAddress, SpaceLogHead};
use crate::protocol::now_ms;
use crate::verify::{EntryOf, ReplayKind, SpaceEntry, SpaceReplay, SpaceState, SpaceVouchers};

const HEAD_FRESHNESS: i64 = 60_000;

/// Reading the logs of public spaces, and what others saw of them.
pub(crate) trait PublicLogs: Space {
    async fn public_log_after(
        &self,
        space: &SpaceAddress,
        after: i64,
    ) -> Result<Vec<EntryOf<Self::Kind>>> {
        let mut log: Vec<EntryOf<Self::Kind>> = Vec::new();
        loop {
            let from = log.last().map_or(after, SpaceEntry::seq);
            let page = self.public_log(space, from).await?;
            if page.last().is_none_or(|e| e.seq() <= from) {
                return Ok(log);
            }
            log.extend(page);
        }
    }

    /// The name of every followed space's log head that a session of this account signed in, and whether this account
    /// owns the space, for the revocation of a compromised session. Spaces that do not answer until the deadline are
    /// named by their pinned head.
    async fn heads_signed_by(
        &self,
        signer: &TypedKey,
        deadline: i64,
    ) -> Result<Vec<(bool, Bytes)>> {
        let me = self.own_address()?;
        let mut heads = Vec::new();
        for space in self.known_spaces().await? {
            let subscription = self.subscription(&space).await?;
            let mut head = subscription.as_ref().and_then(|s| s.log_head().cloned());
            let mut owned = subscription.is_some_and(|s| s.owner_secret().is_some());
            let left = u64::try_from(deadline - now_ms()).unwrap_or(0);
            let checked = tokio::time::timeout(
                std::time::Duration::from_millis(left),
                self.signed_in(&space, signer),
            )
            .await;
            if let Ok(Ok((state, signed))) = checked {
                if signed.is_empty() {
                    continue;
                }
                head = <Self::Kind as ReplayKind>::head(&state);
                owned = state.membership().owner.as_ref() == Some(&me);
            }
            if let Some(head) = head {
                let name = space_crypto::space_head(&space, head.seq, &head.hash);
                heads.push((owned, name.to_vec().into()));
            }
        }
        Ok(heads)
    }

    async fn signed_in(
        &self,
        space: &SpaceAddress,
        signer: &TypedKey,
    ) -> Result<(StateOf<Self>, Vec<EntryOf<Self::Kind>>)> {
        let (state, mut log) = if space.is_private() {
            let replayed = self.replay_private(space).await?;
            let log = replayed.replay.log().cloned().collect();
            (replayed.state, log)
        } else {
            let state = self.public_state(space).await?;
            (state, self.public_log_after(space, -1).await?)
        };
        let last = <Self::Kind as ReplayKind>::head(&state).map_or(-1, |h| h.seq);
        log.retain(|e| e.seq() <= last && e.signer() == Some(signer));
        Ok((state, log))
    }

    async fn heads_of(
        &self,
        space: &SpaceAddress,
        position: i64,
        fresh: i64,
    ) -> Result<tokio::sync::OwnedMutexGuard<PublicHeads>> {
        let heads = self
            .spaces()
            .public_heads
            .locked()
            .entry(space.to_string())
            .or_default()
            .clone();
        let mut heads = heads.lock_owned().await;
        let now = now_ms();
        if position >= heads.hashes.len() as i64 || now - heads.read > fresh {
            let after = heads.hashes.len() as i64 - 1;
            for entry in self.public_log_after(space, after).await? {
                let previous = heads.hashes.last().map_or(&[][..], |h| h);
                if entry.seq() != heads.hashes.len() as i64 || entry.prev() != previous {
                    break;
                }
                heads.hashes.push(entry.hash());
            }
            heads.read = now;
        }
        Ok(heads)
    }

    /// The head of a public space's log, for what is written next.
    async fn public_head(&self, space: &SpaceAddress) -> Result<SpaceLogHead> {
        let heads = self.heads_of(space, 0, HEAD_FRESHNESS).await?;
        Ok(heads
            .hashes
            .last()
            .map_or(SpaceLogHead::EMPTY, |hash| SpaceLogHead {
                position: heads.hashes.len() as i64 - 1,
                hash: hash.to_vec().into(),
            }))
    }

    /// The head to write with once more after the origin refused the last one, or the refusal when it was about
    /// something else.
    async fn head_after(&self, space: &SpaceAddress, refusal: Error) -> Result<SpaceLogHead> {
        if !refusal.is(StandardError::Conflict) {
            return Err(refusal);
        }
        self.spaces()
            .public_heads
            .locked()
            .remove(&space.to_string());
        self.public_head(space).await
    }

    /// The author's status, given the log head its content names.
    async fn witnessed(
        &self,
        space: &SpaceAddress,
        status: Option<AuthorStatus>,
        head: Option<&SpaceLogHead>,
    ) -> Result<Option<AuthorStatus>> {
        let (Some(status), Some(head)) = (status, head.filter(|h| h.is_well_formed())) else {
            return Ok(None);
        };
        let Ok(position) = usize::try_from(head.position) else {
            return Ok(Some(status));
        };
        if !status.is_proven() {
            return Ok(Some(status));
        }
        let heads = match self.heads_of(space, head.position, i64::MAX).await {
            Err(e) if e.is_transport_failure() => return Ok(Some(status)),
            heads => heads?,
        };
        if heads
            .hashes
            .get(position)
            .is_some_and(|h| head.is(head.position, Some(h)))
        {
            return Ok(Some(status));
        }
        self.spaces().forked.locked().insert(space.to_string());
        Ok(Some(AuthorStatus::WitnessInvalid))
    }
}

impl<T: Space> PublicLogs for T {}

/// Checks a public space's log against what this account saw before, entry by entry.
pub(crate) struct LogCheck<'a, M: Space> {
    methods: &'a M,
    pub(super) space: &'a SpaceAddress,
    pub(super) pin: Option<AccountLogHead>,
    vouchers: SpaceVouchers,
    pub(super) log: Option<Vec<EntryOf<M::Kind>>>,
}

impl<'a, M: Space> LogCheck<'a, M> {
    pub(crate) fn new(
        methods: &'a M,
        space: &'a SpaceAddress,
        pin: Option<AccountLogHead>,
    ) -> Self {
        Self {
            methods,
            space,
            pin,
            vouchers: SpaceVouchers::default(),
            log: None,
        }
    }

    /// Refuses an entry its actor did not sign. Entries up to the pinned head were checked when they were first seen.
    pub(crate) async fn check_signer(&mut self, entry: &EntryOf<M::Kind>) -> Result<()> {
        if self.pin.as_ref().is_some_and(|p| entry.seq() <= p.seq) {
            return Ok(());
        }
        let actor = entry.actor();
        let signer = entry
            .signer()
            .ok_or_else(|| log_invalid("A log entry names no signer"))?;
        let client = self.methods.owner();
        let authors = Authors::new(client, self.space);
        if authors.is_genuine_in(actor, signer, entry.time()).await? {
            return Ok(());
        }
        if let Some(session) = client.contacts().compromised_session(actor, signer).await? {
            if self.log.is_none() {
                self.log = Some(self.methods.public_log_after(self.space, -1).await?);
            }
            let log = self.log.iter().flatten();
            if self.vouchers.covers(self.space, entry, &session, log) {
                return Ok(());
            }
        }
        Err(log_invalid(&format!(
            "A log entry is not signed by a session of {actor}"
        )))
    }

    /// Refuses a log that differs at the pinned head.
    pub(crate) fn check_head(&self, head: Option<AccountLogHead>) -> Result<()> {
        match (&self.pin, head) {
            (Some(pin), Some(head)) if head.seq == pin.seq && head.hash != pin.hash => Err(
                log_invalid("The space's log was rewritten since this account saw it"),
            ),
            _ => Ok(()),
        }
    }

    /// Refuses a log that ends before the pinned head, and pins a newer one.
    pub(crate) async fn finish(
        &self,
        subscription: Option<M::Subscription>,
        head: Option<AccountLogHead>,
    ) -> Result<()> {
        let pinned = self.pin.as_ref().map_or(-1, |p| p.seq);
        let seq = head.as_ref().map_or(-1, |h| h.seq);
        if seq < pinned {
            return Err(log_invalid(
                "The space's log is shorter than the one this account saw",
            ));
        }
        if let Some(subscription) = subscription.filter(|_| seq > pinned) {
            let secrets = subscription.secrets().to_vec();
            let owner = subscription.owner_secret().cloned();
            let next = subscription.with_keys(head, secrets, owner);
            self.methods.put_subscription(&next, false).await?;
        }
        Ok(())
    }
}

pub(super) fn merged<S: SpaceSubscription>(stored: &S, written: S, drop_owner: bool) -> S {
    let (head, secrets, owner) = merge_subscription(
        (
            stored.log_head(),
            stored.nonce(),
            stored.secrets(),
            stored.owner_secret(),
        ),
        (
            written.log_head(),
            written.nonce(),
            written.secrets(),
            written.owner_secret(),
        ),
        drop_owner,
    );
    written.with_keys(head, secrets, owner)
}

pub(super) fn require_pinned<K: ReplayKind>(
    replay: &mut SpaceReplay<K>,
    pin: Option<&AccountLogHead>,
    head: Option<&AccountLogHead>,
) -> Result<()> {
    let Some(pin) = pin else {
        return Ok(());
    };
    let shorter = head.is_none_or(|h| h.seq < pin.seq);
    let pinned = replay.log().nth(usize::try_from(pin.seq).unwrap_or(0));
    let differs = replay.used_pinned_fallback()
        && pinned.is_none_or(|entry| pin.hash.as_slice() != entry.hash());
    if !shorter && !differs {
        return Ok(());
    }
    // a signer that could not be asked explains the difference, so this is no proof against the origin
    if let Some(unreachable) = replay.take_unreachable() {
        return Err(unreachable);
    }
    Err(log_invalid(if shorter {
        "The space's log is shorter than the one this account saw"
    } else {
        "The space's log differs from the one this account saw"
    }))
}
