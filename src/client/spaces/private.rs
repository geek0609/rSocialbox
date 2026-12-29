//! Reading and writing private spaces.

use super::authors::Authors;
use super::follow::Following;
use super::kind::{RecordOf, Replay, Space, SpaceSubscription, StateOf};
use super::log_invalid;
use super::logs::require_pinned;
use super::members::Members;
use super::members::manages_members;
use super::session::PrivateSpaceSession;
use crate::crypto::SealedKey;
use crate::crypto::spaces as space_crypto;
use crate::encoding::Bytes;
use crate::error::{Error, Result, StandardError};
use crate::locks::Lock;
use crate::objects::{
    AccountLogHead, PeerAddress, ReachPass, SpaceAddress, SpaceSecrets, SpaceType, Standing,
};
use crate::protocol::now_ms;
use crate::verify::{ReplayContext, ReplayKind, SpaceEntry, SpaceRecord, SpaceReplay, SpaceState};
use std::sync::Arc;
use tokio::sync::Mutex;

const MAX_REPLAYS: usize = 64;

/// A replay held for reading, with whether the origin answered.
#[allow(
    missing_debug_implementations,
    reason = "holds opened content or secrets"
)]
pub struct Replayed<K: ReplayKind> {
    pub(crate) replay: tokio::sync::OwnedMutexGuard<SpaceReplay<K>>,
    pub(crate) state: K::State,
}

/// The keys of a private space that was just created.
#[allow(
    missing_debug_implementations,
    reason = "holds opened content or secrets"
)]
pub struct NewSpace {
    pub(crate) space: SpaceAddress,
    pub(crate) nonce: Vec<u8>,
    pub(crate) secrets: SpaceSecrets,
    pub(crate) owner_secret: Vec<u8>,
    pub(crate) epoch_keys: Vec<u8>,
}

/// Reading and writing private spaces.
pub(crate) trait PrivateSpaces: Space {
    async fn private_session(
        &self,
        space: &SpaceAddress,
    ) -> Result<Arc<PrivateSpaceSession<RecordOf<Self>>>> {
        let key = space.to_string();
        let held = self.spaces().sessions.lock().await.get(&key).cloned();
        let stored = self.subscription(space).await?;
        if let Some(session) = held {
            // another device of this account may have taken newer secrets since this session opened
            if let Some(stored) =
                stored.filter(|s| s.nonce().is_some_and(|n| n.0 == session.nonce()))
            {
                let held = session.secrets().await;
                for secret in stored.secrets() {
                    if held.iter().all(|h| h.epoch != secret.epoch) {
                        session.add_secrets(secret.clone()).await;
                    }
                }
            }
            return Ok(session);
        }
        let missing = || Error::not_found(format!("This account does not follow {space}"));
        let stored = stored.ok_or_else(missing)?;
        let nonce = stored.nonce().ok_or_else(missing)?.0.clone();
        let session = PrivateSpaceSession::new(
            self.owner(),
            space.clone(),
            nonce,
            stored.secrets().to_vec(),
            stored.owner_secret().map(|s| s.0.clone()),
        )?;
        let mut sessions = self.spaces().sessions.lock().await;
        Ok(sessions.entry(key).or_insert(session).clone())
    }

    fn held_replay(&self, space: &SpaceAddress) -> Option<Replay<Self::Kind>> {
        self.spaces()
            .replays
            .locked()
            .0
            .get(&space.to_string())
            .cloned()
    }

    fn replay_of(&self, space: &SpaceAddress) -> Replay<Self::Kind> {
        let key = space.to_string();
        let mut replays = self.spaces().replays.locked();
        let (map, order) = &mut *replays;
        order.retain(|k| *k != key);
        order.push_back(key.clone());
        let replay = map
            .entry(key)
            .or_insert_with(|| Arc::new(Mutex::new(Self::new_replay(space))))
            .clone();
        while map.len() > MAX_REPLAYS {
            if let Some(oldest) = order.pop_front() {
                map.remove(&oldest);
            }
        }
        replay
    }

    /// Reads a private space's new records and replays them.
    async fn replay_private(&self, space: &SpaceAddress) -> Result<Replayed<Self::Kind>> {
        let session = self.private_session(space).await?;
        let mut replay = self.replay_of(space).lock_owned().await;
        let subscription = self.subscription(space).await?;
        let pin = subscription.as_ref().and_then(|s| s.log_head().cloned());
        session.fetch().await?;
        let records = session.records().await;
        let authors = Authors::new(self.owner(), space);
        let context = ReplayContext {
            signers: &authors,
            heads: Some(&records.heads),
            pinned: pin.as_ref().map_or(-1, |p| p.seq),
            now: now_ms(),
        };
        replay
            .advance(records.generation, &records.opened, &context)
            .await?;
        let state = replay
            .state()
            .cloned()
            .ok_or_else(|| log_invalid("The space did not replay"))?;
        let head = <Self::Kind as ReplayKind>::head(&state);
        if !records.offline {
            require_pinned(&mut replay, pin.as_ref(), head.as_ref())?;
        }
        self.settle(space, &session, &state, records.offline)
            .await?;
        self.move_pin(space, pin.as_ref(), head).await;
        self.replayed(space, &mut replay);
        Ok(Replayed { replay, state })
    }

    /// A private space's state.
    async fn private_state(&self, space: &SpaceAddress) -> Result<StateOf<Self>> {
        Ok(self.replay_private(space).await?.state)
    }

    /// Checks and keeps the secrets this account was given.
    async fn settle(
        &self,
        space: &SpaceAddress,
        session: &PrivateSpaceSession<RecordOf<Self>>,
        state: &StateOf<Self>,
        offline: bool,
    ) -> Result<()> {
        let membership = state.membership();
        let mut changed = session.prove(&membership.epochs).await?;
        let me = self.own_address()?;
        let owns = membership.owner.as_ref() == Some(&me);
        let subscription = self.subscription(space).await?;
        let stored = subscription.as_ref().and_then(|s| s.owner_secret());
        if let Some(stored) = stored.filter(|_| owns)
            && session.owner_secret().await.is_none()
        {
            session.adopt_owner_secret(stored.0.clone()).await;
        }
        let given = session.given().await;
        if let Some((_, last)) = given.last() {
            let held = session.current().await;
            if held.admin.is_none() && manages_members(state, &me) {
                for (_, secret) in given.iter().filter(|(epoch, _)| *epoch == held.epoch) {
                    let full = SpaceSecrets {
                        admin: Some(secret.clone().into()),
                        ..held.clone()
                    };
                    let named = membership.epochs.get(&held.epoch).map(Vec::as_slice);
                    if space_crypto::matches(space.kind(), session.nonce(), &full, named) {
                        session.add_secrets(full).await;
                        changed = true;
                        break;
                    }
                }
            }
            // another device of this account may have replaced the owner key first; its secret then arrives by sync
            if owns && !offline && session.owner_secret().await.is_none() {
                let next = space_crypto::generate_secret();
                match session.set_owner_key(last.clone(), next).await {
                    Ok(()) => changed = true,
                    Err(e) if e.is_transport_failure() => return Err(e),
                    Err(_) => {}
                }
            }
        }
        if let Some(subscription) = subscription.filter(|_| changed) {
            let head = subscription.log_head().cloned();
            self.keep_keys(subscription, head, session, false).await?;
        }
        Ok(())
    }

    /// Stores a session's keys with the followed space.
    async fn keep_keys(
        &self,
        subscription: Self::Subscription,
        head: Option<AccountLogHead>,
        session: &PrivateSpaceSession<RecordOf<Self>>,
        drop_owner: bool,
    ) -> Result<()> {
        let owner = session.owner_secret().await.map(Bytes);
        let next = subscription.with_keys(head, session.secrets().await, owner);
        self.put_subscription(&next, drop_owner).await
    }

    /// Creates a private space at a server, without its first entry.
    async fn create_space(
        &self,
        kind: SpaceType,
        domain: &str,
        cleanup: i64,
        has_picture: bool,
    ) -> Result<NewSpace> {
        self.require_not_bot()?;
        if has_picture {
            return Err(Error::invalid(
                "a space's picture is set after it is created",
            ));
        }
        self.owner().require_private_spaces(domain).await?;
        let nonce = space_crypto::generate_nonce();
        let admin_secret = space_crypto::generate_secret();
        let secrets = SpaceSecrets {
            epoch: 1,
            member: space_crypto::generate_secret().into(),
            admin: Some(admin_secret.clone().into()),
        };
        let access = space_crypto::access_key(kind, &nonce, 1, &secrets.member);
        let admin = space_crypto::admin_key(kind, &nonce, 1, &admin_secret);
        let (access, admin) = (access.public_key(), admin.public_key());
        let owner_secret = space_crypto::generate_secret();
        let owner = space_crypto::owner_key(kind, &nonce, &owner_secret);
        let name = space_crypto::name(kind, domain, &nonce, access, admin);
        let space = match kind {
            SpaceType::Board => SpaceAddress::board(&name, domain)?,
            SpaceType::Chat => SpaceAddress::chat(&name, domain)?,
        };
        let session = PrivateSpaceSession::new(
            self.owner(),
            space.clone(),
            nonce.clone(),
            vec![secrets.clone()],
            Some(owner_secret.clone()),
        )?;
        session.create(owner.public_key()).await?;
        session.set_policy(cleanup, None, None).await?;
        self.spaces()
            .sessions
            .lock()
            .await
            .insert(space.to_string(), session);
        Ok(NewSpace {
            epoch_keys: space_crypto::epoch_keys(1, access, admin),
            space,
            nonce,
            secrets,
            owner_secret,
        })
    }

    /// Writes a log entry's record, with a secret sealed for the entry's target when it hands one over.
    async fn put_entry(
        &self,
        space: &SpaceAddress,
        state: &StateOf<Self>,
        mut record: RecordOf<Self>,
        secret: Option<Vec<u8>>,
    ) -> Result<()> {
        let session = self.private_session(space).await?;
        let standing = self.owner().get_own_standing().await;
        let pass = self.pass_beside(space, standing.as_ref()).await?;
        let secrets = session.current().await;
        let record_uuid = crate::crypto::uuid_v7();
        let target = record.entry().and_then(|e| e.target().cloned());
        let keys: Option<SealedKey> = match (secret, target) {
            (Some(secret), Some(account)) => {
                self.require_current_holder(space, state, &account).await?;
                let key = self.newest_generation(&account).await?.encryption_key;
                Some(space_crypto::seal_beside(
                    space,
                    secrets.epoch,
                    &record_uuid,
                    &account,
                    &key,
                    &secret,
                )?)
            }
            _ => None,
        };
        record.attach(standing, pass, keys);
        session.put_with(&secrets, record_uuid, &record).await
    }

    /// Writes content, once more after reading the space again when its keys were replaced meanwhile.
    async fn put_content(&self, space: &SpaceAddress, mut record: RecordOf<Self>) -> Result<()> {
        let standing = self.due_standing(space).await;
        let pass = self.pass_beside(space, standing.as_ref()).await?;
        record.attach(standing, pass, None);
        let session = self.private_session(space).await?;
        match session.put(&record).await {
            Err(e) if e.is(StandardError::AccessInvalid) || e.is(StandardError::Conflict) => {
                self.private_state(space).await?;
                session.put(&record).await
            }
            put => put,
        }
    }

    /// This session's standing, when the space has not seen it yet.
    async fn due_standing(&self, space: &SpaceAddress) -> Option<Standing> {
        let standing = self.owner().get_own_standing().await?;
        let shown = self
            .spaces()
            .attested
            .locked()
            .insert(space.to_string(), standing.issued);
        (shown != Some(standing.issued)).then_some(standing)
    }

    async fn pass_beside(
        &self,
        space: &SpaceAddress,
        standing: Option<&Standing>,
    ) -> Result<Option<ReachPass>> {
        if standing.is_none() {
            return Ok(None);
        }
        match self.owner().contacts().space_pass(space).await {
            Err(e) if e.is_transport_failure() => Err(e),
            pass => Ok(pass.ok().flatten()),
        }
    }

    /// The pass a member of a private space left in it.
    async fn pass_to(&self, space: &SpaceAddress, account: &PeerAddress) -> Option<ReachPass> {
        let replay = self.held_replay(space)?;
        let replay = replay.lock().await;
        replay
            .pass_of(account)
            .filter(|p| p.is_for_space())
            .cloned()
    }
}

impl<T: Space> PrivateSpaces for T {}
