//! What boards and chats share: resolving authors, following spaces, and running private ones.

mod authors;
mod follow;
mod kind;
mod logs;
mod members;
mod private;
pub mod session;

pub use session::{PrivateSpaceSession, SpaceRecords};

use crate::crypto::TypedKey;
use crate::crypto::spaces as space_crypto;
use crate::error::{Error, Result, StandardError, VerificationReason};
use crate::locks::Lock;
use crate::objects::{
    AuthorStatus, PeerAddress, SpaceAddress, SpacePermission, SpaceRole, SpaceSecrets, Standing,
};
use crate::protocol::{constant, now_ms};
use crate::verify::{EntryOf, ReplayKind, SpaceEntry, SpaceRecord, SpaceState, space_roles};
pub(crate) use authors::{Authors, AuthorsState, unless_unreachable, was_session};
pub(crate) use follow::Following;
pub(crate) use kind::{Governance, PrivateInvite, Space, SpaceSubscription, SpacesState};
use kind::{RecordOf, StateOf};
pub(crate) use logs::{LogCheck, PublicLogs};
pub(crate) use members::Members;
use members::{failure, holders, is_gone_member, require_delivered};
pub(crate) use private::{PrivateSpaces, Replayed};

const EPOCH_LIFETIME: i64 = 14 * 24 * 3_600_000;
const REKEY_ATTEMPTS: usize = 4;

pub(crate) fn log_invalid(message: &str) -> Error {
    Error::verification(VerificationReason::SpaceLogInvalid, message)
}

/// Where an invitation to a space stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvitationStatus {
    /// It can be answered.
    Pending,
    /// It was accepted.
    Accepted,
    /// It was declined.
    Declined,
    /// It was withdrawn, or was never one.
    Withdrawn,
}

impl InvitationStatus {
    /// Whether it can still be answered.
    #[must_use]
    pub fn is_open(self) -> bool {
        self == Self::Pending
    }

    /// The status by the space's log and what this account answered.
    #[must_use]
    pub fn of(state: &dyn SpaceState, me: &PeerAddress, answer: Option<&str>) -> Self {
        let role = state.role_of(Some(me));
        if role != SpaceRole::Visitor && role != SpaceRole::Banned {
            return Self::Accepted;
        }
        if state.invitation_of(me).is_some() && (answer != Some("accept") || state.is_private()) {
            return Self::Pending;
        }
        match answer {
            Some("accept") => Self::Accepted,
            Some("decline") => Self::Declined,
            _ => Self::Withdrawn,
        }
    }

    pub(crate) fn require_open(self) -> Result<()> {
        if self.is_open() {
            return Ok(());
        }
        let status = format!("{self:?}").to_lowercase();
        Err(Error::protocol(
            StandardError::Conflict,
            format!("The invitation was already {status}"),
        ))
    }
}

/// What boards and chats do alike. [`Boards`](crate::client::Boards) and [`Chats`](crate::client::Chats) have these
/// methods; bring the trait into scope to call them.
#[allow(
    async_fn_in_trait,
    reason = "boards and chats alone have it, and their futures are all `Send`"
)]
pub trait SpaceMethods: Space {
    /// The followed spaces.
    ///
    /// # Errors
    ///
    /// Fails when they cannot be read.
    async fn list_subscriptions(&self) -> Result<Vec<Self::Subscription>> {
        let mut followed = self.stored_subscriptions().await?;
        followed.retain(|s| !self.is_gone(s));
        Ok(followed)
    }

    /// The spaces that were followed at a server that lost its data since.
    ///
    /// # Errors
    ///
    /// Fails when they cannot be read.
    async fn list_gone_subscriptions(&self) -> Result<Vec<Self::Subscription>> {
        let mut followed = self.stored_subscriptions().await?;
        followed.retain(|s| self.is_gone(s));
        Ok(followed)
    }

    /// The log entries a session of this account signed since a time, in every followed space that answers.
    ///
    /// # Errors
    ///
    /// Fails when the followed spaces cannot be read.
    async fn entries_signed_by(
        &self,
        signer: &TypedKey,
        since: i64,
    ) -> Result<Vec<EntryOf<Self::Kind>>> {
        let mut found = Vec::new();
        for space in self.known_spaces().await? {
            if let Ok((_, signed)) = self.signed_in(&space, signer).await {
                found.extend(signed.into_iter().filter(|e| e.time() >= since));
            }
        }
        Ok(found)
    }

    /// Whether the space's origin was seen showing different logs to different accounts.
    async fn is_forked(&self, space: &SpaceAddress) -> bool {
        if !space.is_private() {
            return self.spaces().forked.locked().contains(&space.to_string());
        }
        match self.held_replay(space) {
            Some(replay) => replay.lock().await.is_forked(),
            None => false,
        }
    }

    /// The members of a private space whose accounts no longer exist.
    ///
    /// # Errors
    ///
    /// Fails when the space cannot be read.
    async fn list_gone_members(&self, space: &SpaceAddress) -> Result<Vec<PeerAddress>> {
        let me = self.own_address()?;
        let Replayed { replay, state } = self.replay_private(space).await?;
        let members: Vec<(PeerAddress, Vec<Standing>)> = holders(state.membership())
            .into_iter()
            .filter(|m| *m != me)
            .map(|m| {
                let standings = replay.standings_about(&m);
                (m, standings)
            })
            .collect();
        drop(replay);
        let mut gone = Vec::new();
        for (member, standings) in members {
            let check = async {
                Ok(is_gone_member(self.owner(), &member, &standings)
                    .await?
                    .then_some(AuthorStatus::Deleted))
            };
            let status = unless_unreachable(self.owner(), &member, check).await?;
            if status == Some(AuthorStatus::Deleted) {
                gone.push(member);
            }
        }
        Ok(gone)
    }

    /// Invites an account to a private space, as an administrator with `permissions` or as a member. An invitation that
    /// is already pending is sent again.
    ///
    /// # Errors
    ///
    /// Fails when the space is full, or when the invitation is refused or cannot be delivered; it is then withdrawn.
    async fn invite_private(
        &self,
        space: &SpaceAddress,
        account: &PeerAddress,
        role: Option<SpaceRole>,
        permissions: Vec<SpacePermission>,
    ) -> Result<()> {
        let admin = role == Some(SpaceRole::Admin);
        let permissions = if admin { permissions } else { vec![] };
        let before = self.private_state(space).await?;
        let pending = before.invitation_of(account);
        let same = pending.is_some_and(|p| {
            p.is_admin() == admin && p.permissions == permissions.iter().copied().collect()
        });
        let visitor = before.role_of(Some(account)) == SpaceRole::Visitor;
        if (same && visitor) || (!admin && !visitor) {
            let sent = self.send_secrets(space, account, &before).await?;
            return require_delivered(&sent, account);
        }
        let membership = before.membership();
        let (size, invited) = (membership.size(), membership.invited.len());
        let max = constant::MAX_PRIVATE_MEMBERS;
        if pending.is_none() && size + invited >= max {
            return Err(Error::protocol(
                StandardError::LimitExceeded,
                format!(
                    "The space has {size} members and {invited} pending invitations of the {max} allowed; withdraw an invitation to make room"
                ),
            ));
        }
        let offered = admin.then_some(SpaceRole::Admin);
        let state = self
            .append_governance(
                space,
                Governance::Invite,
                Some(account),
                offered,
                permissions,
                0,
                None,
            )
            .await?;
        let sent = self.send_secrets(space, account, &state).await;
        let refused = match &sent {
            Ok(sent) => failure(sent, account).is_some(),
            Err(_) => true,
        };
        if refused {
            self.append_governance(
                space,
                Governance::Withdraw,
                Some(account),
                None,
                vec![],
                0,
                None,
            )
            .await?;
        }
        require_delivered(&sent?, account)
    }

    /// Bans an account until a time, 0 for good. A private space replaces its keys when the account was a member.
    ///
    /// # Errors
    ///
    /// Fails when this account may not.
    async fn ban(&self, space: &SpaceAddress, account: &PeerAddress, until: i64) -> Result<()> {
        let member = space.is_private()
            && self.private_state(space).await?.role_of(Some(account)) != SpaceRole::Visitor;
        self.append_entry(space, Governance::Ban, account, None, until)
            .await?;
        if member {
            self.rekey_private(space, Some(account)).await?;
        }
        Ok(())
    }

    /// Lifts a ban.
    ///
    /// # Errors
    ///
    /// Fails when this account may not.
    async fn unban(&self, space: &SpaceAddress, account: &PeerAddress) -> Result<()> {
        self.append_entry(space, Governance::Unban, account, None, 0)
            .await
    }

    /// Mutes an account until a time, 0 for good.
    ///
    /// # Errors
    ///
    /// Fails when this account may not.
    async fn mute(&self, space: &SpaceAddress, account: &PeerAddress, until: i64) -> Result<()> {
        self.append_entry(space, Governance::Mute, account, None, until)
            .await
    }

    /// Lifts a mute.
    ///
    /// # Errors
    ///
    /// Fails when this account may not.
    async fn unmute(&self, space: &SpaceAddress, account: &PeerAddress) -> Result<()> {
        self.append_entry(space, Governance::Unmute, account, None, 0)
            .await
    }

    /// Takes back an invitation.
    ///
    /// # Errors
    ///
    /// Fails when this account may not.
    async fn withdraw_invite(&self, space: &SpaceAddress, account: &PeerAddress) -> Result<()> {
        self.append_entry(space, Governance::Withdraw, account, None, 0)
            .await
    }

    /// Removes a member, or bans it. A private space replaces its keys.
    ///
    /// # Errors
    ///
    /// Fails when this account may not.
    async fn remove_member(
        &self,
        space: &SpaceAddress,
        account: &PeerAddress,
        ban: bool,
    ) -> Result<()> {
        let (action, role) = if ban {
            (Governance::Ban, None)
        } else {
            (Governance::Role, Some(SpaceRole::Visitor))
        };
        self.append_entry(space, action, account, role, 0).await?;
        if space.is_private() {
            self.rekey_private(space, Some(account)).await?;
        }
        Ok(())
    }

    /// Changes a member's role. A private space hands an administrator who manages members the administrator key, and
    /// replaces its keys when one loses that permission.
    ///
    /// # Errors
    ///
    /// Fails when this account may not.
    async fn set_role(
        &self,
        space: &SpaceAddress,
        account: &PeerAddress,
        role: SpaceRole,
        permissions: Vec<SpacePermission>,
    ) -> Result<()> {
        if !space.is_private() {
            let action = Governance::Role;
            return self
                .append_public(space, action, Some(account), Some(role), permissions, 0)
                .await;
        }
        if role == SpaceRole::Visitor {
            return self.remove_member(space, account, false).await;
        }
        let manages =
            |state: &StateOf<Self>| space_roles::has(state, account, SpacePermission::Members);
        let held = manages(&self.private_state(space).await?);
        let gains =
            !held && role == SpaceRole::Admin && permissions.contains(&SpacePermission::Members);
        let secret = if gains {
            let current = self.private_session(space).await?.current().await;
            current.admin.map(|a| a.0)
        } else {
            None
        };
        let state = self
            .append_governance(
                space,
                Governance::Role,
                Some(account),
                Some(role),
                permissions,
                0,
                secret,
            )
            .await?;
        if held && !manages(&state) {
            self.rekey_private(space, None).await?;
        }
        Ok(())
    }

    /// Hands the space on to a member.
    ///
    /// # Errors
    ///
    /// Fails when this account does not own it.
    async fn transfer(&self, space: &SpaceAddress, account: &PeerAddress) -> Result<()> {
        let action = Governance::Transfer;
        if !space.is_private() {
            return self
                .append_public(space, action, Some(account), None, vec![], 0)
                .await;
        }
        let session = self.private_session(space).await?;
        let secret = session.owner_secret().await;
        if secret.is_none() {
            return Err(Error::forbidden("Only the owner hands a space on"));
        }
        let state = self
            .append_governance(space, action, Some(account), None, vec![], 0, secret)
            .await?;
        session.drop_owner_secret().await;
        let subscription = self.require_subscription(space).await?;
        let head = <Self::Kind as ReplayKind>::head(&state);
        self.keep_keys(subscription, head, &session, true).await
    }

    /// Replaces a private space's keys, without `removed`. Returns the accounts whose keys could not be sealed now; they
    /// need a new invitation.
    ///
    /// # Errors
    ///
    /// Fails when this account does not manage the members, or the space keeps changing meanwhile.
    async fn rekey_private(
        &self,
        space: &SpaceAddress,
        removed: Option<&PeerAddress>,
    ) -> Result<Vec<PeerAddress>> {
        let session = self.private_session(space).await?;
        let mut attempt = 1;
        loop {
            // the position is read before the state, so that whatever arrives between the two counts as unseen
            self.private_state(space).await?;
            let seen = session.position().await;
            let state = self.private_state(space).await?;
            let held = session.current().await;
            let next = SpaceSecrets {
                epoch: held.epoch + 1,
                member: space_crypto::generate_secret().into(),
                admin: Some(space_crypto::generate_secret().into()),
            };
            let mut missed = Vec::new();
            let slots = self
                .slots_of(
                    space,
                    session.nonce(),
                    &state,
                    (&held, &next),
                    removed,
                    &mut missed,
                )
                .await?;
            let epoch_keys = space_crypto::epoch_keys_of(space.kind(), session.nonce(), &next)
                .ok_or_else(|| Error::crypto("a rekey needs the administrator secret"))?;
            let mut record = RecordOf::<Self>::of(self.rekey_entry(space, &state, epoch_keys)?);
            let standing = self.owner().get_own_standing().await;
            let pass = self.pass_beside(space, standing.as_ref()).await?;
            record.attach(standing, pass, None);
            let chain = Self::keeps_history(&state);
            match session.rekey(next, &slots, &record, chain, seen).await {
                Err(e) if e.is(StandardError::Conflict) && attempt < REKEY_ATTEMPTS => {
                    attempt += 1;
                }
                Err(e) => return Err(e),
                Ok(()) => {
                    let state = self.private_state(space).await?;
                    let head = <Self::Kind as ReplayKind>::head(&state);
                    let subscription = self.require_subscription(space).await?;
                    self.keep_keys(subscription, head, &session, false).await?;
                    return Ok(missed);
                }
            }
        }
    }

    /// Replaces the keys of every private space this account manages whose epoch is older than two weeks.
    ///
    /// # Errors
    ///
    /// Fails when the followed spaces cannot be read; a space that cannot be rekeyed now is left for the next time.
    async fn rekey_old_spaces(&self) -> Result<()> {
        let me = self.own_address()?;
        for subscription in self.list_subscriptions().await? {
            let space = subscription.space();
            if !space.is_private() {
                continue;
            }
            let Ok(state) = self.private_state(space).await else {
                continue;
            };
            let Ok(session) = self.private_session(space).await else {
                continue;
            };
            let old = now_ms() - state.membership().rekeyed > EPOCH_LIFETIME;
            let keyless =
                session.owner_secret().await.is_some() && session.current().await.admin.is_none();
            if space_roles::has(&state, &me, SpacePermission::Members) && (old || keyless) {
                let _ = self.rekey_private(space, None).await;
            }
        }
        Ok(())
    }
}

impl<T: Space> SpaceMethods for T {}
