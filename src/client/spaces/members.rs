//! Letting members into private spaces, and handing them the keys.

use super::InvitationStatus;
use super::authors::was_session;
use super::follow::Following;
use super::kind::{Governance, PrivateInvite, RecordOf, Space, SpaceSubscription, StateOf};
use super::private::PrivateSpaces;
use super::session::PrivateSpaceSession;
use crate::client::SocialboxClient;
use crate::client::inbox::{MailDraft, OpenedMessage, SendResult};
use crate::crypto::KexKeyPair;
use crate::crypto::spaces as space_crypto;
use crate::encoding::{Encoding, encode_typed};
use crate::error::{Error, Result, StandardError};
use crate::objects::{
    DeliveryResult, DeliveryStatus, Generation, PeerAddress, SharedPass, SpaceAddress,
    SpaceKeySlot, SpaceMembership, SpacePermission, SpaceRole, SpaceSecrets, Standing,
};
use crate::protocol::constant;
use crate::verify::{ReplayKind, SpaceState, space_roles};
use std::collections::BTreeMap;

const MIN_SLOTS: usize = 16;

/// Inviting, joining and handing out keys.
pub(crate) trait Members: Space {
    /// Checks that an address still belongs to the account the space names, which a later holder of the address is not.
    async fn require_current_holder(
        &self,
        space: &SpaceAddress,
        state: &StateOf<Self>,
        account: &PeerAddress,
    ) -> Result<()> {
        let pass = self.pass_to(space, account).await;
        self.owner().contacts().lend(account, pass.as_ref());
        let Some(since) = state.membership().since.get(account) else {
            return Ok(());
        };
        let resolved = self.owner().contacts().resolve(account).await;
        let genesis = resolved
            .map_err(|e| {
                Error::forbidden(format!(
                    "Could not check that {account} is the account the space names: {e}"
                ))
            })?
            .genesis_time();
        if genesis > since + constant::MAX_CLOCK_SKEW_MS {
            return Err(Error::forbidden(format!(
                "{account} belongs to another account than the one the space names"
            )));
        }
        Ok(())
    }

    async fn newest_generation(&self, account: &PeerAddress) -> Result<Generation> {
        let state = if *account == self.own_address()? {
            self.owner().resolve_own_state().await?
        } else {
            self.owner().contacts().resolve(account).await?
        };
        state
            .current_generation()
            .cloned()
            .ok_or_else(|| Error::crypto(format!("{account} has no encryption key")))
    }

    /// Sends an account the keys of a private space's newest epoch.
    async fn send_secrets(
        &self,
        space: &SpaceAddress,
        account: &PeerAddress,
        state: &StateOf<Self>,
    ) -> Result<SendResult> {
        self.require_current_holder(space, state, account).await?;
        let pass = self.pass_to(space, account).await;
        let session = self.private_session(space).await?;
        let role = state.role_of(Some(account));
        let invitation = state
            .invitation_of(account)
            .filter(|i| i.is_admin() && role == SpaceRole::Visitor);
        let mut held = session.current().await;
        if !manages_members(state, account) {
            held.admin = None;
        }
        let server = session.client().await?.server();
        let invite = PrivateInvite {
            space: space.clone(),
            nonce: session.nonce().to_vec().into(),
            secrets: vec![held],
            host_keys: server.map(|s| s.info.keys).unwrap_or_default(),
            log_head: <Self::Kind as ReplayKind>::head(state),
            role: match role {
                _ if invitation.is_some() => SpaceRole::Admin,
                SpaceRole::Visitor => SpaceRole::Member,
                role => role,
            },
            permissions: invitation
                .map(|i| i.permissions.iter().copied().collect())
                .unwrap_or_default(),
        };
        let mut draft = MailDraft::of(
            Self::INVITE,
            vec![account.clone()],
            self.invite_content(invite)?,
        );
        draft.subject = <Self::Kind as ReplayKind>::title(state).map(str::to_owned);
        draft.thread_uuid = Some(space.alert_thread());
        draft.passes = pass
            .map(|pass| SharedPass {
                account: account.clone(),
                pass,
            })
            .into_iter()
            .collect();
        self.owner().inbox().send(&draft).await
    }

    /// Joins a private space an invitation gave the keys of.
    async fn join_private(&self, message: &OpenedMessage, invite: &PrivateInvite) -> Result<()> {
        let from = &message.message.from;
        let space = &invite.space;
        self.owner().contacts().remember(from).await?;
        let unauthorized = |account: &PeerAddress| {
            Error::forbidden(format!(
                "{account} sent keys for the space without the right to invite"
            ))
        };
        let invites = |state: &StateOf<Self>, account: &PeerAddress| {
            space_roles::has(state, account, SpacePermission::Members)
        };
        let existing = self.subscription(space).await?;
        if let Some(existing) = existing.filter(|s| s.nonce().is_some()) {
            // already followed: only keys the log names are taken, from someone who may invite
            let session = self.private_session(space).await?;
            for secret in &invite.secrets {
                self.take_secrets(space, &session, secret).await?;
            }
            let head = existing.log_head().cloned();
            self.keep_keys(existing, head, &session, false).await?;
            let state = self.private_state(space).await?;
            if !invites(&state, from) {
                return Err(unauthorized(from));
            }
            return self.require_invited(space, &state, false).await;
        }
        let mut secrets: BTreeMap<i64, SpaceSecrets> = invite
            .secrets
            .iter()
            .map(|s| (s.epoch, s.clone()))
            .collect();
        let mut contributors = vec![from.clone()];
        for entry in self.owner().inbox().list_entries().await {
            if entry
                .summary
                .as_ref()
                .is_none_or(|s| s.kind != Self::INVITE)
                || !entry.verification.is_verified()
            {
                continue;
            }
            let Ok(opened) = self.owner().inbox().open(&entry).await else {
                continue;
            };
            let other = self
                .read_private_invite(&opened)
                .filter(|o| o.space == *space && o.nonce == invite.nonce);
            for secret in other.into_iter().flat_map(|o| o.secrets) {
                if let std::collections::btree_map::Entry::Vacant(slot) =
                    secrets.entry(secret.epoch)
                {
                    slot.insert(SpaceSecrets {
                        admin: None,
                        ..secret
                    });
                    contributors.push(opened.message.from.clone());
                }
            }
        }
        let subscription = |secrets: Vec<SpaceSecrets>| {
            Self::joined_with(space, &invite.nonce, invite.log_head.clone(), secrets)
        };
        let first = subscription(secrets.into_values().collect());
        self.put_subscription(&first?, false).await?;
        let mut state = self.private_state(space).await?;
        if let Some(account) = contributors.iter().find(|c| !invites(&state, c)) {
            self.forget(space).await?;
            return Err(unauthorized(account));
        }
        let session = self.private_session(space).await?;
        let mut dropped = false;
        for held in session.secrets().await {
            let named = state
                .membership()
                .epochs
                .get(&held.epoch)
                .map(Vec::as_slice);
            if space_crypto::matches(space.kind(), session.nonce(), &held, named) {
                continue;
            }
            if invite.secrets.iter().any(|s| s.epoch == held.epoch) {
                self.forget(space).await?;
                return Err(Error::forbidden(
                    "The invitation's keys are not the ones the space's log names",
                ));
            }
            session.remove_secrets(held.epoch).await;
            dropped = true;
        }
        if dropped {
            // written as is: a merge would bring back the secrets just dropped
            let kept = encode_typed(Encoding::Msgpack, &subscription(session.secrets().await)?)?;
            self.owner()
                .sync()
                .put(Self::FOLLOWED, &space.to_string(), kept)
                .await?;
            state = self.private_state(space).await?;
        }
        self.require_invited(space, &state, true).await
    }

    async fn require_invited(
        &self,
        space: &SpaceAddress,
        state: &StateOf<Self>,
        forget: bool,
    ) -> Result<()> {
        let me = self.own_address()?;
        if state.role_of(Some(&me)) != SpaceRole::Visitor {
            return Ok(());
        }
        if state.invitation_of(&me).is_none() {
            if forget {
                self.forget(space).await?;
            }
            return Err(Error::forbidden(
                "The space's log holds no invitation for this account",
            ));
        }
        self.append_governance(space, Governance::Join, None, None, vec![], 0, None)
            .await
            .map(drop)
    }

    /// Takes secrets of an epoch if the space's log names their keys, and whether they are held then.
    async fn take_secrets(
        &self,
        space: &SpaceAddress,
        session: &PrivateSpaceSession<RecordOf<Self>>,
        next: &SpaceSecrets,
    ) -> Result<bool> {
        if next.member.is_empty() {
            return Ok(false);
        }
        let secrets = session.secrets().await;
        let held = secrets.into_iter().find(|s| s.epoch == next.epoch);
        if let Some(h) = &held
            && (h.member != next.member || h.admin.is_some() || next.admin.is_none())
        {
            return Ok(h.member == next.member && (next.admin.is_none() || h.admin == next.admin));
        }
        session.add_secrets(next.clone()).await;
        let matched = self.private_state(space).await.map(|state| {
            let named = state
                .membership()
                .epochs
                .get(&next.epoch)
                .map(Vec::as_slice);
            space_crypto::matches(space.kind(), session.nonce(), next, named)
        });
        if !matches!(matched, Ok(true)) {
            match held {
                Some(h) => session.add_secrets(h).await,
                None => session.remove_secrets(next.epoch).await,
            }
        }
        matched
    }

    async fn decline_private(&self, invite: &PrivateInvite) -> Result<()> {
        let space = &invite.space;
        let followed = self.subscription(space).await?.is_some();
        if !followed {
            let (head, secrets) = (invite.log_head.clone(), invite.secrets.clone());
            let subscription = Self::joined_with(space, &invite.nonce, head, secrets)?;
            self.put_subscription(&subscription, false).await?;
        }
        let declined = self
            .append_governance(space, Governance::Decline, None, None, vec![], 0, None)
            .await;
        if !followed {
            self.forget(space).await?;
        }
        declined.map(drop)
    }

    async fn private_invitation_status(
        &self,
        invite: &PrivateInvite,
        answer: Option<&str>,
    ) -> Result<InvitationStatus> {
        let Some(subscription) = self.subscription(&invite.space).await? else {
            return Ok(if answer.is_some() {
                InvitationStatus::Accepted
            } else {
                InvitationStatus::Pending
            });
        };
        // keys of a newer epoch than any held let this account back into a space it follows
        let newer = |offered: &SpaceSecrets| {
            subscription
                .secrets()
                .iter()
                .all(|held| held.epoch < offered.epoch)
        };
        if answer.is_none() && invite.secrets.iter().any(newer) {
            return Ok(InvitationStatus::Pending);
        }
        let state = self.private_state(&invite.space).await?;
        Ok(InvitationStatus::of(&state, &self.own_address()?, answer))
    }

    async fn append_entry(
        &self,
        space: &SpaceAddress,
        action: Governance,
        account: &PeerAddress,
        role: Option<SpaceRole>,
        until: i64,
    ) -> Result<()> {
        if space.is_private() {
            self.append_governance(space, action, Some(account), role, vec![], until, None)
                .await
                .map(drop)
        } else {
            self.append_public(space, action, Some(account), role, vec![], until)
                .await
        }
    }

    /// The key slots of the next epoch, padded and shuffled so that they tell the origin neither how many members there
    /// are nor which slot is whose.
    async fn slots_of(
        &self,
        space: &SpaceAddress,
        nonce: &[u8],
        state: &StateOf<Self>,
        (held, next): (&SpaceSecrets, &SpaceSecrets),
        removed: Option<&PeerAddress>,
        missed: &mut Vec<PeerAddress>,
    ) -> Result<Vec<SpaceKeySlot>> {
        let me = self.own_address()?;
        let membership = state.membership();
        let mut accounts = holders(membership);
        for invited in membership.invited.keys() {
            if !accounts.contains(invited) {
                accounts.push(invited.clone());
            }
        }
        accounts.retain(|a| Some(a) != removed);
        let mut slots = Vec::new();
        for account in accounts {
            let generation = async {
                if account != me {
                    self.require_current_holder(space, state, &account).await?;
                }
                self.newest_generation(&account).await
            };
            let sealed = generation.await.and_then(|generation| {
                let mut secrets = next.clone();
                if !manages_members(state, &account) {
                    secrets.admin = None;
                }
                let number = generation.number;
                let tag = space_crypto::slot_tag(
                    space.kind(),
                    nonce,
                    next.epoch,
                    &held.member,
                    &account,
                    number,
                );
                space_crypto::seal_slot(space, tag, &account, &generation.encryption_key, &secrets)
            });
            match sealed {
                Ok(slot) => slots.push(slot),
                Err(_) => missed.push(account),
            }
        }
        let size = slots.len().max(MIN_SLOTS).next_power_of_two();
        let nobody = KexKeyPair::generate();
        while slots.len() < size {
            let secrets = SpaceSecrets {
                epoch: next.epoch,
                member: space_crypto::generate_secret().into(),
                admin: None,
            };
            let tag = crate::crypto::random_bytes(SpaceKeySlot::TAG_LENGTH);
            slots.push(space_crypto::seal_slot(
                space,
                tag,
                &me,
                nobody.public_key(),
                &secrets,
            )?);
        }
        // the tags are pseudorandom, so sorting by them says nothing about the order the members were in
        slots.sort_by(|a, b| a.tag.0.cmp(&b.tag.0));
        Ok(slots)
    }
}

impl<T: Space> Members for T {}

pub(super) async fn is_gone_member(
    client: &SocialboxClient,
    member: &PeerAddress,
    standings: &[Standing],
) -> Result<bool> {
    let contacts = client.contacts();
    if contacts.known_head(member).await?.is_some() {
        return contacts.is_deleted(member).await;
    }
    for standing in standings {
        let Some(session) = &standing.session_key else {
            continue;
        };
        let one = std::slice::from_ref(standing);
        if was_session(client, one, member, session, standing.issued).await? {
            return Ok(contacts.gone_before(member, Some(session)).await? == i64::MAX);
        }
    }
    Ok(false)
}

/// The accounts a role is given to, the owner first.
pub(super) fn holders(membership: &SpaceMembership) -> Vec<PeerAddress> {
    let mut holders: Vec<PeerAddress> = Vec::new();
    for account in membership
        .owner
        .iter()
        .chain(membership.admins.keys())
        .chain(&membership.members)
    {
        if !holders.contains(account) {
            holders.push(account.clone());
        }
    }
    holders
}

pub(super) fn manages_members(state: &dyn SpaceState, account: &PeerAddress) -> bool {
    space_roles::has(state, account, SpacePermission::Members)
        || (state.role_of(Some(account)) == SpaceRole::Visitor
            && state
                .invitation_of(account)
                .is_some_and(|i| i.is_admin() && i.permissions.contains(&SpacePermission::Members)))
}

pub(super) fn failure<'r>(
    sent: &'r SendResult,
    account: &PeerAddress,
) -> Option<&'r DeliveryResult> {
    sent.results
        .iter()
        .find(|r| r.recipient == *account && r.status == DeliveryStatus::Failed)
}

pub(super) fn require_delivered(sent: &SendResult, account: &PeerAddress) -> Result<()> {
    let Some(failed) = failure(sent, account) else {
        return Ok(());
    };
    let error = StandardError::from_code(failed.error);
    let reason = match error {
        StandardError::RecipientRejected => format!("{account} does not accept invitations"),
        StandardError::RateLimited => format!("Too many invitations to {account} today"),
        StandardError::PeerNotFound => format!("No account {account}"),
        _ => {
            let why = failed.message.as_ref();
            let why = why.map(|m| format!(": {m}")).unwrap_or_default();
            format!("The invitation could not be delivered to {account}{why}")
        }
    };
    Err(Error::protocol(error, reason))
}
