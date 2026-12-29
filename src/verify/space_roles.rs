//! Role rules shared by boards and chats. Every check returns the refusal, or `None`.

use crate::objects::{PeerAddress, SpaceInvitation, SpaceMembership, SpacePermission, SpaceRole};
use crate::protocol::constant;
use std::collections::BTreeSet;

/// A refusal message, or `None` when allowed.
pub type Refusal = Option<String>;

pub(crate) fn no(message: &str) -> Refusal {
    Some(message.to_owned())
}

/// What the role rules read of a board or chat state.
pub trait SpaceState {
    /// Who holds which role.
    fn membership(&self) -> &SpaceMembership;
    /// Whether the space is private.
    fn is_private(&self) -> bool;
    /// Whether the space was deleted.
    fn is_deleted(&self) -> bool;
    /// The time the state is judged at.
    fn now(&self) -> i64;

    /// An account's role now.
    fn role_of(&self, account: Option<&PeerAddress>) -> SpaceRole {
        self.membership().role_of(account, self.now())
    }
    /// An administrator's permissions.
    fn admin_permissions(&self, account: &PeerAddress) -> BTreeSet<SpacePermission> {
        self.membership()
            .admins
            .get(account)
            .cloned()
            .unwrap_or_default()
    }
    /// An open invitation.
    fn invitation_of(&self, account: &PeerAddress) -> Option<&SpaceInvitation> {
        self.membership().invited.get(account)
    }
    /// Who banned an account, if a ban holds now.
    fn banned_by(&self, account: &PeerAddress) -> Option<&PeerAddress> {
        self.membership().banned_by(account, self.now())
    }
    /// Who muted an account, if a mute holds now.
    fn muted_by(&self, account: &PeerAddress) -> Option<&PeerAddress> {
        self.membership().muted_by(account, self.now())
    }
}

const PRIVATE_MEMBER: [SpacePermission; 2] = [SpacePermission::Moderate, SpacePermission::Pin];
const BOT_MEMBER: &str = "A bot takes part only as an administrator";

/// Whether a bot may read a space, which it does only as one of its administrators, or to accept its invitation as one.
pub fn may_bot_read(state: &dyn SpaceState, bot: &PeerAddress) -> bool {
    state.role_of(Some(bot)) == SpaceRole::Admin
        || state
            .invitation_of(bot)
            .is_some_and(SpaceInvitation::is_admin)
}

/// Whether an account holds a permission.
pub fn has(state: &dyn SpaceState, account: &PeerAddress, permission: SpacePermission) -> bool {
    match state.role_of(Some(account)) {
        SpaceRole::Owner => true,
        SpaceRole::Admin => {
            state.admin_permissions(account).contains(&permission)
                || (state.is_private() && PRIVATE_MEMBER.contains(&permission))
        }
        SpaceRole::Member => state.is_private() && PRIVATE_MEMBER.contains(&permission),
        _ => false,
    }
}

/// Whether one role outranks another.
#[must_use]
pub fn outranks(actor: SpaceRole, target: SpaceRole) -> bool {
    match actor {
        SpaceRole::Owner => target != SpaceRole::Owner,
        SpaceRole::Admin => matches!(
            target,
            SpaceRole::Member | SpaceRole::Visitor | SpaceRole::Banned
        ),
        _ => false,
    }
}

/// Whether an actor moderates an author's content.
pub fn can_moderate(
    state: &dyn SpaceState,
    actor: Option<&PeerAddress>,
    author: Option<&PeerAddress>,
) -> bool {
    let (Some(actor), Some(author)) = (actor, author) else {
        return false;
    };
    if actor == author {
        return true;
    }
    let (a, t) = (state.role_of(Some(actor)), state.role_of(Some(author)));
    outranks(a, t)
        || (state.is_private()
            && a == SpaceRole::Member
            && matches!(
                t,
                SpaceRole::Member | SpaceRole::Visitor | SpaceRole::Banned
            ))
}

/// Checks a `role` entry.
pub fn check_role(
    state: &dyn SpaceState,
    actor: &PeerAddress,
    target: Option<&PeerAddress>,
    role: Option<SpaceRole>,
    permissions: &[SpacePermission],
) -> Refusal {
    let Some(target) = target.filter(|_| {
        matches!(
            role,
            Some(SpaceRole::Admin | SpaceRole::Member | SpaceRole::Visitor)
        )
    }) else {
        return no(
            "A role entry names an account and the administrator, member or visitor role (the owner hands the space on with transfer)",
        );
    };
    if target == actor {
        return no("Nobody changes their own role");
    }
    if role == Some(SpaceRole::Member) && target.is_bot() {
        return no(BOT_MEMBER);
    }
    let actor_role = state.role_of(Some(actor));
    let target_role = state.role_of(Some(target));
    match target_role {
        SpaceRole::Owner => return no("Nobody changes the owner's role"),
        SpaceRole::Banned => return no("Unban the account first"),
        SpaceRole::Visitor => {
            return no(if role == Some(SpaceRole::Visitor) {
                "The account is not a member"
            } else {
                "Accounts become members by accepting an invitation, or by joining an open space"
            });
        }
        _ => {}
    }
    let leaders = role == Some(SpaceRole::Admin) || target_role == SpaceRole::Admin;
    if !leaders {
        return if has(state, actor, SpacePermission::Members) && outranks(actor_role, target_role) {
            None
        } else {
            no("Not allowed to change members")
        };
    }
    if role == Some(SpaceRole::Admin) && state.muted_by(target).is_some() {
        return no("Unmute the account first");
    }
    if actor_role == SpaceRole::Owner {
        return None;
    }
    if target_role == SpaceRole::Admin
        && let Some(r) = check_admin_target(state, actor, target)
    {
        return Some(r);
    }
    if role == Some(SpaceRole::Admin) {
        check_grant(state, actor, permissions.iter().copied())
    } else {
        None
    }
}

/// Checks that an actor may give permissions.
pub fn check_grant(
    state: &dyn SpaceState,
    actor: &PeerAddress,
    permissions: impl IntoIterator<Item = SpacePermission>,
) -> Refusal {
    let actor_role = state.role_of(Some(actor));
    if actor_role == SpaceRole::Owner {
        return None;
    }
    let own = state.admin_permissions(actor);
    if actor_role != SpaceRole::Admin || !own.contains(&SpacePermission::Promote) {
        return no(
            "Only the owner, or administrators it allowed to promote, give the administrator role",
        );
    }
    let given: Vec<SpacePermission> = permissions
        .into_iter()
        .filter(|p| *p != SpacePermission::Unknown)
        .collect();
    if given.contains(&SpacePermission::Promote) || !given.iter().all(|p| own.contains(p)) {
        no("Administrators grant at most their own permissions, and never PROMOTE")
    } else {
        None
    }
}

/// Checks that an actor may change an administrator.
pub fn check_admin_target(
    state: &dyn SpaceState,
    actor: &PeerAddress,
    target: &PeerAddress,
) -> Refusal {
    if state.role_of(Some(actor)) == SpaceRole::Owner {
        return None;
    }
    let own = state.admin_permissions(actor);
    if state.role_of(Some(actor)) != SpaceRole::Admin || !own.contains(&SpacePermission::Promote) {
        return no(
            "Only the owner, or administrators it allowed to promote, change administrators",
        );
    }
    let theirs = state.admin_permissions(target);
    if theirs.contains(&SpacePermission::Promote) {
        return no("Only the owner changes administrators who promote");
    }
    if theirs.is_subset(&own) {
        None
    } else {
        no("Administrators change only administrators whose permissions they all hold")
    }
}

/// Checks a `transfer` entry.
pub fn check_transfer(
    state: &dyn SpaceState,
    actor: &PeerAddress,
    target: Option<&PeerAddress>,
    transferable: bool,
) -> Refusal {
    if state.role_of(Some(actor)) != SpaceRole::Owner {
        return no("Only the owner hands the space on");
    }
    if !transferable {
        return no("A personal space's account stays its owner");
    }
    if target.is_some_and(PeerAddress::is_bot) {
        return no("Bots never own a space");
    }
    if target.is_some_and(|t| state.muted_by(t).is_some()) {
        return no("Unmute the account first");
    }
    match target.map(|t| state.role_of(Some(t))) {
        Some(SpaceRole::Member | SpaceRole::Admin) => None,
        _ => no("The space is handed to one of its members or administrators"),
    }
}

/// Checks `invite`, `ban`/`unban`/`mute`/`unmute`, `withdraw`, `decline` and `leave` entries by wire name.
pub fn check_membership(
    state: &dyn SpaceState,
    kind: &str,
    actor: &PeerAddress,
    target: Option<&PeerAddress>,
) -> Refusal {
    let actor_role = state.role_of(Some(actor));
    match kind {
        "invite" => check_invite(state, actor, target, None, &[]),
        "ban" | "unban" | "mute" | "unmute" => {
            check_restriction(state, kind, actor, target, 0, state.now())
        }
        "withdraw" => check_withdraw(state, actor, target),
        "decline" => {
            if state.invitation_of(actor).is_some() {
                None
            } else {
                no("Not invited")
            }
        }
        "leave" => match actor_role {
            SpaceRole::Member | SpaceRole::Admin => None,
            SpaceRole::Owner => no("The owner hands the space on before leaving"),
            _ => no("Not a member that can leave"),
        },
        _ => no(""),
    }
}

/// Checks a `withdraw` entry.
pub fn check_withdraw(
    state: &dyn SpaceState,
    actor: &PeerAddress,
    target: Option<&PeerAddress>,
) -> Refusal {
    let Some(invitation) = target
        .filter(|_| has(state, actor, SpacePermission::Members))
        .and_then(|t| state.invitation_of(t))
    else {
        return no("Not allowed to withdraw this invitation");
    };
    if !invitation.is_admin()
        || actor == &invitation.by
        || check_grant(state, actor, invitation.permissions.iter().copied()).is_none()
    {
        None
    } else {
        no(
            "Only the inviter, or whoever could give the same permissions, withdraws an invitation as administrator",
        )
    }
}

/// Checks an `invite` entry.
pub fn check_invite(
    state: &dyn SpaceState,
    actor: &PeerAddress,
    target: Option<&PeerAddress>,
    role: Option<SpaceRole>,
    permissions: &[SpacePermission],
) -> Refusal {
    let Some(target) = target else {
        return no("An invitation names an account");
    };
    if role.is_some_and(|r| r != SpaceRole::Member && r != SpaceRole::Admin) {
        return no("An invitation offers the member or the administrator role");
    }
    if role != Some(SpaceRole::Admin) && !permissions.is_empty() {
        return no("Only an invitation as administrator carries permissions");
    }
    let target_role = state.role_of(Some(target));
    if target.is_bot() && state.is_private() {
        return no("Bots never join private spaces");
    }
    if target.is_bot() && role != Some(SpaceRole::Admin) {
        return no(BOT_MEMBER);
    }
    if target_role == SpaceRole::Banned {
        return no("The account is banned; unban it first");
    }
    if !has(state, actor, SpacePermission::Members) || target_role != SpaceRole::Visitor {
        return no("Not allowed to invite this account");
    }
    // Every member replays this, so no inviter grows a private space past what any member's client handles
    let membership = state.membership();
    if state.is_private()
        && !membership.invited.contains_key(target)
        && membership.size() + membership.invited.len() >= constant::MAX_PRIVATE_MEMBERS
    {
        return no("The space holds as many members and invitations as the protocol allows");
    }
    if role == Some(SpaceRole::Admin) {
        if state.muted_by(target).is_some() {
            return no("Unmute the account first");
        }
        return check_grant(state, actor, permissions.iter().copied());
    }
    None
}

/// Checks that an invited account may accept its invitation.
pub fn check_acceptance(state: &dyn SpaceState, actor: &PeerAddress) -> Refusal {
    let invitation = state.invitation_of(actor).filter(|i| i.is_admin())?;
    if state.muted_by(actor).is_some() {
        return no("Muted accounts are not made administrators");
    }
    if check_grant(
        state,
        &invitation.by,
        invitation.permissions.iter().copied(),
    )
    .is_none()
    {
        None
    } else {
        no(
            "The invitation's administrator role can no longer be given by its inviter; ask for a new invitation",
        )
    }
}

/// Checks a `ban`, `unban`, `mute` or `unmute` entry.
pub fn check_restriction(
    state: &dyn SpaceState,
    kind: &str,
    actor: &PeerAddress,
    target: Option<&PeerAddress>,
    until: i64,
    time: i64,
) -> Refusal {
    let Some(target) = target.filter(|_| has(state, actor, SpacePermission::Ban)) else {
        return no("Not allowed to restrict this account");
    };
    if until < 0 || (until > 0 && until <= time) || (until > 0 && kind != "ban" && kind != "mute") {
        return no("A ban or mute ends after it is placed");
    }
    let actor_role = state.role_of(Some(actor));
    let target_role = state.role_of(Some(target));
    let placed = |by: Option<&PeerAddress>| actor_role == SpaceRole::Owner || by == Some(actor);
    match kind {
        "ban" => {
            if outranks(actor_role, target_role) && target_role != SpaceRole::Banned {
                None
            } else {
                no("Not allowed to ban this account")
            }
        }
        "unban" => {
            if target_role == SpaceRole::Banned && placed(state.banned_by(target)) {
                None
            } else {
                no("Administrators lift only the bans they placed")
            }
        }
        "mute" => {
            if matches!(
                target_role,
                SpaceRole::Admin | SpaceRole::Owner | SpaceRole::Banned
            ) || !outranks(actor_role, target_role)
            {
                return no("Not allowed to mute this account (administrators are demoted first)");
            }
            let muted_by = state.muted_by(target);
            if muted_by.is_none() || placed(muted_by) {
                None
            } else {
                no("Administrators change only the mutes they placed")
            }
        }
        "unmute" => {
            let muted_by = state.muted_by(target);
            if muted_by.is_some() && placed(muted_by) {
                None
            } else {
                no("Administrators lift only the mutes they placed")
            }
        }
        _ => no("Not a restriction"),
    }
}

/// Checks a `delete` entry.
pub fn check_delete(state: &dyn SpaceState, actor: &PeerAddress) -> Refusal {
    if state.role_of(Some(actor)) == SpaceRole::Owner {
        None
    } else {
        no("Only the owner deletes the space")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(name: &str) -> PeerAddress {
        PeerAddress::parse(&format!("{name}@coffee.com")).unwrap()
    }

    struct Space(SpaceMembership, bool);

    impl SpaceState for Space {
        fn membership(&self) -> &SpaceMembership {
            &self.0
        }
        fn is_private(&self) -> bool {
            self.1
        }
        fn is_deleted(&self) -> bool {
            false
        }
        fn now(&self) -> i64 {
            1_000_000
        }
    }

    #[test]
    fn a_private_space_stops_at_the_member_bound() {
        // every member replays this, so a private space never grows past the protocol bound whoever invites
        let mut full = SpaceMembership {
            owner: Some(peer("alice")),
            ..Default::default()
        };
        let bound = crate::protocol::constant::MAX_PRIVATE_MEMBERS;
        for i in 1..bound {
            full.members.insert(peer(&format!("member{i}")));
        }
        let visitor = peer("frank");
        assert!(
            check_invite(
                &Space(full.clone(), true),
                &peer("alice"),
                Some(&visitor),
                None,
                &[]
            )
            .is_some()
        );
        assert!(
            check_invite(
                &Space(full.clone(), false),
                &peer("alice"),
                Some(&visitor),
                None,
                &[]
            )
            .is_none()
        );
        full.members.remove(&peer("member1"));
        assert!(
            check_invite(
                &Space(full, true),
                &peer("alice"),
                Some(&visitor),
                None,
                &[]
            )
            .is_none()
        );
    }

    use SpacePermission as P;

    /// alice owns, bob promotes, carol moderates, dave and erin are members, bob banned grace.
    fn space(private: bool) -> Space {
        let mut m = SpaceMembership::owned(peer("alice"));
        let promoter = [P::Promote, P::Members, P::Ban, P::Moderate];
        m.admins.insert(peer("bob"), promoter.into());
        m.admins.insert(peer("carol"), [P::Moderate].into());
        m.members = [peer("dave"), peer("erin")].into();
        m.banned.insert(peer("grace"), by("bob"));
        Space(m, private)
    }

    fn by(name: &str) -> crate::objects::SpaceRestriction {
        crate::objects::SpaceRestriction {
            by: peer(name),
            since: 0,
            until: 0,
        }
    }

    #[test]
    fn members_of_private_spaces_moderate_each_other() {
        let (open, closed) = (space(false), space(true));
        let can = |s: &Space, a: &str, t: &str| can_moderate(s, Some(&peer(a)), Some(&peer(t)));
        assert!(has(&open, &peer("carol"), P::Moderate));
        assert!(!has(&open, &peer("carol"), P::Ban));
        assert!(!has(&open, &peer("dave"), P::Moderate));
        assert!(has(&closed, &peer("dave"), P::Moderate));
        assert!(!has(&closed, &peer("dave"), P::Promote));
        assert!(!has(&closed, &peer("grace"), P::Moderate));
        assert!(can(&open, "dave", "dave") && !can(&open, "dave", "erin"));
        assert!(can(&open, "carol", "dave") && can(&open, "alice", "bob"));
        assert!(!can(&open, "carol", "bob") && !can(&open, "carol", "alice"));
        assert!(can(&closed, "dave", "erin") && !can(&closed, "dave", "carol"));
        assert!(!can_moderate(&open, None, Some(&peer("dave"))));
    }

    #[test]
    fn roles_change_below_the_actor_only() {
        let mut s = space(false);
        let ok = |s: &Space, a: &str, t: &str, role, p: &[P]| {
            check_role(s, &peer(a), Some(&peer(t)), Some(role), p).is_none()
        };
        use SpaceRole::{Admin, Member, Owner, Visitor};
        assert!(!ok(&s, "bob", "bob", Member, &[]));
        assert!(!ok(&s, "bob", "alice", Member, &[]));
        assert!(!ok(&s, "alice", "dave", Owner, &[]));
        assert!(!ok(&s, "alice", "grace", Member, &[]));
        assert!(!ok(&s, "alice", "frank", Member, &[]));
        assert!(ok(&s, "alice", "dave", Admin, &[P::Promote]));
        assert!(ok(&s, "bob", "dave", Admin, &[P::Ban]));
        assert!(!ok(&s, "bob", "dave", Admin, &[P::Promote]));
        assert!(!ok(&s, "bob", "dave", Admin, &[P::Settings]));
        assert!(!ok(&s, "carol", "dave", Admin, &[P::Moderate]));
        assert!(!ok(&s, "dave", "erin", Visitor, &[]));
        // demoting an administrator needs every permission it holds, and never reaches one that promotes
        assert!(ok(&s, "bob", "carol", Member, &[]));
        assert!(!ok(&s, "carol", "bob", Member, &[]));
        assert!(ok(&s, "alice", "bob", Member, &[]));
        s.0.admins.insert(peer("carol"), [P::Settings].into());
        assert!(!ok(&s, "bob", "carol", Member, &[]));
        s.0.muted.insert(peer("dave"), by("alice"));
        assert!(!ok(&s, "alice", "dave", Admin, &[]));
    }

    #[test]
    fn a_bot_is_an_administrator_or_takes_no_part() {
        let mut s = space(false);
        let (alice, bot) = (peer("alice"), peer("helperbot"));
        assert!(!may_bot_read(&s, &bot));
        s.0 = s.0.apply(
            "invite",
            &alice,
            Some(&bot),
            Some(SpaceRole::Admin),
            &[],
            5,
            0,
            true,
        );
        assert!(may_bot_read(&s, &bot));
        s.0 = space(false).0;
        s.0.admins.insert(bot.clone(), [P::Pin].into());
        assert!(may_bot_read(&s, &bot));
        let role = |r| check_role(&s, &alice, Some(&bot), Some(r), &[]).is_none();
        assert!(!role(SpaceRole::Member) && role(SpaceRole::Admin) && role(SpaceRole::Visitor));
    }

    #[test]
    fn spaces_are_handed_to_unmuted_members() {
        let mut s = space(false);
        let ok = |s: &Space, a: &str, t: &str, transferable| {
            check_transfer(s, &peer(a), Some(&peer(t)), transferable).is_none()
        };
        assert!(ok(&s, "alice", "dave", true) && ok(&s, "alice", "bob", true));
        assert!(!ok(&s, "alice", "dave", false) && !ok(&s, "bob", "dave", true));
        for other in ["frank", "grace", "helperbot"] {
            assert!(!ok(&s, "alice", other, true), "{other}");
        }
        s.0.muted.insert(peer("dave"), by("alice"));
        assert!(!ok(&s, "alice", "dave", true));
        assert!(check_delete(&s, &peer("alice")).is_none());
        assert!(check_delete(&s, &peer("bob")).is_some());
        let leaves = |a: &str| check_membership(&s, "leave", &peer(a), None).is_none();
        assert!(leaves("dave") && leaves("carol") && !leaves("alice") && !leaves("frank"));
        assert!(check_membership(&s, "decline", &peer("frank"), None).is_some());
    }

    #[test]
    fn restrictions_are_lifted_by_who_placed_them() {
        let mut s = space(false);
        let now = s.now();
        let ok = |s: &Space, kind: &str, a: &str, t: &str, until| {
            check_restriction(s, kind, &peer(a), Some(&peer(t)), until, now).is_none()
        };
        assert!(ok(&s, "ban", "bob", "dave", 0) && ok(&s, "ban", "bob", "dave", now + 1));
        assert!(!ok(&s, "ban", "bob", "dave", now) && !ok(&s, "ban", "bob", "dave", -1));
        for (actor, target) in [
            ("carol", "dave"),
            ("bob", "carol"),
            ("bob", "alice"),
            ("bob", "grace"),
            ("dave", "erin"),
        ] {
            assert!(!ok(&s, "ban", actor, target, 0), "{actor} bans {target}");
        }
        assert!(!ok(&s, "unban", "bob", "grace", now + 1));
        assert!(ok(&s, "unban", "bob", "grace", 0) && ok(&s, "unban", "alice", "grace", 0));
        s.0.admins.insert(peer("carol"), [P::Ban].into());
        assert!(!ok(&s, "unban", "carol", "grace", 0));
        assert!(!ok(&s, "mute", "alice", "bob", 0) && ok(&s, "mute", "carol", "dave", 0));
        s.0.muted.insert(peer("dave"), by("bob"));
        assert!(!ok(&s, "mute", "carol", "dave", now + 10));
        assert!(!ok(&s, "unmute", "carol", "dave", 0) && ok(&s, "unmute", "bob", "dave", 0));
        assert!(!ok(&s, "kick", "alice", "dave", 0));
    }

    #[test]
    fn invitations_offer_what_the_inviter_may_give() {
        let mut s = space(false);
        let ok = |s: &Space, a: &str, t: &str, role, p: &[P]| {
            check_invite(s, &peer(a), Some(&peer(t)), Some(role), p).is_none()
        };
        use SpaceRole::{Admin, Member, Owner};
        assert!(ok(&s, "bob", "frank", Member, &[]));
        // a bot is only ever invited as an administrator, to public spaces
        let bot = "helperbot";
        assert!(ok(&s, "bob", bot, Admin, &[]) && ok(&s, "bob", bot, Admin, &[P::Moderate]));
        assert!(!ok(&s, "alice", bot, Member, &[]) && !ok(&s, "carol", bot, Admin, &[]));
        assert!(check_invite(&s, &peer("alice"), Some(&peer(bot)), None, &[]).is_some());
        assert!(!ok(&space(true), "alice", bot, Admin, &[]));
        assert!(!ok(&s, "carol", "frank", Member, &[]) && !ok(&s, "dave", "frank", Member, &[]));
        assert!(!ok(&s, "bob", "dave", Member, &[]) && !ok(&s, "bob", "grace", Member, &[]));
        assert!(!ok(&s, "alice", "frank", Owner, &[]));
        assert!(!ok(&s, "alice", "frank", Member, &[P::Ban]));
        assert!(!ok(&s, "bob", "frank", Admin, &[P::Promote]));
        assert!(ok(&s, "bob", "frank", Admin, &[P::Moderate]));
        // an invitation as administrator is worth what its inviter may still give
        let (bob, frank) = (peer("bob"), peer("frank"));
        s.0 = s.0.apply(
            "invite",
            &bob,
            Some(&frank),
            Some(Admin),
            &[P::Ban],
            5,
            0,
            true,
        );
        assert!(check_acceptance(&s, &peer("frank")).is_none());
        assert!(check_withdraw(&s, &peer("bob"), Some(&peer("frank"))).is_none());
        s.0.admins.insert(peer("carol"), [P::Members].into());
        assert!(check_withdraw(&s, &peer("carol"), Some(&peer("frank"))).is_some());
        s.0.admins.insert(peer("bob"), [P::Members].into());
        assert!(check_acceptance(&s, &peer("frank")).is_some());
    }

    #[test]
    fn a_standing_counts_from_when_it_was_given() {
        use SpaceRole::{Admin, Member, Visitor};
        let (alice, carol, erin) = (peer("alice"), peer("carol"), peer("erin"));
        let step = |m: &SpaceMembership, kind: &str, actor, target, role, time| {
            m.apply(kind, actor, target, role, &[], time, 0, true)
        };
        let mut m = step(
            &SpaceMembership::default(),
            "create",
            &alice,
            None,
            None,
            10,
        );
        m = step(&m, "invite", &alice, Some(&carol), Some(Admin), 20);
        m = step(&m, "invite", &alice, Some(&erin), Some(Member), 30);
        let since = |m: &SpaceMembership, who: &PeerAddress| m.since.get(who).copied();
        assert_eq!(since(&m, &alice), Some(10));
        assert_eq!(since(&m, &erin), Some(30));
        for (kind, actor, target) in [("withdraw", &alice, Some(&erin)), ("decline", &erin, None)] {
            assert_eq!(since(&step(&m, kind, actor, target, None, 60), &erin), None);
        }
        m = step(&m, "join", &carol, None, None, 40);
        m = step(&m, "join", &erin, None, None, 50);
        assert_eq!((since(&m, &carol), since(&m, &erin)), (Some(40), Some(50)));
        assert_eq!(
            since(&step(&m, "leave", &erin, None, None, 60), &erin),
            None
        );
        assert_eq!(
            since(&step(&m, "ban", &alice, Some(&erin), None, 60), &erin),
            None
        );
        let demoted = step(&m, "role", &alice, Some(&carol), Some(Visitor), 60);
        assert_eq!(since(&demoted, &carol), None);
        let handed = step(&m, "transfer", &alice, Some(&carol), None, 70);
        assert_eq!(
            (since(&handed, &carol), since(&handed, &alice)),
            (Some(70), Some(10))
        );
    }
}
