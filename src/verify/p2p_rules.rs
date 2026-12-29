//! Who may join, steer and send media in a space's call. Every check returns the refusal, or `None`.

use super::space_roles::{self as roles, Refusal, SpaceState, no};
use crate::objects::{
    P2pCallSettings, P2pControl, P2pMediaType, P2pPayload, P2pPolicy, PeerAddress, SpacePermission,
    SpaceRole,
};

/// Checks a join: `member` and `may_post` as the scope judges them, `starts` when the join starts the call.
pub fn check_join(
    state: &dyn SpaceState,
    account: Option<&PeerAddress>,
    member: bool,
    may_post: bool,
    starts: bool,
    payload: &P2pPayload,
) -> Refusal {
    let Some(account) = account.filter(|a| !a.is_host() && member && state.banned_by(a).is_none())
    else {
        return no("Only members of the scope join its call");
    };
    if state.is_deleted() {
        return no("The scope was deleted");
    }
    if starts && payload.settings.is_none() {
        return no("A join that starts a call carries its settings");
    }
    if !starts && payload.settings.is_some() {
        return no("Only the join that starts a call carries settings");
    }
    if starts && !may_post {
        return no("Only members who may post start a call");
    }
    if state.muted_by(account).is_some() && payload.capacity.as_ref().is_some_and(|c| c.send) {
        return no("A muted account joins only as a listener");
    }
    None
}

/// Checks a change of a call's settings.
pub fn check_settings(state: &dyn SpaceState, actor: Option<&PeerAddress>) -> Refusal {
    if actor.is_some_and(|a| roles::has(state, a, SpacePermission::Settings)) {
        None
    } else {
        no("Changing a call's settings needs the settings permission")
    }
}

/// Checks a moderator's control of another participant.
pub fn check_control(
    state: &dyn SpaceState,
    actor: Option<&PeerAddress>,
    control: &P2pControl,
) -> Refusal {
    let Some(actor) =
        actor.filter(|a| control.is_well_formed() && control.target.as_ref() != Some(*a))
    else {
        return no("A control acts on another participant");
    };
    if !roles::has(state, actor, SpacePermission::Moderate)
        || !roles::can_moderate(state, Some(actor), control.target.as_ref())
    {
        return no("Moderating a call needs the moderate permission over its target");
    }
    None
}

/// Whether an account may send a kind of media under the call's settings.
pub fn may_send(
    state: &dyn SpaceState,
    settings: Option<&P2pCallSettings>,
    account: Option<&PeerAddress>,
    media: P2pMediaType,
) -> bool {
    let (Some(settings), Some(account)) = (settings, account) else {
        return false;
    };
    if state.muted_by(account).is_some() {
        return false;
    }
    let policy = match media {
        P2pMediaType::Audio => settings.speak,
        P2pMediaType::Video => settings.video,
        P2pMediaType::Screen => settings.screen,
        P2pMediaType::Data => Some(P2pPolicy::Everyone),
        _ => None,
    };
    match policy {
        Some(P2pPolicy::Everyone) => true,
        Some(P2pPolicy::Admins) => matches!(
            state.role_of(Some(account)),
            SpaceRole::Owner | SpaceRole::Admin
        ),
        _ => false,
    }
}

/// Every kind of live media an account may send. Settings nobody could read forbid nothing, but a mute still does.
pub fn sendable(
    state: &dyn SpaceState,
    settings: Option<&P2pCallSettings>,
    account: &PeerAddress,
) -> Vec<P2pMediaType> {
    let open = P2pCallSettings {
        title: None,
        video: Some(P2pPolicy::Everyone),
        screen: Some(P2pPolicy::Everyone),
        speak: Some(P2pPolicy::Everyone),
    };
    let settings = settings.unwrap_or(&open);
    [
        P2pMediaType::Audio,
        P2pMediaType::Video,
        P2pMediaType::Screen,
    ]
    .into_iter()
    .filter(|m| may_send(state, Some(settings), Some(account), *m))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::{P2pCapacity, P2pControlType, SpaceMembership, SpaceRestriction};

    fn peer(name: &str) -> PeerAddress {
        PeerAddress::parse(&format!("{name}@coffee.com")).unwrap()
    }

    struct Space(SpaceMembership);

    impl SpaceState for Space {
        fn membership(&self) -> &SpaceMembership {
            &self.0
        }
        fn is_private(&self) -> bool {
            false
        }
        fn is_deleted(&self) -> bool {
            false
        }
        fn now(&self) -> i64 {
            1_000_000
        }
    }

    /// alice owns, carol moderates, sam changes settings, dave and mia are members (mia muted), grace is banned.
    fn space() -> Space {
        let mut m = SpaceMembership {
            owner: Some(peer("alice")),
            ..Default::default()
        };
        m.admins
            .insert(peer("carol"), [SpacePermission::Moderate].into());
        m.admins
            .insert(peer("sam"), [SpacePermission::Settings].into());
        m.members.extend([peer("dave"), peer("mia"), peer("grace")]);
        m.banned.insert(
            peer("grace"),
            SpaceRestriction {
                by: peer("alice"),
                since: 0,
                until: 0,
            },
        );
        m.muted.insert(
            peer("mia"),
            SpaceRestriction {
                by: peer("carol"),
                since: 0,
                until: 0,
            },
        );
        Space(m)
    }

    fn settings() -> P2pCallSettings {
        P2pCallSettings {
            title: Some("Standup".into()),
            video: Some(P2pPolicy::Everyone),
            screen: Some(P2pPolicy::Admins),
            speak: Some(P2pPolicy::Everyone),
        }
    }

    fn join(settings: Option<P2pCallSettings>, send: bool) -> P2pPayload {
        P2pPayload {
            media: vec![P2pMediaType::Audio],
            settings,
            capacity: Some(P2pCapacity {
                send,
                direct_slots: 4,
                forward_slots: 4,
            }),
            ..Default::default()
        }
    }

    fn control(kind: P2pControlType, target: &str, volume: i32) -> P2pControl {
        P2pControl {
            kind: Some(kind),
            target: Some(peer(target)),
            target_key: None,
            volume,
        }
    }

    #[test]
    fn starting_needs_settings_and_posting() {
        let (s, dave) = (space(), peer("dave"));
        assert!(
            check_join(
                &s,
                Some(&dave),
                true,
                true,
                true,
                &join(Some(settings()), true)
            )
            .is_none()
        );
        assert!(
            check_join(&s, Some(&dave), true, true, true, &join(None, true)).is_some(),
            "a start carries settings"
        );
        assert!(
            check_join(
                &s,
                Some(&dave),
                true,
                false,
                true,
                &join(Some(settings()), true)
            )
            .is_some(),
            "only posters start"
        );
        assert!(
            check_join(
                &s,
                Some(&dave),
                true,
                true,
                false,
                &join(Some(settings()), true)
            )
            .is_some(),
            "a plain join carries no settings"
        );
    }

    #[test]
    fn outsiders_banned_and_muted_accounts_are_limited() {
        let s = space();
        assert!(
            check_join(
                &s,
                Some(&peer("dave")),
                false,
                true,
                false,
                &join(None, false)
            )
            .is_some(),
            "non-members never join"
        );
        assert!(
            check_join(
                &s,
                Some(&peer("grace")),
                true,
                true,
                false,
                &join(None, false)
            )
            .is_some(),
            "banned accounts never join"
        );
        assert!(
            check_join(&s, Some(&peer("mia")), true, true, false, &join(None, true)).is_some(),
            "a muted account does not send"
        );
        assert!(
            check_join(
                &s,
                Some(&peer("mia")),
                true,
                true,
                false,
                &join(None, false)
            )
            .is_none(),
            "a muted account listens"
        );
    }

    #[test]
    fn settings_need_the_permission() {
        let s = space();
        assert!(check_settings(&s, Some(&peer("alice"))).is_none());
        assert!(check_settings(&s, Some(&peer("sam"))).is_none());
        assert!(check_settings(&s, Some(&peer("carol"))).is_some());
        assert!(check_settings(&s, Some(&peer("dave"))).is_some());
    }

    #[test]
    fn controls_need_moderate_and_rank() {
        let s = space();
        let check = |actor: &str, c: P2pControl| check_control(&s, Some(&peer(actor)), &c);
        assert!(check("carol", control(P2pControlType::Mute, "dave", 0)).is_none());
        assert!(check("alice", control(P2pControlType::Remove, "carol", 0)).is_none());
        assert!(
            check("carol", control(P2pControlType::Mute, "sam", 0)).is_some(),
            "administrators never act on administrators"
        );
        assert!(
            check("carol", control(P2pControlType::Mute, "alice", 0)).is_some(),
            "nobody acts on the owner"
        );
        assert!(
            check("dave", control(P2pControlType::Mute, "mia", 0)).is_some(),
            "members do not moderate a public scope"
        );
        assert!(
            check("sam", control(P2pControlType::Mute, "dave", 0)).is_some(),
            "settings is not moderate"
        );
        assert!(
            check("carol", control(P2pControlType::Volume, "dave", 201)).is_some(),
            "volume is bounded"
        );
        assert!(
            check("carol", control(P2pControlType::Mute, "carol", 0)).is_some(),
            "a control acts on another"
        );
    }

    #[test]
    fn policies_decide_who_sends() {
        let (s, st) = (space(), settings());
        assert!(may_send(
            &s,
            Some(&st),
            Some(&peer("dave")),
            P2pMediaType::Audio
        ));
        assert!(!may_send(
            &s,
            Some(&st),
            Some(&peer("dave")),
            P2pMediaType::Screen
        ));
        assert!(may_send(
            &s,
            Some(&st),
            Some(&peer("carol")),
            P2pMediaType::Screen
        ));
        assert!(!may_send(
            &s,
            Some(&st),
            Some(&peer("mia")),
            P2pMediaType::Audio
        ));
        let off = P2pCallSettings {
            title: None,
            video: Some(P2pPolicy::Off),
            screen: Some(P2pPolicy::Off),
            speak: Some(P2pPolicy::Off),
        };
        assert!(!may_send(
            &s,
            Some(&off),
            Some(&peer("alice")),
            P2pMediaType::Video
        ));
    }
}
