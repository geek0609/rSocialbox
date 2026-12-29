//! Board rules: who writes, comments, votes and moderates, and which log entries are valid.

use super::pictures::check_space_picture;
use super::space_roles::{self as roles, Refusal, SpaceState, no};
use crate::objects::{
    BoardContent, BoardEntry, BoardEntryType, BoardItem, BoardItemType, BoardItemView, BoardSort,
    BoardState, BoardType, PeerAddress, SpacePermission, SpacePosting, SpaceRole, TextFormat,
    markup,
};
use std::cmp::Ordering;

/// What a rule needs to know of the item an item or entry acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The account that wrote the item.
    pub author: PeerAddress,
    /// What the item is.
    pub kind: BoardItemType,
    /// Whether its author deleted it.
    pub deleted: bool,
}

/// Whether an account holds a permission on the board.
#[must_use]
pub fn has(state: &BoardState, account: &PeerAddress, permission: SpacePermission) -> bool {
    roles::has(state, account, permission)
}

/// Whether an account may write on the board at all.
#[must_use]
pub fn can_write(state: &BoardState, account: &PeerAddress) -> bool {
    let Some(settings) = &state.settings else {
        return false;
    };
    let role = state.role_of(Some(account));
    if role == SpaceRole::Banned || state.deleted {
        return false;
    }
    matches!(role, SpaceRole::Owner | SpaceRole::Admin)
        || settings.remote
        || account.domain() == state.board.domain()
}

/// Whether an account takes part in the board (comments, votes, posts on discussions).
#[must_use]
pub fn participates(state: &BoardState, account: &PeerAddress) -> bool {
    let role = state.role_of(Some(account));
    if account.is_bot() {
        return role == SpaceRole::Admin;
    }
    !state.is_private()
        || matches!(
            role,
            SpaceRole::Owner | SpaceRole::Admin | SpaceRole::Member
        )
}

/// Whether an account may post.
#[must_use]
pub fn can_post(state: &BoardState, account: &PeerAddress) -> bool {
    if !can_write(state, account) || state.muted_by(account).is_some() {
        return false;
    }
    let role = state.role_of(Some(account));
    match state.settings.as_ref().map(|s| s.posting) {
        Some(SpacePosting::Owners) => role == SpaceRole::Owner,
        Some(SpacePosting::Admins) => has(state, account, SpacePermission::Post),
        Some(SpacePosting::Members) => matches!(
            role,
            SpaceRole::Owner | SpaceRole::Admin | SpaceRole::Member
        ),
        Some(SpacePosting::Everyone) => participates(state, account),
        None => false,
    }
}

/// Whether an account may comment.
#[must_use]
pub fn can_comment(state: &BoardState, account: &PeerAddress) -> bool {
    can_write(state, account)
        && state.muted_by(account).is_none()
        && state.settings.as_ref().is_some_and(|s| s.comments)
        && participates(state, account)
}

/// Whether an account may vote.
#[must_use]
pub fn can_vote(state: &BoardState, account: &PeerAddress) -> bool {
    can_write(state, account)
        && state.muted_by(account).is_none()
        && state.settings.as_ref().is_some_and(|s| s.votes)
        && participates(state, account)
}

/// Whether an actor moderates an author's items.
#[must_use]
pub fn can_moderate(state: &BoardState, actor: &PeerAddress, author: Option<&PeerAddress>) -> bool {
    roles::can_moderate(state, Some(actor), author)
}

/// Checks a log entry against the state before it.
#[must_use]
pub fn check_entry(state: &BoardState, entry: &BoardEntry) -> Refusal {
    if let Some(r) = check_public(state, entry) {
        return Some(r);
    }
    if matches!(
        entry.kind,
        BoardEntryType::Create | BoardEntryType::Settings
    ) && let Some(r) = entry
        .settings
        .as_ref()
        .and_then(|s| check_space_picture(s.picture.as_ref(), entry.board.is_private()))
    {
        return Some(r);
    }
    let actor = &entry.actor;
    let target = entry.target.as_ref();
    if entry.kind == BoardEntryType::Create {
        if state.exists()
            || state.kind == BoardType::Personal
            || entry.seq != 0
            || !entry.settings.as_ref().is_some_and(|s| s.is_valid())
        {
            return no(
                "Only a new community or private board is created, at the start of its log, with valid settings",
            );
        }
        return if actor.is_bot() {
            no("Bots never own a board")
        } else {
            None
        };
    }
    if !state.exists() {
        return no("The board does not exist yet");
    }
    if state.deleted {
        return no("The board was deleted");
    }
    use BoardEntryType as T;
    match entry.kind {
        T::Settings => {
            if entry.settings.as_ref().is_some_and(|s| s.is_valid())
                && has(state, actor, SpacePermission::Settings)
            {
                None
            } else {
                no("Not allowed to change the settings")
            }
        }
        T::Role => roles::check_role(state, actor, target, entry.role, &entry.permissions),
        T::Transfer => {
            roles::check_transfer(state, actor, target, state.kind != BoardType::Personal)
        }
        T::Invite => roles::check_invite(state, actor, target, entry.role, &entry.permissions),
        T::Withdraw | T::Decline | T::Leave => {
            roles::check_membership(state, entry.kind.name(), actor, target)
        }
        T::Ban | T::Unban | T::Mute | T::Unmute => roles::check_restriction(
            state,
            entry.kind.name(),
            actor,
            target,
            entry.until,
            entry.time,
        ),
        T::Join => check_join(state, actor),
        T::Delete => {
            if state.kind == BoardType::Personal {
                no("A personal board lasts as long as its account")
            } else {
                roles::check_delete(state, actor)
            }
        }
        T::RemoveItem | T::RestoreItem | T::Lock | T::Unlock => {
            if entry.item_uuid.is_some()
                && has(state, actor, SpacePermission::Moderate)
                && can_moderate(state, actor, target)
            {
                None
            } else {
                no("Not allowed to moderate this item")
            }
        }
        T::Pin | T::Unpin => {
            if entry.item_uuid.is_some()
                && has(state, actor, SpacePermission::Pin)
                && can_moderate(state, actor, target)
            {
                None
            } else {
                no("Not allowed to pin this item")
            }
        }
        T::Rekey | T::Purge => {
            if state.kind == BoardType::Private && has(state, actor, SpacePermission::Members) {
                None
            } else {
                no(
                    "Only the owner and administrators who manage members rekey or purge a private board",
                )
            }
        }
        T::Create | T::Unknown => no("Unknown entry type"),
    }
}

fn check_join(state: &BoardState, actor: &PeerAddress) -> Refusal {
    let invitation = state.invitation(actor);
    if state.role_of(Some(actor)) != SpaceRole::Visitor
        || invitation.is_none()
        || state.deleted
        || (!invitation.unwrap().is_admin() && !can_write(state, actor))
    {
        return no(if state.is_private() {
            "A private board is joined by accepting an invitation"
        } else {
            "Not allowed to join"
        });
    }
    if actor.is_bot() && state.is_private() {
        return no("Bots never join private boards");
    }
    roles::check_acceptance(state, actor)
}

/// The extra rules of public boards, which have no members.
#[must_use]
pub fn check_public(state: &BoardState, entry: &BoardEntry) -> Refusal {
    const NO_MEMBERS: &str = "A public board has no members: everyone posts (a discussion) or its administrators do (a broadcast)";
    let members_posting = entry
        .settings
        .as_ref()
        .is_some_and(|s| s.posting == SpacePosting::Members);
    if entry.kind == BoardEntryType::Create {
        return if members_posting && state.kind != BoardType::Private {
            no(NO_MEMBERS)
        } else {
            None
        };
    }
    if !state.exists() || state.is_private() {
        return None;
    }
    let actor = &entry.actor;
    match entry.kind {
        BoardEntryType::Join if !state.invitation(actor).is_some_and(|i| i.is_admin()) => no(
            "Nobody joins a public board: follow it instead (administrators join by accepting their invitation)",
        ),
        BoardEntryType::Invite if entry.role != Some(SpaceRole::Admin) => {
            no("A public board has no members: invite administrators")
        }
        BoardEntryType::Role if entry.role == Some(SpaceRole::Member) => {
            no("A public board has no members")
        }
        BoardEntryType::Leave if state.role_of(Some(actor)) == SpaceRole::Visitor => {
            no("Only administrators leave a public board")
        }
        BoardEntryType::Settings if members_posting => no(NO_MEMBERS),
        _ => None,
    }
}

/// Whether an entry type acts on an item.
#[must_use]
pub fn acts_on_item(kind: BoardEntryType) -> bool {
    use BoardEntryType as T;
    matches!(
        kind,
        T::RemoveItem | T::RestoreItem | T::Pin | T::Unpin | T::Lock | T::Unlock
    )
}

/// Checks that an entry acting on an item names it and its author.
#[must_use]
pub fn check_item_entry(entry: &BoardEntry, item: Option<&Target>) -> Refusal {
    if !acts_on_item(entry.kind) {
        return None;
    }
    let Some(item) = item else {
        return no("The entry acts on an item that does not exist");
    };
    if Some(&item.author) != entry.target.as_ref() {
        return no("The entry does not name the item's author");
    }
    let posts_only = matches!(
        entry.kind,
        BoardEntryType::Pin | BoardEntryType::Unpin | BoardEntryType::Lock | BoardEntryType::Unlock
    );
    if posts_only && item.kind != BoardItemType::Post {
        no("Only posts are pinned or locked")
    } else {
        None
    }
}

/// Checks an item against the board's state, the item it acts on and its file count.
#[must_use]
pub fn check_item(
    state: &BoardState,
    item: &BoardItem,
    target: Option<&Target>,
    media_count: usize,
) -> Refusal {
    let author = &item.author;
    let Some(settings) = &state.settings else {
        return no("The board does not exist yet");
    };
    if media_count > 0 && !settings.media {
        return no("The board does not take files");
    }
    match item.kind {
        BoardItemType::Post => {
            if can_post(state, author) {
                None
            } else {
                no("Not allowed to post on this board")
            }
        }
        BoardItemType::Comment => {
            if !settings.comments {
                no("The board does not take comments")
            } else if target.is_none_or(|t| t.deleted)
                || [item.parent_uuid, item.root_uuid]
                    .iter()
                    .flatten()
                    .any(|i| state.is_removed(i))
            {
                no("The answered item does not exist")
            } else if item.root_uuid.is_some_and(|r| state.is_locked(&r)) {
                no("The post is locked")
            } else if can_comment(state, author) {
                None
            } else {
                no("Not allowed to comment on this board")
            }
        }
        BoardItemType::Edit | BoardItemType::Delete => {
            if target.is_none_or(|t| t.deleted || &t.author != author || !can_write(state, author))
            {
                no("Only authors edit or delete their own items")
            } else if item.kind == BoardItemType::Edit && state.muted_by(author).is_some() {
                no("Muted on this board")
            } else {
                None
            }
        }
        BoardItemType::Unknown => no("Unknown item type"),
    }
}

/// The "hot" rank of an item.
#[must_use]
pub fn hot(view: &BoardItemView) -> f64 {
    let order = (view.score.unsigned_abs().max(1) as f64).log10();
    (view.score.signum() as f64) * order + view.item.time as f64 / 1000.0 / 45_000.0
}

/// Orders items for a sort.
pub fn order(sort: BoardSort) -> impl Fn(&BoardItemView, &BoardItemView) -> Ordering {
    move |a, b| {
        let newest = b.item.time.cmp(&a.item.time);
        match sort {
            BoardSort::Top => b.score.cmp(&a.score).then(newest),
            // pinned first, then hottest
            BoardSort::Hot => b.pinned.cmp(&a.pinned).then(hot(b).total_cmp(&hot(a))),
            BoardSort::New => newest,
        }
    }
}

/// How many more milliseconds a newcomer of a public board waits before posting content with links or items.
///
/// It is 0 when the board sets no wait, the content has neither, or the author owns or administers the board.
/// `first_item` is when the author first posted (none if never).
#[must_use]
pub fn newcomer_wait(
    state: &BoardState,
    author: &PeerAddress,
    content: Option<&BoardContent>,
    first_item: Option<i64>,
    now: i64,
) -> i64 {
    let wait = state
        .settings
        .as_ref()
        .map_or(0, |s| s.newcomer_wait as i64 * 1000);
    let role = state.role_of(Some(author));
    let Some(content) = content else { return 0 };
    if wait == 0 || state.is_private() || matches!(role, SpaceRole::Owner | SpaceRole::Admin) {
        return 0;
    }
    if content.items.is_empty()
        && !markup::has_url(content.text.as_deref(), TextFormat::Rich)
        && !markup::has_url(content.title.as_deref(), TextFormat::None)
    {
        return 0;
    }
    first_item.map_or(wait, |f| (f + wait - now).max(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::{BoardSettings, BoardType, SpaceAddress};

    #[test]
    fn newcomer_wait_holds_back_links_only() {
        let owner = PeerAddress::parse("alice@coffee.com").unwrap();
        let visitor = PeerAddress::parse("vic@coffee.com").unwrap();
        let mut state = BoardState::empty(
            &SpaceAddress::parse("!technology@coffee.com").unwrap(),
            BoardType::Community,
        );
        state.settings = Some(BoardSettings {
            newcomer_wait: 60,
            ..BoardSettings::community("Technology", None)
        });
        state.membership.owner = Some(owner.clone());
        let text = |t: &str| BoardContent {
            text: Some(t.into()),
            ..Default::default()
        };
        let link = text("see https://example.com");
        let now = 1_000_000;
        assert_eq!(
            newcomer_wait(&state, &visitor, Some(&text("hello")), None, now),
            0
        );
        assert_eq!(
            newcomer_wait(&state, &visitor, Some(&link), None, now),
            60_000
        );
        let link = BoardContent {
            text: Some("<a href=\"https://example.com\">x</a>".into()),
            ..Default::default()
        };
        assert_eq!(
            newcomer_wait(&state, &visitor, Some(&link), None, now),
            60_000
        );
        assert_eq!(
            newcomer_wait(&state, &visitor, Some(&link), Some(now - 60_000), now),
            0
        );
        assert_eq!(newcomer_wait(&state, &owner, Some(&link), None, now), 0);
    }
}
