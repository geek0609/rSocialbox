//! Chat rules: who writes in a chat, which log entries and messages are valid.

use super::pictures::check_space_picture;
use super::space_roles::{self as roles, Refusal, SpaceState, no};
use crate::objects::{
    Alias, ChatCall, ChatContent, ChatEntry, ChatEntryType, ChatMessage, ChatMessageType,
    ChatRekeySeal, ChatState, MAX_REKEY_SEALS, PeerAddress, SpaceJoin, SpaceMembership,
    SpacePermission, SpacePosting, SpaceRole, TextFormat,
};
use std::collections::BTreeSet;

/// Refusal of an alias used by someone who may not speak for one.
pub const ALIAS_REFUSAL: &str = "Only bots and hosts speak for aliases";

/// What a rule needs to know of the message a message or entry acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The account that wrote the message.
    pub author: PeerAddress,
    /// What the message is.
    pub kind: ChatMessageType,
    /// Whether its author deleted it.
    pub deleted: bool,
}

/// Whether an account is a member; `joined` says it is on a public chat's roster. A bot is one only as an administrator.
#[must_use]
pub fn is_member(state: &ChatState, account: &PeerAddress, joined: bool) -> bool {
    match state.role_of(Some(account)) {
        role if account.is_bot() => role == SpaceRole::Admin,
        SpaceRole::Owner | SpaceRole::Admin | SpaceRole::Member => true,
        SpaceRole::Visitor => !state.is_private() && joined,
        SpaceRole::Banned => false,
    }
}

/// Whether an account may write.
#[must_use]
pub fn can_post(state: &ChatState, account: &PeerAddress, joined: bool) -> bool {
    post_refusal(state, Some(account), joined).is_none()
}

/// Why an account may not write.
#[must_use]
pub fn post_refusal(state: &ChatState, account: Option<&PeerAddress>, joined: bool) -> Refusal {
    let (Some(account), Some(settings)) = (account, &state.settings) else {
        return no("The chat does not exist");
    };
    if state.deleted {
        return no("The chat was deleted");
    }
    let role = state.role_of(Some(account));
    if role == SpaceRole::Banned {
        return no("Banned from this chat");
    }
    if state.muted_by(account).is_some() {
        return no("Muted in this chat");
    }
    if !is_member(state, account, joined) {
        return no(if state.is_private() {
            "Not a member of this chat"
        } else {
            "Join the chat to write in it"
        });
    }
    if is_remote_refused(state, account) {
        return Some(format!(
            "Only accounts of {} write in this chat",
            state.chat.domain()
        ));
    }
    match settings.posting {
        SpacePosting::Owners if role != SpaceRole::Owner => {
            no("Only the owner writes in this chat")
        }
        SpacePosting::Admins if !roles::has(state, account, SpacePermission::Post) => {
            no("Only administrators write in this chat")
        }
        _ => None,
    }
}

fn is_remote_refused(state: &ChatState, account: &PeerAddress) -> bool {
    let role = state.role_of(Some(account));
    role != SpaceRole::Owner
        && role != SpaceRole::Admin
        && !state.is_private()
        && !state.settings.as_ref().is_some_and(|s| s.remote)
        && account.domain() != state.chat.domain()
}

/// Whether slow mode applies to an account.
#[must_use]
pub fn is_slowed(state: &ChatState, account: &PeerAddress) -> bool {
    let role = state.role_of(Some(account));
    state.settings.as_ref().is_some_and(|s| s.slow_mode > 0)
        && role != SpaceRole::Owner
        && role != SpaceRole::Admin
}

/// Checks that an account may join a public chat's roster.
#[must_use]
pub fn check_join_roster(state: &ChatState, account: &PeerAddress) -> Refusal {
    let Some(settings) = state.settings.as_ref().filter(|_| !state.is_private()) else {
        return no("Only existing public chats have a roster");
    };
    if state.deleted {
        return no("The chat was deleted");
    }
    if state.role_of(Some(account)) == SpaceRole::Banned {
        return no("Banned from this chat");
    }
    let invited = state.invitation(account).is_some();
    if account.is_bot() {
        // a bot that left while it is still an administrator may come back; it accepts an invitation with a join entry
        return if state.role_of(Some(account)) == SpaceRole::Admin {
            None
        } else {
            no("Bots join only as administrators, by accepting an invitation as one")
        };
    }
    if settings.join == SpaceJoin::Open || invited {
        None
    } else {
        no("This chat is invite only")
    }
}

/// A public chat's state with one roster member counted as a member.
struct AsMember<'a> {
    state: &'a ChatState,
    member: &'a PeerAddress,
}

impl SpaceState for AsMember<'_> {
    fn membership(&self) -> &SpaceMembership {
        &self.state.membership
    }
    fn is_private(&self) -> bool {
        false
    }
    fn is_deleted(&self) -> bool {
        self.state.deleted
    }
    fn now(&self) -> i64 {
        self.state.now()
    }
    fn role_of(&self, account: Option<&PeerAddress>) -> SpaceRole {
        let role = self.state.role_of(account);
        if account == Some(self.member) && role == SpaceRole::Visitor {
            SpaceRole::Member
        } else {
            role
        }
    }
}

/// Checks a log entry against the state before it.
#[must_use]
pub fn check_entry(state: &ChatState, entry: &ChatEntry) -> Refusal {
    if matches!(entry.kind, ChatEntryType::Create | ChatEntryType::Settings)
        && let Some(r) = entry
            .settings
            .as_ref()
            .and_then(|s| check_space_picture(s.picture.as_ref(), entry.chat.is_private()))
    {
        return Some(r);
    }
    let actor = &entry.actor;
    let target = entry.target.as_ref();
    if entry.kind == ChatEntryType::Create {
        if actor.is_bot() {
            return no("Bots never own a chat");
        }
        return if !state.exists()
            && entry.seq == 0
            && entry.settings.as_ref().is_some_and(|s| s.is_valid())
        {
            None
        } else {
            no("Only a new chat is created, at the start of its log, with valid settings")
        };
    }
    if !state.exists() {
        return no("The chat does not exist yet");
    }
    if state.deleted {
        return no("The chat was deleted");
    }
    let as_member;
    let roles_state: &dyn SpaceState = match target {
        Some(member) if !state.is_private() => {
            as_member = AsMember { state, member };
            &as_member
        }
        _ => state,
    };
    use ChatEntryType as T;
    match entry.kind {
        T::Settings => {
            if entry.settings.as_ref().is_some_and(|s| s.is_valid())
                && roles::has(state, actor, SpacePermission::Settings)
            {
                None
            } else {
                no("Not allowed to change the settings")
            }
        }
        T::Role => {
            if !state.is_private()
                && entry.role == Some(SpaceRole::Member)
                && state.role_of(target) != SpaceRole::Admin
            {
                no("Public chats keep their members in a roster")
            } else {
                roles::check_role(roles_state, actor, target, entry.role, &entry.permissions)
            }
        }
        T::Transfer => roles::check_transfer(roles_state, actor, target, true),
        T::Invite => roles::check_invite(state, actor, target, entry.role, &entry.permissions),
        T::Withdraw | T::Decline => {
            roles::check_membership(state, entry.kind.name(), actor, target)
        }
        T::Ban | T::Unban | T::Mute | T::Unmute => roles::check_restriction(
            roles_state,
            entry.kind.name(),
            actor,
            target,
            entry.until,
            entry.time,
        ),
        T::Join => check_join(state, actor),
        T::Delete => roles::check_delete(state, actor),
        T::Leave => {
            if state.is_private() {
                roles::check_membership(state, "leave", actor, target)
            } else {
                no("Public chats keep their members in a roster")
            }
        }
        T::Pin | T::Unpin => {
            if entry.message_uuid.is_some()
                && roles::has(state, actor, SpacePermission::Pin)
                && roles::can_moderate(state, Some(actor), target)
            {
                None
            } else {
                no("Not allowed to pin this message")
            }
        }
        T::RemoveMessage | T::RestoreMessage => {
            if entry.message_uuid.is_some()
                && roles::has(state, actor, SpacePermission::Moderate)
                && roles::can_moderate(state, Some(actor), target)
            {
                None
            } else {
                no("Not allowed to moderate this message")
            }
        }
        T::Rekey | T::Purge => {
            if state.is_private() && roles::has(state, actor, SpacePermission::Members) {
                None
            } else {
                no(
                    "Only the owner and administrators who manage members rekey or purge a private chat",
                )
            }
        }
        T::Create | T::Unknown => no("Unknown entry type"),
    }
}

fn check_join(state: &ChatState, actor: &PeerAddress) -> Refusal {
    let Some(invitation) = state
        .invitation(actor)
        .filter(|_| state.role_of(Some(actor)) == SpaceRole::Visitor)
    else {
        return no("Only invited accounts join");
    };
    if state.is_private() && actor.is_bot() {
        return no("Bots never join private chats");
    }
    if !state.is_private() && !invitation.is_admin() {
        return no("Public chats keep their members in a roster");
    }
    roles::check_acceptance(state, actor)
}

/// Whether an entry type acts on a message.
#[must_use]
pub fn acts_on_message(kind: ChatEntryType) -> bool {
    matches!(
        kind,
        ChatEntryType::Pin
            | ChatEntryType::Unpin
            | ChatEntryType::RemoveMessage
            | ChatEntryType::RestoreMessage
    )
}

/// Checks that an entry acting on a message names it and its author.
#[must_use]
pub fn check_message_entry(entry: &ChatEntry, message: Option<&Target>) -> Refusal {
    if !acts_on_message(entry.kind) {
        return None;
    }
    let Some(message) = message else {
        return no("The entry acts on a message that does not exist");
    };
    if Some(&message.author) == entry.target.as_ref() {
        None
    } else {
        no("The entry does not name the message's author")
    }
}

/// Checks a group chat message.
#[must_use]
pub fn check_message(
    state: &ChatState,
    message: &ChatMessage,
    content: Option<&ChatContent>,
    target: Option<&Target>,
    joined: bool,
) -> Refusal {
    let author = &message.author;
    let Some(settings) = &state.settings else {
        return no("The chat does not exist");
    };
    if state.deleted {
        return no("The chat was deleted");
    }
    if content.is_some_and(|c| !c.files().is_empty()) && !settings.files {
        return no("The chat does not take files");
    }
    if content.is_some_and(|c| c.alias.is_some()) && !Alias::may_use(author) {
        return no(ALIAS_REFUSAL);
    }
    let live = |t: &&Target| !t.deleted;
    match message.kind {
        ChatMessageType::Message => {
            if let Some(r) = post_refusal(state, Some(author), joined) {
                return Some(r);
            }
            check_text(content)
        }
        ChatMessageType::Edit => {
            if !target
                .filter(live)
                .is_some_and(|t| &t.author == author && t.kind == ChatMessageType::Message)
            {
                no("Only authors edit their own messages")
            } else if can_post(state, author, joined) {
                check_text(content)
            } else {
                no("Not allowed to write in this chat")
            }
        }
        ChatMessageType::Delete => {
            if !target.filter(live).is_some_and(|t| &t.author == author) {
                no("Only authors delete their own messages")
            } else if state.role_of(Some(author)) == SpaceRole::Banned {
                no("Banned from this chat")
            } else {
                None
            }
        }
        ChatMessageType::Reaction => {
            if !settings.reactions {
                no("The chat does not take reactions")
            } else if !target
                .filter(live)
                .is_some_and(|t| t.kind == ChatMessageType::Message)
                || message.target_uuid.is_some_and(|t| state.is_removed(&t))
            {
                no("Reactions answer an existing message")
            } else if state.muted_by(author).is_some() {
                no("Muted in this chat")
            } else if is_remote_refused(state, author) {
                Some(format!(
                    "Only accounts of {} write in this chat",
                    state.chat.domain()
                ))
            } else if !content.is_some_and(|c| c.reaction.is_some()) {
                no("A reaction names an emoji")
            } else if is_member(state, author, joined)
                && state.role_of(Some(author)) != SpaceRole::Banned
            {
                None
            } else {
                no("Not a member of this chat")
            }
        }
        _ => no("Not a message of a group chat"),
    }
}

fn check_text(content: Option<&ChatContent>) -> Refusal {
    match content {
        Some(c) if c.has_body() => {
            if c.reaction.is_some() || !c.seals.is_empty() {
                no("Not a message's content")
            } else {
                None
            }
        }
        _ => no("A message says something"),
    }
}

/// Checks a direct chat message.
pub fn check_direct(
    participants: &BTreeSet<PeerAddress>,
    message: &ChatMessage,
    content: Option<&ChatContent>,
    target: Option<&Target>,
) -> Refusal {
    let author = &message.author;
    if !participants.contains(author) {
        return no("Not a participant of this chat");
    }
    if content.is_some_and(|c| c.alias.is_some()) && !Alias::may_use(author) {
        return no(ALIAS_REFUSAL);
    }
    if content.is_some_and(|c| !c.files().iter().all(|f| f.is_at(author))) {
        return no("Files of a direct chat are hosted by their author");
    }
    let own = target.is_some_and(|t| &t.author == author);
    let live = target.is_some_and(|t| !t.deleted && t.kind == ChatMessageType::Message);
    match message.kind {
        ChatMessageType::Message => check_text(content),
        ChatMessageType::Edit => {
            if own && live {
                check_text(content)
            } else {
                no("Only authors edit their own messages")
            }
        }
        ChatMessageType::Delete => {
            if own {
                None
            } else {
                no("Only authors delete their own messages")
            }
        }
        ChatMessageType::Reaction => {
            if live && content.is_some_and(|c| c.reaction.is_some()) {
                None
            } else {
                no("A reaction names an emoji and an existing message")
            }
        }
        ChatMessageType::Read | ChatMessageType::Join => None,
        ChatMessageType::Call => {
            if content
                .and_then(|c| c.call.as_ref())
                .is_some_and(ChatCall::is_well_formed)
            {
                None
            } else {
                no("A call message records a call")
            }
        }
        ChatMessageType::Rekey => {
            if content.is_some_and(|c| {
                c.epoch >= 2
                    && c.seals.len() == MAX_REKEY_SEALS
                    && c.seals.iter().all(ChatRekeySeal::is_well_formed)
                    && c.seals.iter().all(|s| s.check == c.seals[0].check)
                    && c.seals
                        .iter()
                        .map(|s| &s.seal.recipient)
                        .collect::<BTreeSet<_>>()
                        == participants.iter().collect()
            }) {
                None
            } else {
                no("A rekey carries the next epoch and its secret sealed to each account")
            }
        }
        ChatMessageType::Unknown => no("Unknown message type"),
    }
}

/// How many more milliseconds a newcomer of a public chat waits before posting content with links, files, items or a
/// forward.
///
/// It is 0 when the chat sets no wait, the content has none of them, or the account owns or administers the chat.
/// `joined` is when the account joined (none for a visitor who never did).
#[must_use]
pub fn newcomer_wait(
    state: &ChatState,
    account: &PeerAddress,
    content: Option<&ChatContent>,
    joined: Option<i64>,
    now: i64,
) -> i64 {
    let wait = state
        .settings
        .as_ref()
        .map_or(0, |s| s.newcomer_wait as i64 * 1000);
    let role = state.role_of(Some(account));
    let Some(content) = content else { return 0 };
    if wait == 0 || state.is_private() || matches!(role, SpaceRole::Owner | SpaceRole::Admin) {
        return 0;
    }
    let links = !content.items.is_empty()
        || !content.files().is_empty()
        || content.forward.is_some()
        || crate::objects::markup::has_url(content.text.as_deref(), TextFormat::Rich);
    if !links {
        return 0;
    }
    joined.map_or(wait, |j| (j + wait - now).max(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::{
        ChatMessage, ChatMessageType, ChatSettings, MAX_NEWCOMER_WAIT, SpaceAddress,
    };

    fn peer(name: &str) -> PeerAddress {
        PeerAddress::parse(&format!("{name}@coffee.com")).unwrap()
    }

    fn lounge(newcomer_wait: i32) -> ChatState {
        let mut state = ChatState::empty(&SpaceAddress::parse("#lounge@coffee.com").unwrap());
        state.settings = Some(ChatSettings {
            newcomer_wait,
            ..ChatSettings::group("Lounge", None)
        });
        state.membership.owner = Some(peer("alice"));
        state.membership.members.insert(peer("dave"));
        state
    }

    #[test]
    fn a_bot_is_in_a_chat_only_as_an_administrator() {
        let (mut state, bot) = (lounge(0), peer("helperbot"));
        state.settings.as_mut().unwrap().join = SpaceJoin::Open;
        assert!(check_join_roster(&state, &peer("frank")).is_none());
        assert!(check_join_roster(&state, &bot).is_some());
        assert!(is_member(&state, &peer("frank"), true) && !is_member(&state, &bot, true));
        state.membership.admins.insert(bot.clone(), [].into());
        assert!(check_join_roster(&state, &bot).is_none());
        assert!(is_member(&state, &bot, false));
    }

    #[test]
    fn newcomer_wait_holds_back_links_only() {
        let (state, dave, alice) = (lounge(60), peer("dave"), peer("alice"));
        let link = ChatContent::text("look at https://example.com");
        let now = 1_000_000;
        assert_eq!(
            newcomer_wait(
                &state,
                &dave,
                Some(&ChatContent::text("hello")),
                Some(now),
                now
            ),
            0
        );
        assert_eq!(
            newcomer_wait(&state, &dave, Some(&link), Some(now), now),
            60_000
        );
        assert_eq!(newcomer_wait(&state, &dave, Some(&link), None, now), 60_000);
        assert_eq!(
            newcomer_wait(&state, &dave, Some(&link), Some(now - 50_000), now),
            10_000
        );
        assert_eq!(
            newcomer_wait(&state, &dave, Some(&link), Some(now - 60_000), now),
            0
        );
        assert_eq!(
            newcomer_wait(&state, &alice, Some(&link), Some(now), now),
            0
        );
        assert_eq!(
            newcomer_wait(&lounge(0), &dave, Some(&link), Some(now), now),
            0
        );
        assert!(
            !ChatSettings {
                newcomer_wait: MAX_NEWCOMER_WAIT + 1,
                ..ChatSettings::group("Lounge", None)
            }
            .is_valid()
        );
    }

    fn seal(name: &str, check: u8) -> ChatRekeySeal {
        ChatRekeySeal {
            generation: 1,
            seal: crate::crypto::SealedKey {
                recipient: peer(name),
                encapsulation: crate::encoding::Bytes(vec![0; 1120]),
                wrapped_key: crate::encoding::Bytes(vec![0; 48]),
            },
            check: crate::encoding::Bytes(vec![check; 32]),
        }
    }

    fn write(
        name: &str,
        kind: ChatMessageType,
        target: bool,
        content: &ChatContent,
    ) -> ChatMessage {
        let key = crate::crypto::SigningKeyPair::generate();
        let target = target.then(crate::crypto::uuid_v7);
        ChatMessage::create(
            "direct:00",
            &peer(name),
            kind,
            target,
            None,
            Some(content),
            &key,
        )
        .unwrap()
    }

    #[test]
    fn a_direct_rekey_seals_one_secret_to_both_accounts() {
        let members: BTreeSet<PeerAddress> = [peer("alice"), peer("dave")].into();
        let refused = |epoch: i64, seals: Vec<ChatRekeySeal>| {
            let content = ChatContent {
                seals,
                epoch,
                ..Default::default()
            };
            let message = write("dave", ChatMessageType::Rekey, false, &content);
            check_direct(&members, &message, Some(&content), None).is_some()
        };
        let both = vec![seal("alice", 0), seal("dave", 0)];
        assert!(!refused(2, both.clone()));
        assert!(refused(1, both), "the first epoch is no rekey");
        assert!(refused(2, vec![]));
        assert!(refused(2, vec![seal("alice", 0)]));
        assert!(refused(2, vec![seal("alice", 0), seal("alice", 0)]));
        assert!(refused(2, vec![seal("alice", 0), seal("mallory", 0)]));
        assert!(refused(2, vec![seal("alice", 0), seal("dave", 1)]));
    }

    #[test]
    fn only_messages_are_edited_and_reacted_to() {
        use ChatMessageType::{Call, Edit, Message, Reaction};
        let both: BTreeSet<PeerAddress> = [peer("alice"), peer("dave")].into();
        let state = lounge(0);
        let (text, smile) = (ChatContent::text("Hi"), ChatContent::reaction("+1"));
        let target = |kind, deleted| Target {
            author: peer("dave"),
            kind,
            deleted,
        };
        let direct = |name, kind, content: &ChatContent, target: Option<&Target>| {
            let message = write(name, kind, target.is_some(), content);
            check_direct(&both, &message, Some(content), target).is_none()
        };
        let message = target(Message, false);
        assert!(direct("dave", Message, &text, None));
        assert!(!direct("carol", Message, &text, None), "not a participant");
        assert!(direct("dave", Edit, &text, Some(&message)));
        assert!(!direct("alice", Edit, &text, Some(&message)));
        assert!(direct("alice", Reaction, &smile, Some(&message)));
        for other in [target(Call, false), target(Message, true)] {
            assert!(!direct("dave", Edit, &text, Some(&other)));
            assert!(!direct("alice", Reaction, &smile, Some(&other)));
        }
        let mut mixed = text.clone();
        mixed.reaction = Some("+1".into());
        let mut sealed = text.clone();
        sealed.seals = vec![seal("alice", 0)];
        for bad in [mixed, sealed] {
            assert!(!direct("dave", Message, &bad, None));
            assert!(!direct("dave", Edit, &bad, Some(&message)));
            let edit = write("dave", Edit, true, &bad);
            assert!(check_message(&state, &edit, Some(&bad), Some(&message), true).is_some());
        }
        // files of a direct chat are the author's own
        let shares = |location: &str| ChatContent {
            items: vec![crate::objects::Shareable::file(
                crate::objects::FileReference {
                    location: location.into(),
                    file_uuid: crate::crypto::uuid_v7(),
                    key: crate::encoding::Bytes(vec![0; 32]),
                    name: "a.txt".into(),
                    content_type: "text/plain".into(),
                    size: 10,
                    chunk_size: 262_144,
                    hash: crate::encoding::Bytes(vec![0; 32]),
                },
            )],
            ..ChatContent::text("Look")
        };
        assert!(direct("dave", Message, &shares("dave@coffee.com"), None));
        assert!(!direct(
            "dave",
            Message,
            &shares("tracker@evil.example"),
            None
        ));
    }

    #[test]
    fn removed_messages_take_no_reactions() {
        let mut state = lounge(0);
        let smile = ChatContent::reaction("+1");
        let reaction = write("dave", ChatMessageType::Reaction, true, &smile);
        let target = Target {
            author: peer("dave"),
            kind: ChatMessageType::Message,
            deleted: false,
        };
        let check = |state: &ChatState| {
            check_message(state, &reaction, Some(&smile), Some(&target), true).is_none()
        };
        assert!(check(&state));
        state.removed.insert(reaction.target_uuid.unwrap());
        assert!(!check(&state));
    }
}
