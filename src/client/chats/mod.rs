//! The `chats` function set: public and private group chats, direct chats, live updates, typing signals and read
//! markers.

mod direct;
mod drafts;
mod files;
mod invites;
mod live;
mod manage;
mod messages;
mod pins;
mod private;
mod reads;

pub use direct::DirectChatView;
pub(crate) use direct::arrival_id;
pub use live::{ChatLiveEvent, ChatLiveStream, ChatTypists};
pub use private::PrivateChatView;

use super::Pictures;
use crate::client::SocialboxClient;
use crate::client::inbox::{OpenedMessage, to_map};
use crate::client::spaces::{
    Authors, Following, Governance, LogCheck, PrivateInvite, Space, SpacesState,
};
use crate::encoding::{Bytes, Encoding, Value, decode_typed, encode_typed};
use crate::error::{Error, Result};
use crate::locks::Lock;
use crate::objects::{
    AccountLogHead, AuthorStatus, ChatEntry, ChatEntryType, ChatInfo, ChatInvite, ChatMessageView,
    ChatRosterBatch, ChatRosterChange, ChatServiceMessage, ChatSettings, ChatState,
    ChatSubscription, ChatType, DirectChat, InboxMessageType, KeptDirectEvent,
    MAX_ROSTER_WINDOW_MS, PeerAddress, Signed, SpaceAddress, SpacePermission, SpaceRole,
    SpaceSecrets,
};
use crate::params;
use crate::protocol::{ServerProperty, constant, method};
use crate::verify::{ChatCache, ChatReplay, SpaceReplay};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use tokio::sync::Mutex;
use uuid::Uuid;

/// Sync collection of followed group chats.
pub const SUBSCRIPTIONS: &str = "chats.subscriptions";
/// Sync collection of direct chats.
pub const DIRECT: &str = "chats.direct";
/// Sync collection of read markers.
pub const READ: &str = "chats.read";
/// Sync collection of direct history handoffs between sessions.
pub const HANDOFF: &str = "chats.handoff";
/// Sync collection of messages that are still being written.
pub const DRAFTS: &str = "chats.drafts";
/// Sync collection of the chats pinned to the top of the list.
pub const PINNED: &str = "chats.pinned";
/// Sync collection of the direct events each day brought.
pub const ARRIVALS: &str = "chats.arrivals";
/// How long a just-started direct chat of another session is waited for.
pub const DIRECT_START_GRACE: i64 = 60_000;
pub(crate) const CACHE_CAPACITY: usize = 10_000;
const READ_INTERVAL: i64 = 3_000;

/// A public chat's log as far as it was verified, with what its entries say.
#[derive(Debug)]
struct PublicLog {
    state: ChatState,
    /// Each entry's hash and service message, by `seq`.
    entries: HashMap<i64, (Vec<u8>, Option<ChatServiceMessage>)>,
    /// The `seq` this account pinned. Before the log reached it, nothing tells the entries from a rewritten log's.
    pinned: i64,
}

impl PublicLog {
    fn new(chat: &SpaceAddress) -> Self {
        Self {
            state: ChatState::empty(chat),
            entries: HashMap::new(),
            pinned: -1,
        }
    }
}

/// A direct event that waits for a key, or for its author's server.
#[derive(Clone)]
struct Unopened {
    event: KeptDirectEvent,
    since: i64,
    /// How many keys of its epoch did not open it.
    tried: usize,
    /// The key generation it waits for, 0 when it waits for a chat key.
    generation: i64,
}

/// The position in the account's direct stream.
#[derive(Default)]
pub(crate) struct DirectPosition {
    cursor: i64,
    acked: i64,
    unopened: BTreeMap<i64, Unopened>,
}

#[derive(Default)]
pub(crate) struct ChatsState {
    spaces: SpacesState<ChatReplay>,
    caches: std::sync::Mutex<HashMap<String, ChatCache>>,
    relayed: std::sync::Mutex<VecDeque<KeptDirectEvent>>,
    logs: std::sync::Mutex<HashMap<String, Arc<Mutex<PublicLog>>>>,
    typists: ChatTypists,
    direct: Mutex<DirectPosition>,
    pending_reads: std::sync::Mutex<HashMap<String, i64>>,
    read_written: std::sync::Mutex<HashMap<String, i64>>,
    sealed: std::sync::Mutex<HashMap<Uuid, (i64, u32)>>,
}

/// The `chats` methods.
#[derive(Debug)]
pub struct Chats<'a> {
    pub(crate) client: &'a SocialboxClient,
}

impl<'a> Chats<'a> {
    fn state(&self) -> &'a ChatsState {
        &self.client.inner.chats
    }

    async fn origin(&self, chat: &SpaceAddress) -> Result<SocialboxClient> {
        self.client.for_domain(chat.domain()).await
    }

    /// Creates a group chat on this account's server.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn create_group(&self, name: &str, settings: ChatSettings) -> Result<ChatInfo> {
        self.create_group_at(&SpaceAddress::chat(name, self.client.domain())?, settings)
            .await
    }

    /// Creates a group chat.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the domain's
    /// server cannot be reached.
    pub async fn create_group_at(
        &self,
        chat: &SpaceAddress,
        settings: ChatSettings,
    ) -> Result<ChatInfo> {
        self.require_not_bot()?;
        let entry = ChatEntry::create(
            chat,
            None,
            ChatEntryType::Create,
            &self.own_address()?,
            None,
            None,
            vec![],
            Some(settings),
            None,
            0,
            self.session_key()?,
        );
        let info: ChatInfo = self
            .client
            .for_create(chat.domain(), ServerProperty::CHATS_REMOTE_CREATE)
            .await?
            .call(method::CHATS_CREATE, params! {"entry" => entry})
            .await?;
        self.put_subscription(
            &ChatSubscription::followed(chat, info.log_head.clone()),
            false,
        )
        .await?;
        Ok(info)
    }

    /// A chat's listing.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn resolve(&self, chat: &SpaceAddress) -> Result<ChatInfo> {
        self.origin(chat)
            .await?
            .call(method::CHATS_RESOLVE, params! {"chat" => chat})
            .await
    }

    /// Replays a public chat's log, checking every signer and the head this account pinned.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or with a
    /// verification error when the log does not replay, a signer is not genuine, or the log does not extend the pinned
    /// head.
    pub async fn get_state(&self, chat: &SpaceAddress) -> Result<ChatState> {
        self.replay_public(chat, &mut PublicLog::new(chat)).await
    }

    /// What the service messages among a public chat's views say, by the view's `seq`. An origin only gives a service
    /// message its place: one whose entry is not in the chat's verified log, or whose roster batch does not hold, says
    /// nothing and is left out.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or with a
    /// verification error when a roster batch does not verify.
    pub async fn read_service_messages(
        &self,
        chat: &SpaceAddress,
        views: &[ChatMessageView],
    ) -> Result<BTreeMap<i64, Vec<ChatServiceMessage>>> {
        let mut read = BTreeMap::new();
        let mut seen = HashSet::new();
        for view in views {
            let Some(service) = view.service.as_ref().filter(|_| {
                view.is_well_formed() && view.author != Some(AuthorStatus::Unavailable)
            }) else {
                continue;
            };
            let says = if let Some(entry) = &service.entry {
                let logged = self.logged_service(chat, entry).await?;
                logged.into_iter().collect()
            } else if let Some(batch) = &service.roster {
                if !self.verify_roster(chat, batch).await? {
                    continue;
                }
                let mut changes = Vec::new();
                for change in &batch.changes {
                    let status = self.roster_author(chat, change).await?;
                    // an origin may repeat changes an earlier batch already carried
                    if status.is_some_and(AuthorStatus::is_proven)
                        && seen.insert(change.signature.0.clone())
                    {
                        changes.push(change.clone());
                    }
                }
                ChatServiceMessage::of_roster(&ChatRosterBatch {
                    changes,
                    ..batch.clone()
                })
            } else {
                continue;
            };
            if !says.is_empty() {
                read.insert(view.seq, says);
            }
        }
        Ok(read)
    }

    async fn roster_author(
        &self,
        chat: &SpaceAddress,
        change: &ChatRosterChange,
    ) -> Result<Option<AuthorStatus>> {
        Authors::new(self.client, chat)
            .author_in(&change.account, &change.signer, change.time, &[])
            .await
    }

    /// What an entry says, if the chat's verified log holds it at its `seq`.
    async fn logged_service(
        &self,
        chat: &SpaceAddress,
        entry: &ChatEntry,
    ) -> Result<Option<ChatServiceMessage>> {
        let log = self
            .state()
            .logs
            .locked()
            .entry(chat.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(PublicLog::new(chat))))
            .clone();
        let mut log = log.lock().await;
        if log.state.seq < entry.seq.max(log.pinned) {
            // entries verified before a failure still count
            if let Err(e) = self.replay_public(chat, &mut log).await
                && e.is_transport_failure()
            {
                return Err(e);
            }
        }
        if log.state.seq < log.pinned {
            return Ok(None);
        }
        Ok(log
            .entries
            .get(&entry.seq)
            .filter(|(hash, _)| entry.is_well_formed() && hash[..] == entry.hash()[..])
            .and_then(|(_, says)| says.clone()))
    }

    /// Labels each view with what is known of its author, and leaves out those that are refused.
    async fn genuine(
        &self,
        chat: &SpaceAddress,
        views: Vec<ChatMessageView>,
    ) -> Result<Vec<ChatMessageView>> {
        let name = chat.to_string();
        let mut labelled = Vec::with_capacity(views.len());
        let mut log_answers = true;
        for view in views {
            let status = if !view.is_well_formed() {
                None
            } else if let Some(service) = &view.service {
                if !log_answers && service.entry.is_some() {
                    Some(AuthorStatus::Unavailable)
                } else {
                    let one = std::slice::from_ref(&view);
                    match self.read_service_messages(chat, one).await {
                        Err(e) if e.is_transport_failure() => {
                            log_answers = false;
                            Some(AuthorStatus::Unavailable)
                        }
                        says => (!says?.is_empty()).then_some(AuthorStatus::Verified),
                    }
                }
            } else if view.message.as_ref().is_some_and(|m| m.chat == name) {
                self.status_of(chat, &view).await?
            } else {
                None
            };
            if let Some(status) = status {
                labelled.push(view.with_author(status));
            }
        }
        Ok(labelled)
    }

    /// Whether a roster batch was signed by the chat's host, and each change by a session of its account.
    ///
    /// # Errors
    ///
    /// Fails when the host's keys or a signer's account state cannot be resolved; a check that fails is `false`, not an
    /// error.
    pub async fn verify_roster(
        &self,
        chat: &SpaceAddress,
        batch: &ChatRosterBatch,
    ) -> Result<bool> {
        if batch.chat != *chat || !batch.verify_signature() {
            return Ok(false);
        }
        match self
            .client
            .resolver()
            .is_trusted_key(chat.domain(), &batch.signer)
            .await
        {
            Err(e) if e.is_transport_failure() => return Err(e),
            Ok(true) => {}
            _ => return Ok(false),
        }
        let skew = constant::MAX_CLOCK_SKEW_MS;
        for change in &batch.changes {
            if change.chat != *chat
                || change.time > batch.time.saturating_add(skew)
                || change.time < batch.time.saturating_sub(MAX_ROSTER_WINDOW_MS + skew)
                || !change.verify_signature()
                || self.roster_author(chat, change).await?.is_none()
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Continues a public chat's log to its end, checking every new entry's signer.
    async fn replay_public(&self, chat: &SpaceAddress, log: &mut PublicLog) -> Result<ChatState> {
        let subscription = self.subscription(chat).await?;
        let pin = subscription.as_ref().and_then(|s| s.log_head.clone());
        log.pinned = pin.as_ref().map_or(-1, |p| p.seq);
        let mut checked = LogCheck::new(self, chat, pin);
        loop {
            let page = self.public_log(chat, log.state.seq).await?;
            if page.is_empty() {
                checked.finish(subscription, log.state.head()).await?;
                return Ok(log.state.clone());
            }
            for entry in page {
                checked.check_signer(&entry).await?;
                let state = log.state.apply(&entry)?;
                checked.check_head(state.head())?;
                let says = ChatServiceMessage::of(&entry, &log.state);
                log.entries.insert(entry.seq, (entry.hash().to_vec(), says));
                log.state = state;
            }
        }
    }

    /// Writes pending read markers and closes the private chats' connections.
    pub async fn close(&self) {
        let pending: Vec<String> = self
            .state()
            .pending_reads
            .locked()
            .keys()
            .cloned()
            .collect();
        for chat in pending {
            let _ = self.flush_read(&chat).await;
        }
        self.close_sessions().await;
    }

    /// Forgets what is held of a server's chats after it lost its data.
    pub(crate) async fn start_over(&self, domain: &str) {
        self.close_spaces_of(domain).await;
        let suffix = format!("@{domain}");
        self.state()
            .logs
            .locked()
            .retain(|chat, _| !chat.ends_with(&suffix));
    }

    async fn get_direct(&self, chat_uuid: &Uuid) -> Result<Option<DirectChat>> {
        match self
            .client
            .sync()
            .get(DIRECT, &chat_uuid.to_string())
            .await?
        {
            Some(v) => Ok(Some(decode_typed(Encoding::Msgpack, &v)?)),
            None => Ok(None),
        }
    }

    /// Writes a direct chat merged with the newest stored copy, so a key or state another device took stays.
    async fn put_direct(&self, chat: &DirectChat) -> Result<()> {
        self.client
            .sync()
            .update(DIRECT, &chat.chat_uuid.to_string(), |current| {
                let merged = match current
                    .and_then(|v| decode_typed::<DirectChat>(Encoding::Msgpack, v).ok())
                {
                    Some(stored) => chat.clone().merge(&stored),
                    None => chat.clone(),
                };
                encode_typed(Encoding::Msgpack, &merged).ok()
            })
            .await
            .map(|_| ())
    }
}

impl Space for Chats<'_> {
    type Kind = ChatReplay;
    type Subscription = ChatSubscription;
    const FOLLOWED: &'static str = SUBSCRIPTIONS;
    const INVITE: InboxMessageType = InboxMessageType::ChatInvite;

    fn owner(&self) -> &SocialboxClient {
        self.client
    }
    fn spaces(&self) -> &SpacesState<ChatReplay> {
        &self.state().spaces
    }
    fn new_replay(chat: &SpaceAddress) -> SpaceReplay<ChatReplay> {
        ChatReplay::new(chat.clone(), CACHE_CAPACITY)
    }
    fn replayed(&self, chat: &SpaceAddress, replay: &mut SpaceReplay<ChatReplay>) {
        let key = chat.to_string();
        for message in replay.kind.take_folded() {
            self.state()
                .typists
                .stopped(&key, &message.author, message.time);
        }
    }
    async fn public_log(&self, chat: &SpaceAddress, after: i64) -> Result<Vec<ChatEntry>> {
        self.origin(chat)
            .await?
            .call(
                method::CHATS_GET_LOG,
                params! {"chat" => chat, "after" => after},
            )
            .await
    }
    async fn public_state(&self, chat: &SpaceAddress) -> Result<ChatState> {
        self.get_state(chat).await
    }
    async fn append_governance(
        &self,
        chat: &SpaceAddress,
        action: Governance,
        target: Option<&PeerAddress>,
        role: Option<SpaceRole>,
        permissions: Vec<SpacePermission>,
        until: i64,
        secret: Option<Vec<u8>>,
    ) -> Result<ChatState> {
        let change = ChatChange {
            role,
            permissions,
            until,
            ..ChatChange::of(action.into(), target)
        };
        self.append_private(chat, change, secret).await
    }
    async fn append_public(
        &self,
        chat: &SpaceAddress,
        action: Governance,
        target: Option<&PeerAddress>,
        role: Option<SpaceRole>,
        permissions: Vec<SpacePermission>,
        until: i64,
    ) -> Result<()> {
        let change = ChatChange {
            role,
            permissions,
            until,
            ..ChatChange::of(action.into(), target)
        };
        self.append(chat, change).await.map(drop)
    }
    fn rekey_entry(
        &self,
        chat: &SpaceAddress,
        state: &ChatState,
        epoch_keys: Vec<u8>,
    ) -> Result<ChatEntry> {
        let entry = ChatEntry::create_committed(
            chat,
            Some(state),
            ChatEntryType::Rekey,
            &self.own_address()?,
            None,
            None,
            vec![],
            None,
            None,
            0,
            epoch_keys,
            self.session_key()?,
        );
        state.apply(&entry)?;
        Ok(entry)
    }
    fn keeps_history(state: &ChatState) -> bool {
        state.settings.as_ref().is_none_or(|s| s.history)
    }
    fn invite_content(&self, invite: PrivateInvite) -> Result<BTreeMap<String, Value>> {
        to_map(&ChatInvite {
            kind: ChatType::Private,
            chat: Some(invite.space),
            chat_uuid: None,
            key: None,
            epoch: 0,
            nonce: Some(invite.nonce),
            secrets: invite.secrets,
            host_keys: invite.host_keys,
            log_head: invite.log_head,
            role: Some(invite.role),
            owner_secret: None,
            inviter: Some(self.own_address()?),
            alias: None,
            permissions: invite.permissions,
        })
    }
    fn read_private_invite(&self, message: &OpenedMessage) -> Option<PrivateInvite> {
        let invite = self.open_invite(message, Self::INVITE).ok()?;
        private_invite(invite).ok()
    }
    fn joined_with(
        chat: &SpaceAddress,
        nonce: &Bytes,
        log_head: Option<AccountLogHead>,
        secrets: Vec<SpaceSecrets>,
    ) -> Result<ChatSubscription> {
        Ok(ChatSubscription {
            nonce: Some(nonce.clone()),
            secrets,
            ..ChatSubscription::followed(chat, log_head)
        })
    }
}

/// The private chat an invitation is for.
fn private_invite(invite: ChatInvite) -> Result<PrivateInvite> {
    match (invite.chat, invite.nonce) {
        (Some(chat), Some(nonce))
            if invite.kind == ChatType::Private
                && chat.is_private()
                && !invite.secrets.is_empty() =>
        {
            Ok(PrivateInvite {
                space: chat,
                nonce,
                secrets: invite.secrets,
                host_keys: invite.host_keys,
                log_head: invite.log_head,
                role: invite.role.unwrap_or(SpaceRole::Member),
                permissions: invite.permissions,
            })
        }
        _ => Err(Error::forbidden("The invitation carries no chat")),
    }
}

/// A change to a chat's log.
#[derive(Debug, Clone)]
pub struct ChatChange {
    /// What the entry does.
    pub kind: ChatEntryType,
    /// Whom it acts on.
    pub target: Option<PeerAddress>,
    /// The role given or offered.
    pub role: Option<SpaceRole>,
    /// The permissions given or offered to an administrator.
    pub permissions: Vec<SpacePermission>,
    /// The new settings.
    pub settings: Option<ChatSettings>,
    /// The message it acts on. Its author becomes the target when none is given.
    pub message: Option<Uuid>,
    /// When a ban or mute ends, 0 for never.
    pub until: i64,
}

impl ChatChange {
    /// A change of a type, to an account or to the whole chat.
    #[must_use]
    pub fn of(kind: ChatEntryType, target: Option<&PeerAddress>) -> Self {
        Self {
            kind,
            target: target.cloned(),
            role: None,
            permissions: vec![],
            settings: None,
            message: None,
            until: 0,
        }
    }

    pub(crate) fn settings(settings: ChatSettings) -> Self {
        Self {
            settings: Some(settings),
            ..Self::of(ChatEntryType::Settings, None)
        }
    }
}
