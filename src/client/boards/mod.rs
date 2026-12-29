//! The `boards` function set: public boards at their origin, the followed boards' timeline, and private boards whose
//! records members seal and replay themselves.

mod invites;
mod live;
mod manage;
mod posts;
mod private;
mod timeline;

pub use super::spaces::InvitationStatus;
pub use live::*;

use super::Pictures;
use crate::client::inbox::{OpenedMessage, to_map};
use crate::client::spaces::{
    Authors, Following, Governance, LogCheck, PrivateInvite, PublicLogs, Space, SpaceMethods,
    SpacesState,
};
use crate::client::{PrivateSpaceSession, SocialboxClient};
use crate::encoding::{Bytes, Value};
use crate::error::{Error, Result};
use crate::objects::{
    AccountLogHead, AuthorStatus, BoardChanges, BoardCursor, BoardEntry, BoardEntryType, BoardInfo,
    BoardInvite, BoardItemType, BoardItemView, BoardSettings, BoardSort, BoardState,
    BoardSubscription, BoardType, BoardVote, InboxMessageType, MediaInfo, Page, PeerAddress,
    Shareable, Signed, SpaceAddress, SpacePermission, SpaceRole, SpaceSecrets,
};
use crate::params;
use crate::protocol::{method, now_ms};
use crate::verify::{BoardReplay, SpaceReplay};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use tokio::sync::Mutex;
use uuid::Uuid;

/// Sync collection of followed boards.
pub const SUBSCRIPTIONS: &str = "boards.subscriptions";

/// A private board's replayed state and items.
#[derive(Debug, Clone)]
pub struct PrivateBoardView {
    /// The replayed state of the board.
    pub state: BoardState,
    /// The board's items, opened and checked.
    pub items: Vec<BoardItemView>,
}

/// A post of a followed board.
#[derive(Debug, Clone)]
pub struct TimelineItem {
    /// The board the post belongs to.
    pub board: SpaceAddress,
    /// The post.
    pub view: BoardItemView,
    /// Whether its signatures and content checked out.
    pub verified: bool,
}

#[derive(Default)]
pub(crate) struct BoardsState {
    pub(super) spaces: SpacesState<BoardReplay>,
    timeline: Mutex<HashMap<String, FollowedBoard>>,
}

/// What the timeline holds of a followed board.
#[derive(Default)]
struct FollowedBoard {
    cursor: i64,
    views: Vec<BoardItemView>,
    /// After how long without a change the board's origin drops a thread, 0 for never.
    cleanup: i64,
    /// When each thread last changed.
    changed: HashMap<Uuid, i64>,
}

fn root_of(view: &BoardItemView) -> Uuid {
    view.item.root_uuid.unwrap_or(view.item.item_uuid)
}

/// A media file to upload: its name, content type and bytes.
pub type MediaFile = (String, String, Vec<u8>);

/// Reads a file for upload, with a content type guessed from its extension.
///
/// # Limitations
///
/// The content type comes from a small table of file extensions, not from the content.
///
/// # Errors
///
/// Fails when the file cannot be read.
pub async fn media_file(path: &Path) -> Result<MediaFile> {
    let data = tokio::fs::read(path)
        .await
        .map_err(|e| Error::invalid(format!("cannot read {}: {e}", path.display())))?;
    let name = path
        .file_name()
        .map_or_else(|| "file".to_owned(), |n| n.to_string_lossy().into_owned());
    let kind = match path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_lowercase)
        .as_deref()
    {
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("png") => "image/png",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("jxl") => "image/jxl",
        Some("mp4") => "video/mp4",
        Some("webm") => "video/webm",
        Some("mp3") => "audio/mpeg",
        Some("ogg") => "audio/ogg",
        Some("pdf") => "application/pdf",
        Some("txt") => "text/plain",
        _ => "application/octet-stream",
    };
    Ok((name, kind.to_owned(), data))
}

/// The `boards` methods.
#[derive(Debug)]
pub struct Boards<'a> {
    pub(crate) client: &'a SocialboxClient,
}

impl<'a> Boards<'a> {
    fn state(&self) -> &'a BoardsState {
        &self.client.inner.boards
    }

    async fn origin(&self, board: &SpaceAddress) -> Result<SocialboxClient> {
        self.client.for_domain(board.domain()).await
    }

    /// A board's listing.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn resolve(&self, board: &SpaceAddress) -> Result<BoardInfo> {
        self.origin(board)
            .await?
            .call(method::BOARDS_RESOLVE, params! {"board" => board})
            .await
    }

    /// A board's state, replayed from its log, with every new entry's signer checked.
    ///
    /// # Errors
    ///
    /// Fails when the log breaks its rules, or differs from what this account saw before.
    pub async fn get_state(&self, board: &SpaceAddress) -> Result<BoardState> {
        let info = self.resolve(board).await?;
        let mut state = if info.kind == BoardType::Personal {
            BoardState::personal(board)
        } else {
            BoardState::empty(board, BoardType::Community)
        };
        let subscription = self.subscription(board).await?;
        let pin = subscription.as_ref().and_then(|s| s.log_head.clone());
        let mut checked = LogCheck::new(self, board, pin);
        loop {
            let page = self.public_log(board, state.seq).await?;
            if page.is_empty() {
                break;
            }
            for entry in page {
                checked.check_signer(&entry).await?;
                state = state.apply(&entry)?;
                checked.check_head(state.head())?;
            }
        }
        checked.finish(subscription, state.head()).await?;
        Ok(state)
    }

    /// A page of a board's posts. Posts whose author is refused are left out, the others say what is known of theirs.
    ///
    /// # Errors
    ///
    /// Fails when the board's server refuses.
    pub async fn list_posts(
        &self,
        board: &SpaceAddress,
        sort: BoardSort,
        page: i64,
    ) -> Result<Page<BoardItemView>> {
        let page = self
            .origin(board)
            .await?
            .call(
                method::BOARDS_LIST_POSTS,
                params! {"board" => board, "sort" => sort, "page" => page},
            )
            .await?;
        self.genuine_page(board, page).await
    }

    async fn genuine_page(
        &self,
        board: &SpaceAddress,
        page: Page<BoardItemView>,
    ) -> Result<Page<BoardItemView>> {
        Ok(Page {
            items: self.genuine(board, page.items).await?,
            ..page
        })
    }

    async fn genuine(
        &self,
        board: &SpaceAddress,
        views: Vec<BoardItemView>,
    ) -> Result<Vec<BoardItemView>> {
        let mut labelled = Vec::with_capacity(views.len());
        for view in views.into_iter().filter(|v| v.item.board == *board) {
            if let Some(status) = self.status_of(&view).await? {
                labelled.push(view.with_author(status));
            }
        }
        Ok(labelled)
    }

    /// Every comment of a post, oldest first.
    ///
    /// # Errors
    ///
    /// Fails when the board's server refuses.
    pub async fn list_comments(
        &self,
        board: &SpaceAddress,
        post: &Uuid,
    ) -> Result<Vec<BoardItemView>> {
        let origin = self.origin(board).await?;
        let mut comments = Vec::new();
        let (mut after, mut last) = (0, None);
        let mut seen = HashSet::new();
        loop {
            let page: Vec<BoardItemView> = origin
                .call(
                    method::BOARDS_LIST_COMMENTS,
                    params! {"board" => board, "post_uuid" => post, "after" => after, "after_uuid" => last},
                )
                .await?;
            let newest = page.last().map(|v| (v.item.time, v.item.item_uuid));
            comments.extend(self.genuine(board, page).await?);
            match newest {
                Some((time, uuid)) if seen.insert(uuid) => (after, last) = (time, Some(uuid)),
                _ => return Ok(comments),
            }
        }
    }

    /// Items of a board by id.
    ///
    /// # Errors
    ///
    /// Fails when the board's server refuses.
    pub async fn get_items(
        &self,
        board: &SpaceAddress,
        item_uuids: &[Uuid],
    ) -> Result<Vec<BoardItemView>> {
        let items = self
            .origin(board)
            .await?
            .call(
                method::BOARDS_GET_ITEMS,
                params! {"board" => board, "item_uuids" => item_uuids},
            )
            .await?;
        self.genuine(board, items).await
    }

    /// What changed on a board after a cursor.
    ///
    /// # Errors
    ///
    /// Fails when the board's server refuses.
    pub async fn list_changes(&self, board: &SpaceAddress, after: i64) -> Result<BoardChanges> {
        let cursors = [BoardCursor {
            board: board.clone(),
            after,
        }];
        let changes: Vec<BoardChanges> = self
            .origin(board)
            .await?
            .call(method::BOARDS_LIST_CHANGES, params! {"cursors" => cursors})
            .await?;
        let Some(changes) = changes.into_iter().find(|c| c.board == *board) else {
            return Ok(BoardChanges {
                board: board.clone(),
                entries: vec![],
                items: vec![],
                cursor: after,
                more: false,
            });
        };
        Ok(BoardChanges {
            items: self.genuine(board, changes.items).await?,
            ..changes
        })
    }

    /// This account's votes on items.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn get_my_votes(
        &self,
        board: &SpaceAddress,
        item_uuids: &[Uuid],
    ) -> Result<Vec<BoardVote>> {
        self.origin(board)
            .await?
            .call(
                method::BOARDS_GET_MY_VOTES,
                params! {"board" => board, "item_uuids" => item_uuids},
            )
            .await
    }

    /// A page of a server's listed boards.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn list_directory(
        &self,
        domain: &str,
        query: Option<&str>,
        page: i64,
    ) -> Result<Page<BoardInfo>> {
        self.client
            .for_domain(domain)
            .await?
            .call(
                method::BOARDS_LIST_DIRECTORY,
                params! {"query" => query, "page" => page},
            )
            .await
    }

    /// Whether an item's author is proven, and its content, edit or deletion is the author's own.
    ///
    /// # Errors
    ///
    /// Fails when the account's data cannot be read.
    pub async fn verify(&self, view: &BoardItemView) -> Result<bool> {
        let status = self.status_of(view).await?;
        Ok(status.is_some_and(AuthorStatus::is_proven))
    }

    /// What is known of an item's author, `None` when the view does not hold together.
    async fn status_of(&self, view: &BoardItemView) -> Result<Option<AuthorStatus>> {
        let (item, edit) = (&view.item, view.edit.as_ref());
        // an origin that withheld an item says so; one that claims a deletion must show the author's
        let deleted = view.deleted && !view.withheld;
        if !item.verify_signature() || (deleted && edit.is_none()) {
            return Ok(None);
        }
        let content = view.content.as_ref().filter(|_| !deleted);
        if let Some(content) = content
            && (!content.media().iter().all(|f| f.is_at(&item.board))
                || !edit.unwrap_or(item).matches_content(Some(content)))
        {
            return Ok(None);
        }
        let changed = edit.filter(|_| deleted || content.is_some());
        let kind = if deleted {
            BoardItemType::Delete
        } else {
            BoardItemType::Edit
        };
        if changed.is_some_and(|e| {
            e.kind != kind
                || e.parent_uuid != Some(item.item_uuid)
                || e.board != item.board
                || e.author != item.author
                || !e.verify_signature()
        }) {
            return Ok(None);
        }
        let authors = Authors::new(self.client, &item.board);
        let mut status = authors
            .author_in(&item.author, &item.signer, item.time, &[])
            .await?;
        if let (Some(held), Some(edit)) = (status, changed) {
            status = authors
                .author_in(&edit.author, &edit.signer, edit.time, &[])
                .await?
                .map(|s| s.weaker(held));
        }
        match content {
            Some(content) => {
                self.witnessed(&item.board, status, content.log_head.as_ref())
                    .await
            }
            None => Ok(status),
        }
    }

    /// Closes the connections to the followed private boards.
    pub async fn close(&self) {
        self.close_sessions().await;
    }

    /// Forgets what is held of a server's boards after it lost its data.
    pub(crate) async fn start_over(&self, domain: &str) {
        self.close_spaces_of(domain).await;
    }

    async fn upload_media(
        origin: &SocialboxClient,
        board: &SpaceAddress,
        media: Vec<MediaFile>,
        session: Option<&Arc<PrivateSpaceSession<crate::objects::BoardRecord>>>,
    ) -> Result<Vec<Shareable>> {
        // proofs one by one, then every upload at once (the client's transfer slots bound the load), kept in order
        let mut proofs = Vec::with_capacity(media.len());
        for _ in &media {
            proofs.push(match session {
                Some(s) => Some(s.container_proof(method::FILES_CREATE).await?),
                None => None,
            });
        }
        let container = board.to_string();
        let files = origin.files();
        let uploads = media
            .iter()
            .zip(&proofs)
            .map(|((name, content_type, data), proof)| {
                files.upload_to_container(data, name, content_type, &container, proof.as_deref())
            });
        let references = futures_util::future::try_join_all(uploads).await?;
        // pictures carry their size and placeholder, so readers can lay them out and place them inline
        Ok(references
            .into_iter()
            .zip(&media)
            .map(
                |(r, (_, content_type, data))| match MediaInfo::describe(data, content_type) {
                    Some(info) => Shareable::media(r, info),
                    None => Shareable::file(r),
                },
            )
            .collect())
    }
}

impl Space for Boards<'_> {
    type Kind = BoardReplay;
    type Subscription = BoardSubscription;
    const FOLLOWED: &'static str = SUBSCRIPTIONS;
    const INVITE: InboxMessageType = InboxMessageType::BoardInvite;

    fn owner(&self) -> &SocialboxClient {
        self.client
    }
    fn spaces(&self) -> &SpacesState<BoardReplay> {
        &self.state().spaces
    }
    fn new_replay(board: &SpaceAddress) -> SpaceReplay<BoardReplay> {
        BoardReplay::new(board.clone())
    }
    async fn public_log(&self, board: &SpaceAddress, after: i64) -> Result<Vec<BoardEntry>> {
        self.origin(board)
            .await?
            .call(
                method::BOARDS_GET_LOG,
                params! {"board" => board, "after" => after},
            )
            .await
    }
    async fn public_state(&self, board: &SpaceAddress) -> Result<BoardState> {
        self.get_state(board).await
    }
    async fn known_spaces(&self) -> Result<Vec<SpaceAddress>> {
        let followed = self.list_subscriptions().await?;
        let mut known: Vec<SpaceAddress> = followed.into_iter().map(|s| s.board).collect();
        let personal = SpaceAddress::personal_board(&self.own_address()?);
        if !known.contains(&personal) {
            known.push(personal);
        }
        Ok(known)
    }
    async fn append_governance(
        &self,
        board: &SpaceAddress,
        action: Governance,
        target: Option<&PeerAddress>,
        role: Option<SpaceRole>,
        permissions: Vec<SpacePermission>,
        until: i64,
        secret: Option<Vec<u8>>,
    ) -> Result<BoardState> {
        let change = BoardChange {
            role,
            permissions,
            until,
            ..BoardChange::of(action.into(), target)
        };
        self.append_private_with(board, change, secret).await
    }
    async fn append_public(
        &self,
        board: &SpaceAddress,
        action: Governance,
        target: Option<&PeerAddress>,
        role: Option<SpaceRole>,
        permissions: Vec<SpacePermission>,
        until: i64,
    ) -> Result<()> {
        let change = BoardChange {
            role,
            permissions,
            until,
            ..BoardChange::of(action.into(), target)
        };
        self.append(board, change).await.map(drop)
    }
    fn rekey_entry(
        &self,
        board: &SpaceAddress,
        state: &BoardState,
        epoch_keys: Vec<u8>,
    ) -> Result<BoardEntry> {
        let entry = BoardEntry::create_committed(
            board,
            Some(state),
            BoardEntryType::Rekey,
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
    fn keeps_history(_: &BoardState) -> bool {
        true
    }
    fn invite_content(&self, invite: PrivateInvite) -> Result<BTreeMap<String, Value>> {
        to_map(&BoardInvite {
            board: invite.space,
            nonce: Some(invite.nonce),
            secrets: invite.secrets,
            host_keys: invite.host_keys,
            log_head: invite.log_head,
            role: Some(invite.role),
            owner_secret: None,
            permissions: invite.permissions,
        })
    }
    fn read_private_invite(&self, message: &OpenedMessage) -> Option<PrivateInvite> {
        self.open_invite(message).ok()
    }
    fn joined_with(
        board: &SpaceAddress,
        nonce: &Bytes,
        log_head: Option<AccountLogHead>,
        secrets: Vec<SpaceSecrets>,
    ) -> Result<BoardSubscription> {
        Ok(BoardSubscription {
            board: board.clone(),
            kind: BoardType::Private,
            added: now_ms(),
            log_head,
            nonce: Some(nonce.clone()),
            secrets,
            owner_secret: None,
        })
    }
}

/// A change to a board's log.
#[derive(Debug, Clone)]
pub struct BoardChange {
    /// What the entry does.
    pub kind: BoardEntryType,
    /// Whom it acts on.
    pub target: Option<PeerAddress>,
    /// The role given or offered.
    pub role: Option<SpaceRole>,
    /// The permissions given or offered to an administrator.
    pub permissions: Vec<SpacePermission>,
    /// The new settings.
    pub settings: Option<BoardSettings>,
    /// The item it acts on. Its author becomes the target when none is given.
    pub item: Option<Uuid>,
    /// When a ban or mute ends, 0 for never.
    pub until: i64,
}

impl BoardChange {
    /// A change of a type, to an account or to the whole board.
    #[must_use]
    pub fn of(kind: BoardEntryType, target: Option<&PeerAddress>) -> Self {
        Self {
            kind,
            target: target.cloned(),
            role: None,
            permissions: vec![],
            settings: None,
            item: None,
            until: 0,
        }
    }
}

#[cfg(test)]
mod live_tests {
    use super::*;
    use crate::encoding::Value;
    use crate::objects::BoardChanges;
    use crate::objects::UpdatePage;

    fn page(stream: &str, items: Vec<Value>) -> UpdatePage {
        serde_json::from_value(serde_json::json!({ "stream": stream, "cursor": 3 }))
            .map(|mut p: UpdatePage| {
                p.items = items;
                p
            })
            .unwrap()
    }

    #[test]
    fn a_public_page_decodes_to_changes_and_a_private_one_signals() {
        let changes = BoardChanges {
            board: SpaceAddress::parse("!coffee@coffee.com").unwrap(),
            entries: vec![],
            items: vec![],
            cursor: 3,
            more: false,
        };
        let value = crate::encoding::to_value(&changes).unwrap();
        match live_event(page("!coffee@coffee.com", vec![value])) {
            Some(BoardLiveEvent::Changes(decoded)) => assert_eq!(decoded.cursor, 3),
            other => panic!("expected changes, got {other:?}"),
        }
        let private = format!("!{}@coffee.com", "ab".repeat(32));
        assert!(matches!(
            live_event(page(&private, vec![Value::Nil])),
            Some(BoardLiveEvent::Changed(_))
        ));
        assert!(live_event(page("!coffee@coffee.com", vec![])).is_none());
        assert!(live_event(page("!coffee@coffee.com", vec![Value::Nil])).is_none());
    }

    #[test]
    fn only_the_origins_unsealed_call_signal_prompts_a_call_read() {
        let signal = |kind: &str, sealed: Option<Bytes>| {
            let mut p = page("!coffee@coffee.com", vec![]);
            p.signal = Some(crate::objects::ChatSignal {
                chat: p.stream.clone(),
                from: None,
                kind: kind.to_owned(),
                sealed,
            });
            p
        };
        assert!(matches!(
            live_event(signal("call", None)),
            Some(BoardLiveEvent::Call(_))
        ));
        assert!(live_event(signal("call", Some(Bytes(b"x".to_vec())))).is_none());
        assert!(live_event(signal("typing", None)).is_none());
    }
}
