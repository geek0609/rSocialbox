//! Hotlinks: finds them in text and resolves them (accounts, spaces, items, files) to what their origin verifiably
//! holds.
//!
//! Resolving tells the origin this account looked, so applications resolve only what they show.

use crate::client::spaces::SpaceMethods;
use crate::client::{PrivateBoardView, PrivateChatView, SocialboxClient};
use crate::error::{Error, Result, StandardError};
use crate::objects::{
    Address, BoardInfo, BoardItemView, ChatInfo, ChatMessageView, FileReference, Hotlink,
    HotlinkType, Peer, SpaceAddress, SpaceType,
};
use uuid::Uuid;

/// A hotlink and what it names, verified.
///
/// The field of the hotlink's type is set: `peer` for an account, `board` or `chat` for a space, `board_item` or
/// `chat_message` for an item, and `file` for a file, with the item that carries it when one does.
#[derive(Debug, Clone)]
pub struct ResolvedLink {
    /// The hotlink resolved.
    pub link: Hotlink,
    /// The account it names, when it names one.
    pub peer: Option<Peer>,
    /// The board it names, when it names one.
    pub board: Option<BoardInfo>,
    /// The group chat it names, when it names one.
    pub chat: Option<ChatInfo>,
    /// The board item, or the one a board's file was found in.
    pub board_item: Option<BoardItemView>,
    /// The chat message, or the one a chat's file was found in.
    pub chat_message: Option<ChatMessageView>,
    /// The file with its key.
    pub file: Option<FileReference>,
}

impl ResolvedLink {
    fn new(link: &Hotlink) -> Self {
        Self {
            link: link.clone(),
            peer: None,
            board: None,
            chat: None,
            board_item: None,
            chat_message: None,
            file: None,
        }
    }
}

/// The hotlink methods.
#[derive(Debug)]
pub struct Links<'a> {
    pub(crate) client: &'a SocialboxClient,
}

impl Links<'_> {
    /// The hotlinks of a text, in order and each once, without contacting anyone.
    #[must_use]
    pub fn find(&self, text: &str) -> Vec<Hotlink> {
        Hotlink::find(text)
    }

    /// Resolves a hotlink (`None`: the origin no longer holds it, or it does not check out). A private space this
    /// account is no member of is `Forbidden`. Accounts that are not contacts, public boards and public chats are asked
    /// for anonymously, through the proxy when the home server runs it. Clients resolve cards of the content's own
    /// origin when they show it, and any other only when the user taps it, at most
    /// [`constant::MAX_RESOLVES_PER_CONTENT`](crate::protocol::constant::MAX_RESOLVES_PER_CONTENT) for one piece of
    /// content.
    ///
    /// # Errors
    ///
    /// Fails when the hotlink's origin cannot be reached; a hotlink that does not check out is `None`, not an error.
    pub async fn resolve(&self, link: &Hotlink) -> Result<Option<ResolvedLink>> {
        let resolved = ResolvedLink::new(link);
        match (link.kind(), link.target()) {
            (HotlinkType::Account, Address::Peer(peer)) => {
                // a known account that moved resolves where it lives now; an unknown one's old server answers moved_to
                let target = self.client.contacts().current_address(peer).await?;
                // only contacts, whose passes the lookup needs, are asked for as this account, so a card tells nobody else who read it
                let mut peer = if self.client.contacts().get(&target).await?.is_some() {
                    self.client.resolve_peer(&target).await?
                } else {
                    self.client
                        .anonymous_of(target.domain())
                        .await?
                        .resolve_peer(&target)
                        .await?
                };
                if let Some(moved_to) = peer.moved_to.clone() {
                    // followed only when the new address's log held the old one, so an old server cannot send readers elsewhere
                    if !self
                        .client
                        .contacts()
                        .resolve(&moved_to)
                        .await?
                        .is_known_address(&peer.address)
                    {
                        return Ok(None);
                    }
                    peer = self.client.resolve_peer(&moved_to).await?;
                }
                Ok(Some(ResolvedLink {
                    peer: Some(peer),
                    ..resolved
                }))
            }
            (HotlinkType::Board, Address::Space(board)) => {
                let info = if board.is_private() {
                    let state = self.private_board(board).await?.state;
                    BoardInfo {
                        board: board.clone(),
                        kind: state.kind,
                        log_head: state.head(),
                        owner: state.membership.owner.clone(),
                        admins: state.membership.admins.len() as i32,
                        settings: state.settings,
                        posts: 0,
                        created: 0,
                        deleted: state.deleted,
                    }
                } else {
                    self.client
                        .anonymous_of(board.domain())
                        .await?
                        .boards()
                        .resolve(board)
                        .await?
                };
                Ok((!info.deleted).then_some(ResolvedLink {
                    board: Some(info),
                    ..resolved
                }))
            }
            (HotlinkType::Chat, Address::Space(chat)) => {
                let info = if chat.is_private() {
                    let state = self.private_chat(chat).await?.state;
                    ChatInfo {
                        chat: chat.clone(),
                        log_head: state.head(),
                        owner: state.membership.owner.clone(),
                        admins: state.membership.admins.len() as i32,
                        members: state.membership.members.len() as i64,
                        seq: state.seq,
                        settings: state.settings,
                        created: 0,
                        deleted: state.deleted,
                    }
                } else {
                    self.client
                        .anonymous_of(chat.domain())
                        .await?
                        .chats()
                        .resolve(chat)
                        .await?
                };
                Ok((!info.deleted).then_some(ResolvedLink {
                    chat: Some(info),
                    ..resolved
                }))
            }
            (HotlinkType::Item, Address::Space(space)) => {
                let Some(id) = link.item_uuid() else {
                    return Ok(None);
                };
                Ok(match space.kind() {
                    SpaceType::Board => self.post(space, id).await?.map(|v| ResolvedLink {
                        board_item: Some(v),
                        ..resolved
                    }),
                    SpaceType::Chat => self.message(space, id).await?.map(|v| ResolvedLink {
                        chat_message: Some(v),
                        ..resolved
                    }),
                })
            }
            (HotlinkType::File, _) => self.resolve_file(link).await,
            _ => Err(Error::protocol(
                StandardError::InvalidAddress,
                "Unsupported hotlink",
            )),
        }
    }

    /// Resolves a hotlink's text.
    ///
    /// # Errors
    ///
    /// Fails when the text is not a hotlink, or as [`Self::resolve`] does.
    pub async fn resolve_str(&self, link: &str) -> Result<Option<ResolvedLink>> {
        self.resolve(&Hotlink::parse(link)?).await
    }

    /// A file's key comes from a reference this account holds, from the item of a space that carries the file; a hotlink
    /// never carries one.
    async fn resolve_file(&self, link: &Hotlink) -> Result<Option<ResolvedLink>> {
        let location = link.target();
        let Some(file_uuid) = link.file_uuid() else {
            return Ok(None);
        };
        if let Some(entry) = self
            .client
            .files()
            .get_entry(location.domain(), &file_uuid)
            .await?
            && entry.reference.is_at(location)
        {
            return Ok(Some(ResolvedLink {
                file: Some(entry.reference),
                ..ResolvedLink::new(link)
            }));
        }
        match location {
            Address::Space(space) if space.is_private() => self.private_file(link, space).await,
            Address::Space(space) => self.public_file(link, space, file_uuid).await,
            // an account's file is readable only with a reference this account holds
            Address::Peer(_) => Ok(None),
        }
    }

    /// Finds a public space's file through the items its origin says carry it, each verified, so the origin cannot
    /// hand out a key of its own.
    async fn public_file(
        &self,
        link: &Hotlink,
        space: &SpaceAddress,
        file_uuid: Uuid,
    ) -> Result<Option<ResolvedLink>> {
        let info = self
            .client
            .for_domain(space.domain())
            .await?
            .files()
            .get_info(&file_uuid)
            .await?;
        if info.container.as_deref() != Some(space.to_string().as_str()) {
            return Ok(None);
        }
        for item in info.items.unwrap_or_default() {
            let found = match space.kind() {
                SpaceType::Board => self.post(space, item).await?.and_then(|v| in_post(link, v)),
                SpaceType::Chat => self
                    .message(space, item)
                    .await?
                    .and_then(|v| in_message(link, v)),
            };
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }

    /// Finds a private space's file among its items, read with the member's keys, so the origin never learns which.
    async fn private_file(
        &self,
        link: &Hotlink,
        space: &SpaceAddress,
    ) -> Result<Option<ResolvedLink>> {
        Ok(match space.kind() {
            SpaceType::Board => self
                .private_board(space)
                .await?
                .items
                .into_iter()
                .filter(|v| !v.deleted && !v.removed)
                .find_map(|v| in_post(link, v)),
            SpaceType::Chat => self
                .private_chat(space)
                .await?
                .messages
                .into_iter()
                .filter(|v| !v.deleted && !v.removed)
                .find_map(|v| in_message(link, v)),
        })
    }

    /// A board's post or comment, verified; `None` if gone.
    async fn post(&self, board: &SpaceAddress, id: Uuid) -> Result<Option<BoardItemView>> {
        let boards = self.client.boards();
        let view = if board.is_private() {
            // read with the member's keys and replayed with the board's rules, so it is verified already
            self.private_board(board)
                .await?
                .items
                .into_iter()
                .find(|v| v.item.item_uuid == id)
        } else {
            match boards
                .get_items(board, &[id])
                .await?
                .into_iter()
                .find(|v| v.item.item_uuid == id && v.item.board == *board)
            {
                Some(v) if boards.verify(&v).await? => Some(v),
                _ => None,
            }
        };
        Ok(view.filter(|v| !v.deleted && !v.removed))
    }

    /// A group chat's message, verified; `None` if gone.
    async fn message(&self, chat: &SpaceAddress, id: Uuid) -> Result<Option<ChatMessageView>> {
        let chats = self.client.chats();
        let view = if chat.is_private() {
            self.private_chat(chat)
                .await?
                .messages
                .into_iter()
                .find(|v| v.message_uuid() == Some(id))
        } else {
            chats
                .get_messages(chat, &[id])
                .await?
                .into_iter()
                .find(|v| {
                    let named = v.message.as_ref().map(|m| &m.chat);
                    v.message_uuid() == Some(id) && named == Some(&chat.to_string())
                })
        };
        Ok(view.filter(|v| !v.deleted && !v.removed))
    }

    async fn private_board(&self, board: &SpaceAddress) -> Result<PrivateBoardView> {
        let boards = self.client.boards();
        require_member(
            boards
                .list_subscriptions()
                .await?
                .iter()
                .any(|s| s.board == *board && s.nonce.is_some()),
            board,
        )?;
        boards.read_private(board).await
    }

    async fn private_chat(&self, chat: &SpaceAddress) -> Result<PrivateChatView> {
        let chats = self.client.chats();
        require_member(
            chats
                .list_subscriptions()
                .await?
                .iter()
                .any(|s| s.chat == *chat && s.nonce.is_some()),
            chat,
        )?;
        chats.read_private(chat).await
    }
}

fn require_member(member: bool, space: &SpaceAddress) -> Result<()> {
    if member {
        Ok(())
    } else {
        Err(Error::protocol(
            StandardError::Forbidden,
            format!("This account is not a member of {space}"),
        ))
    }
}

/// The reference that is the hotlink's file at the hotlink's location.
fn matching(references: Vec<&FileReference>, link: &Hotlink) -> Option<FileReference> {
    references
        .into_iter()
        .find(|r| Some(r.file_uuid) == link.file_uuid() && r.is_at(link.target()))
        .cloned()
}

fn in_post(link: &Hotlink, view: BoardItemView) -> Option<ResolvedLink> {
    let file = matching(view.content.as_ref()?.media(), link)?;
    Some(ResolvedLink {
        file: Some(file),
        board_item: Some(view),
        ..ResolvedLink::new(link)
    })
}

fn in_message(link: &Hotlink, view: ChatMessageView) -> Option<ResolvedLink> {
    let file = matching(view.content.as_ref()?.files(), link)?;
    Some(ResolvedLink {
        file: Some(file),
        chat_message: Some(view),
        ..ResolvedLink::new(link)
    })
}
