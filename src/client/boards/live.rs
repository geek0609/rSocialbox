//! Following boards live.

use super::Boards;
use crate::client::spaces::PrivateSpaces;
use crate::crypto::spaces as space_crypto;
use crate::error::Result;
use crate::objects::{BoardChanges, ChatSignal, SpaceAddress, UpdatePage};
use std::collections::BTreeMap;
use std::sync::Arc;

/// What a live board subscription delivers.
#[derive(Debug, Clone)]
pub enum BoardLiveEvent {
    /// A public board's new or changed items and log entries.
    Changes(BoardChanges),
    /// A private board changed; its records are sealed, so read it again with [`Boards::read_private`].
    Changed(SpaceAddress),
    /// A board's stream started over: read it again.
    Reset(SpaceAddress),
    /// A board's call started, ended or changed: read it again with [`crate::client::P2p::get_call`].
    Call(SpaceAddress),
}

/// Live updates of a set of boards, from every server they live on.
pub struct BoardLiveStream {
    pub(super) rx: tokio::sync::mpsc::UnboundedReceiver<BoardLiveEvent>,
    pub(super) tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl std::fmt::Debug for BoardLiveStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoardLiveStream").finish_non_exhaustive()
    }
}

impl BoardLiveStream {
    /// The next update; `None` once every stream stopped.
    pub async fn next(&mut self) -> Option<BoardLiveEvent> {
        self.rx.recv().await
    }
}

impl Drop for BoardLiveStream {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// The event a board stream's page makes: decoded changes for a public board, a signal for a private one.
pub(crate) fn live_event(page: UpdatePage) -> Option<BoardLiveEvent> {
    let board = SpaceAddress::parse(&page.stream).ok()?;
    if page.signal.as_ref().is_some_and(ChatSignal::is_call) {
        return Some(BoardLiveEvent::Call(board));
    }
    if page.items.is_empty() {
        return None;
    }
    if board.is_private() {
        return Some(BoardLiveEvent::Changed(board));
    }
    // a page that doesn't decode is skipped; the next one (or a reset) brings the board up to date
    let changes: BoardChanges = crate::encoding::from_value(page.items.into_iter().next()?).ok()?;
    Some(BoardLiveEvent::Changes(changes))
}

impl Boards<'_> {
    /// Follows boards live; each server's streams resume after reconnects.
    ///
    /// # Errors
    ///
    /// Fails when a private board's session or a server's client cannot be opened.
    pub async fn subscribe_live(&self, boards: &[SpaceAddress]) -> Result<BoardLiveStream> {
        use crate::client::updates::{StreamList, StreamTarget};
        use crate::client::{StreamProver, StreamUpdate, UpdateStream};
        let mut targets: Vec<StreamTarget> = Vec::new();
        let mut public: BTreeMap<String, StreamList> = BTreeMap::new();
        for board in boards {
            if !board.is_private() {
                public
                    .entry(board.domain().to_owned())
                    .or_default()
                    .push((board.to_string(), None));
                continue;
            }
            let session = self.private_session(board).await?;
            let client = session.client().await?;
            let prover: StreamProver = Arc::new(move |stream: String, method: &'static str| {
                let session = session.clone();
                Box::pin(async move {
                    session
                        .proof(method, &space_crypto::digest_container(&stream), false)
                        .await
                        .map(Some)
                })
            });
            targets.push(StreamTarget {
                client,
                streams: vec![(board.to_string(), None)],
                prover: Some(prover),
            });
        }
        for (domain, streams) in public {
            let client = self.client.for_domain(&domain).await?;
            targets.push(StreamTarget {
                client,
                streams,
                prover: None,
            });
        }
        let (out, rx) = tokio::sync::mpsc::unbounded_channel();
        let tasks = targets
            .into_iter()
            .map(
                |StreamTarget {
                     client: target,
                     streams,
                     prover,
                 }| {
                    let mut updates = UpdateStream::start_proved(&target, streams, prover);
                    let (client, out) = (self.client.clone(), out.clone());
                    tokio::spawn(async move {
                        while let Some(update) = updates.next().await {
                            let event = match update {
                                StreamUpdate::Page(page)
                                    if page
                                        .signal
                                        .as_ref()
                                        .is_some_and(|s| s.kind == ChatSignal::ENDED) =>
                                {
                                    // the origin ended the subscription: the space's keys were replaced
                                    if let Ok(board) = SpaceAddress::parse(&page.stream) {
                                        let _ = client.boards().private_state(&board).await;
                                        updates.resubscribe();
                                    }
                                    None
                                }
                                StreamUpdate::Page(page) => live_event(page),
                                StreamUpdate::Reset(stream) => {
                                    SpaceAddress::parse(&stream).ok().map(BoardLiveEvent::Reset)
                                }
                                StreamUpdate::Event(_) => None,
                            };
                            if let Some(event) = event
                                && out.send(event).is_err()
                            {
                                return;
                            }
                        }
                    })
                },
            )
            .collect();
        Ok(BoardLiveStream { rx, tasks })
    }
}
