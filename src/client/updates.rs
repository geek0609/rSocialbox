//! Update streams: polling, pushed subscriptions and a follower that keeps every stream's position.

use crate::encoding::from_value;
use crate::error::{Error, Result, StandardError};
use crate::locks::Lock;
use crate::objects::{
    ChatSignal, Event, EventType, SpaceProof, UpdateBatch, UpdateCursor, UpdatePage,
    UpdateSelection, stream,
};
use crate::protocol::{constant, method};
use crate::{BoxFuture, SocialboxClient, params};
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, mpsc};

/// How long an HTTP request is held open for pushes.
pub const PUSH_WAIT: Duration = Duration::from_secs(25);
const ERROR_DELAY_MS: u64 = 5_000;
const WATCHDOG_INTERVAL: Duration = Duration::from_secs(60);

/// The updates methods of a client.
#[derive(Debug, Clone, Copy)]
pub struct Updates<'a> {
    pub(crate) client: &'a SocialboxClient,
}

impl Updates<'_> {
    /// `updatesPoll`: what the streams hold after their positions, at once.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn poll(
        &self,
        streams: &[UpdateCursor],
        types: Option<&[String]>,
        limit: Option<i64>,
    ) -> Result<UpdateBatch> {
        self.client
            .call(
                method::UPDATES_POLL,
                params! {"streams" => streams, "types" => types, "limit" => limit},
            )
            .await
    }

    /// `updatesSet`: the streams and types pushed to this session.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn set(&self, streams: &[String], types: &[String]) -> Result<UpdateSelection> {
        self.client
            .call(
                method::UPDATES_SET,
                params! {"streams" => streams, "types" => types},
            )
            .await
    }

    /// `updatesSubscribe`: pushes the streams' new pages to this client's update listener (every transport; over HTTP
    /// they arrive while [`SocialboxClient::await_pushes`] holds a request open).
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn subscribe(
        &self,
        streams: &[UpdateCursor],
        types: Option<&[String]>,
    ) -> Result<UpdateBatch> {
        let params =
            params! {"listener" => crate::rpc::listener(), "streams" => streams, "types" => types};
        self.client.call(method::UPDATES_SUBSCRIBE, params).await
    }

    /// `updatesUnsubscribe`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn unsubscribe(&self, streams: &[String]) -> Result<bool> {
        self.client
            .call_bool(method::UPDATES_UNSUBSCRIBE, params! {"streams" => streams})
            .await
    }
}

/// What an [`UpdateStream`] delivers.
#[derive(Debug, Clone)]
pub enum StreamUpdate {
    /// New items of a stream (or a chat signal).
    Page(UpdatePage),
    /// An account event (from the `account` stream).
    Event(Event),
    /// A stream started over: whatever was derived from it must be read again.
    Reset(String),
}

#[derive(Debug, Default)]
struct Follow {
    cursors: Vec<(String, Option<i64>)>,
    behind: BTreeSet<String>,
    subscribed: Option<u64>,
    /// How often a new subscription was asked for: one that comes while another is under way is not covered by it.
    additions: u64,
}

impl Follow {
    /// Drops the account's own streams the server does not offer.
    fn prune(&mut self, offered: &[String]) {
        self.cursors
            .retain(|(s, _)| !OWN.contains(&s.as_str()) || offered.contains(s));
    }

    fn cursor(&self, stream: &str) -> Option<Option<i64>> {
        self.cursors
            .iter()
            .find(|(s, _)| s == stream)
            .map(|(_, c)| *c)
    }

    fn set(&mut self, stream: &str, cursor: i64) {
        if let Some(entry) = self.cursors.iter_mut().find(|(s, _)| s == stream) {
            entry.1 = Some(cursor);
        }
    }

    /// Subscribes every stream on the next round.
    fn subscribe_again(&mut self) {
        self.subscribed = None;
        self.additions += 1;
    }

    /// Notes a subscription that was begun at `additions`, unless another was asked for since.
    fn subscribed(&mut self, generation: u64, additions: u64) {
        if self.additions == additions {
            self.subscribed = Some(generation);
        }
    }

    fn list(&self, only: Option<&str>) -> Vec<UpdateCursor> {
        self.cursors
            .iter()
            .filter(|(s, c)| c.is_some() && only.is_none_or(|o| o == s))
            .map(|(s, c)| UpdateCursor::of(s, *c))
            .collect()
    }
}

/// The account's own streams that depend on what its server offers.
const OWN: [&str; 4] = [stream::INBOX, stream::ALERTS, stream::DIRECT, stream::P2P];

/// Streams by name, each with the sequence to resume after (`None`: from the start).
pub type StreamList = Vec<(String, Option<i64>)>;

/// Opens the client of a server whose streams are followed.
pub(crate) type StreamOpener =
    Box<dyn Fn() -> BoxFuture<'static, Result<SocialboxClient>> + Send + Sync>;

/// A server and the streams followed on it, with the prover for streams of private spaces.
pub(crate) struct StreamTarget {
    pub(crate) open: StreamOpener,
    pub(crate) streams: StreamList,
    pub(crate) prover: Option<StreamProver>,
}

impl StreamTarget {
    /// Follows the streams once the server answers, trying until it does. Returns the streams that have to be read
    /// again too, as they may have missed something while it did not.
    pub(crate) async fn start(self) -> (UpdateStream, Vec<String>) {
        let mut failures = 0;
        loop {
            match (self.open)().await {
                Ok(client) => {
                    let names = self.streams.iter().map(|(s, _)| s.clone());
                    let missed = names.filter(|_| failures > 0).collect();
                    let updates = UpdateStream::start_proved(&client, self.streams, self.prover);
                    return (updates, missed);
                }
                Err(e) => {
                    failures += 1;
                    tracing::warn!("live updates wait for a server that cannot be reached: {e}");
                    tokio::time::sleep(Duration::from_millis(backoff(failures))).await;
                }
            }
        }
    }
}

/// How long to wait after a number of failures in a row, in milliseconds.
fn backoff(failures: u32) -> u64 {
    60_000.min(ERROR_DELAY_MS << (failures - 1).min(4))
}

/// Proves access to a stream for a method (private spaces' streams); `None` for streams that need no proof.
pub type StreamProver = Arc<
    dyn Fn(String, &'static str) -> BoxFuture<'static, Result<Option<SpaceProof>>> + Send + Sync,
>;

struct Shared {
    client: SocialboxClient,
    prover: Option<StreamProver>,
    follow: Mutex<Follow>,
    wake: Notify,
    out: mpsc::UnboundedSender<StreamUpdate>,
}

/// Follows update streams from their positions: pushed pages (with a catch-up watchdog), over HTTP while a request is
/// held open for them. Every page is applied in order exactly once; gaps are read again.
pub struct UpdateStream {
    shared: Arc<Shared>,
    rx: mpsc::UnboundedReceiver<StreamUpdate>,
    task: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for UpdateStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateStream").finish_non_exhaustive()
    }
}

impl UpdateStream {
    /// The account's own streams the server offers.
    #[must_use]
    pub fn own_streams(client: &SocialboxClient) -> Vec<String> {
        // offline nobody knows what the server offers; the first round online drops what it does not
        let server = client.server();
        let runs = |set| server.as_ref().is_none_or(|s| s.info.supports(set));
        let mut streams = vec![stream::ACCOUNT.to_owned(), stream::SYNC.to_owned()];
        if runs("inbox") {
            streams.extend([stream::INBOX.to_owned(), stream::ALERTS.to_owned()]);
        }
        if runs("chats") {
            streams.push(stream::DIRECT.into());
        }
        if runs("p2p") {
            streams.push(stream::P2P.into());
        }
        streams
    }

    /// Starts following streams (a `None` position starts from where the stream stands now).
    #[must_use]
    pub fn start(client: &SocialboxClient, streams: Vec<(String, Option<i64>)>) -> Self {
        Self::start_proved(client, streams, None)
    }

    /// Starts following streams whose cursors carry proofs (private spaces).
    #[must_use]
    pub fn start_proved(
        client: &SocialboxClient,
        streams: Vec<(String, Option<i64>)>,
        prover: Option<StreamProver>,
    ) -> Self {
        let (out, rx) = mpsc::unbounded_channel();
        let shared = Arc::new(Shared {
            client: client.clone(),
            prover,
            follow: Mutex::new(Follow {
                cursors: streams,
                ..Default::default()
            }),
            wake: Notify::new(),
            out,
        });
        let task = tokio::spawn(run(shared.clone()));
        Self { shared, rx, task }
    }

    /// The next update; `None` once stopped.
    pub async fn next(&mut self) -> Option<StreamUpdate> {
        self.rx.recv().await
    }

    /// How far a stream was read, `None` when it is not followed.
    #[must_use]
    pub fn cursor(&self, stream: &str) -> Option<i64> {
        self.shared.follow.locked().cursor(stream).flatten()
    }

    /// Every position (to resume later).
    #[must_use]
    pub fn cursors(&self) -> HashMap<String, i64> {
        self.shared
            .follow
            .locked()
            .cursors
            .iter()
            .filter_map(|(s, c)| c.map(|c| (s.clone(), c)))
            .collect()
    }

    /// Follows another stream from `after` (`None`: from where it stands).
    pub fn follow(&self, stream: &str, after: Option<i64>) {
        let mut follow = self.shared.follow.locked();
        if follow.cursor(stream).is_none() {
            follow.cursors.push((stream.into(), after));
            // on a streaming connection the new stream is subscribed on the next round
            follow.subscribe_again();
            self.shared.wake.notify_one();
        }
    }

    /// Stops following a stream.
    pub fn unfollow(&self, stream: &str) {
        self.shared
            .follow
            .locked()
            .cursors
            .retain(|(s, _)| s != stream);
    }

    /// Subscribes every stream again, with new proofs.
    pub(crate) fn resubscribe(&self) {
        self.shared.follow.locked().subscribe_again();
        self.shared.wake.notify_one();
    }

    /// Stops following every stream.
    pub fn close(&self) {
        self.task.abort();
    }
}

impl Drop for UpdateStream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn proved(
    shared: &Shared,
    mut cursors: Vec<UpdateCursor>,
    method: &'static str,
) -> Result<Vec<UpdateCursor>> {
    if let Some(prover) = &shared.prover {
        for cursor in &mut cursors {
            cursor.proof = prover(cursor.stream.clone(), method).await?;
        }
    }
    Ok(cursors)
}

fn chunks(cursors: Vec<UpdateCursor>) -> Vec<Vec<UpdateCursor>> {
    cursors
        .chunks(constant::UPDATES_MAX_STREAMS)
        .map(<[UpdateCursor]>::to_vec)
        .collect()
}

async fn run(shared: Arc<Shared>) {
    let client = shared.client.clone();
    let mut pushed = client.subscribe_events();
    let mut failures = 0u32;
    let mut pruned = false;
    loop {
        let round: Result<()> = async {
            if !client.is_connected() && !client.reconnect().await {
                return Err(Error::protocol(
                    StandardError::ServerUnavailable,
                    "not connected",
                ));
            }
            if !pruned {
                let offered = UpdateStream::own_streams(&client);
                shared.follow.locked().prune(&offered);
                pruned = true;
            }
            let streaming = client.transport_type().is_streaming();
            let additions = shared.follow.locked().additions;
            learn_positions(&shared).await?;
            let generation = client.connection_generation();
            if shared.follow.locked().subscribed != Some(generation) {
                // a new RPC state knows nothing of this follower: subscribe from where every stream stands
                let list = shared.follow.locked().list(None);
                for part in chunks(proved(&shared, list, method::UPDATES_SUBSCRIBE).await?) {
                    client.updates().subscribe(&part, None).await?;
                }
                shared.follow.locked().subscribed(generation, additions);
            }
            let only = {
                let mut f = shared.follow.locked();
                let only = (f.behind.len() == 1)
                    .then(|| f.behind.iter().next().cloned())
                    .flatten();
                f.behind.clear();
                only
            };
            catch_up(&shared, only.as_deref()).await?;
            failures = 0;
            // wait for a push, a wake-up (gap, new stream) or the watchdog; over HTTP a held request carries the pushes
            let deadline = tokio::time::sleep(WATCHDOG_INTERVAL);
            tokio::pin!(deadline);
            let held = async {
                if streaming {
                    std::future::pending::<Result<()>>().await
                } else {
                    client.await_pushes(PUSH_WAIT).await
                }
            };
            tokio::pin!(held);
            let mut held_result = Ok(());
            loop {
                tokio::select! {
                    _ = &mut deadline => break,
                    _ = shared.wake.notified() => break,
                    result = &mut held => {
                        held_result = result;
                        break;
                    }
                    page = pushed.recv() => match page {
                        Ok(page) => {
                            if on_pushed(&shared, page) {
                                break;
                            }
                        }
                        // pushes were lost (Lagged): the catch-up reads them
                        Err(_) => break,
                    },
                }
            }
            // the pushes a held request brought are already queued; the next round takes them
            held_result
        }
        .await;
        if let Err(e) = round {
            if shared.out.is_closed() {
                return;
            }
            if shared.prover.is_some() && e.is(StandardError::AccessInvalid) {
                // the spaces' keys were replaced; the reader learns the new ones before the next round
                for cursor in shared.follow.locked().list(None) {
                    let _ = shared.out.send(StreamUpdate::Page(ended(cursor.stream)));
                }
            }
            failures += 1;
            // a server that says when to come back is believed (within reason); otherwise wait longer each time
            let suggested = e
                .retry_after()
                .map_or(ERROR_DELAY_MS, |s| (s * 1000).clamp(250, 60_000));
            tokio::time::sleep(Duration::from_millis(suggested.max(backoff(failures)))).await;
        }
        if shared.out.is_closed() {
            return;
        }
    }
}

fn ended(stream: String) -> UpdatePage {
    UpdatePage {
        signal: Some(ChatSignal {
            chat: stream.clone(),
            from: None,
            kind: ChatSignal::ENDED.into(),
            sealed: None,
        }),
        stream,
        ..Default::default()
    }
}

async fn learn_positions(shared: &Shared) -> Result<()> {
    let unknown: Vec<UpdateCursor> = shared
        .follow
        .locked()
        .cursors
        .iter()
        .filter(|(_, c)| c.is_none())
        .map(|(s, _)| UpdateCursor::of(s, None))
        .collect();
    if unknown.is_empty() {
        return Ok(());
    }
    for part in chunks(proved(shared, unknown, method::UPDATES_POLL).await?) {
        for page in shared
            .client
            .updates()
            .poll(&part, None, None)
            .await?
            .streams
        {
            let mut f = shared.follow.locked();
            if f.cursor(&page.stream) == Some(None) {
                f.set(&page.stream, page.cursor);
            }
        }
    }
    Ok(())
}

/// Takes a pushed page; true when the stream fell behind and must be read again.
fn on_pushed(shared: &Shared, page: UpdatePage) -> bool {
    let gap = {
        let f = shared.follow.locked();
        let Some(Some(cursor)) = f.cursor(&page.stream) else {
            return false;
        };
        if page.signal.is_some() {
            drop(f);
            let _ = shared.out.send(StreamUpdate::Page(page));
            return false;
        }
        if page.cursor <= cursor && !page.reset {
            return false;
        }
        page.after != cursor && !page.reset
    };
    if gap {
        shared.follow.locked().behind.insert(page.stream);
        return true;
    }
    apply(shared, page);
    !shared.follow.locked().behind.is_empty()
}

async fn catch_up(shared: &Shared, only: Option<&str>) -> Result<()> {
    loop {
        let list = shared.follow.locked().list(only);
        let mut more = false;
        for part in chunks(proved(shared, list, method::UPDATES_POLL).await?) {
            for page in shared
                .client
                .updates()
                .poll(&part, None, None)
                .await?
                .streams
            {
                more |= page.more;
                apply(shared, page);
            }
        }
        if !more {
            return Ok(());
        }
    }
}

fn apply(shared: &Shared, page: UpdatePage) {
    let mut f = shared.follow.locked();
    let Some(Some(cursor)) = f.cursor(&page.stream) else {
        return;
    };
    if page.reset {
        f.set(&page.stream, page.cursor);
        drop(f);
        if page.stream == stream::SYNC {
            shared.client.sync().invalidate();
        }
        let _ = shared.out.send(StreamUpdate::Reset(page.stream));
        return;
    }
    if page.cursor <= cursor {
        return;
    }
    if page.after != cursor {
        // it overlaps what was applied (a poll that raced a push) or skips ahead: read the stream again
        f.behind.insert(page.stream);
        shared.wake.notify_one();
        return;
    }
    f.set(&page.stream, page.cursor);
    drop(f);
    if page.items.is_empty() {
        return;
    }
    if page.stream == stream::SYNC {
        shared.client.sync().invalidate();
    }
    if page.stream == stream::ACCOUNT {
        for item in &page.items {
            let Ok(event) = from_value::<Event>(item.clone()) else {
                continue;
            };
            // an event of a newer server moves the position past it, and nobody is told
            if event.id <= cursor || event.kind == EventType::Unknown {
                continue;
            }
            let _ = shared.out.send(StreamUpdate::Event(event));
        }
    }
    let _ = shared.out.send(StreamUpdate::Page(page));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streams_the_server_lacks_are_dropped() {
        let all = [
            stream::ACCOUNT,
            stream::ALERTS,
            stream::P2P,
            "#chat@coffee.com",
        ];
        let mut follow = Follow {
            cursors: all.iter().map(|s| ((*s).to_owned(), None)).collect(),
            ..Default::default()
        };
        follow.prune(&[stream::ACCOUNT.into(), stream::ALERTS.into()]);
        let left: Vec<_> = follow.cursors.iter().map(|(s, _)| s.as_str()).collect();
        assert_eq!(left, [stream::ACCOUNT, stream::ALERTS, "#chat@coffee.com"]);
    }

    #[test]
    fn a_stream_added_during_a_subscribe_is_subscribed_next() {
        let mut follow = Follow::default();
        let additions = follow.additions;
        follow.subscribe_again();
        follow.subscribed(1, additions);
        assert_eq!(follow.subscribed, None);

        let additions = follow.additions;
        follow.subscribed(1, additions);
        assert_eq!(follow.subscribed, Some(1));
    }
}
