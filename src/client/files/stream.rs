//! Streaming a file: a reader over the plaintext that fetches the chunks it needs, checks each against the file's index
//! and reads ahead, so a player starts and seeks without the whole download. A media file is often read at two places
//! in turn (its index and its pictures, or sound and pictures stored apart), so several places are kept at once.

use super::download::fetch_chunk;
use super::{DataTransferClient, Files, Ticket, require_shape};
use crate::SocialboxClient;
use crate::crypto::files as fc;
use crate::error::Result;
use crate::objects::{FileReference, Transfer};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io::SeekFrom;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncSeek, ReadBuf};
use tokio::task::JoinHandle;

/// What is read ahead unless [`FileStream::set_read_ahead`] says otherwise, in bytes.
const READ_AHEAD: u64 = 1024 * 1024;
/// What a stream's chunks take in memory at most, unless a few chunks alone are more.
const MEMORY: u64 = 32 * 1024 * 1024;
/// Places read in turn that are remembered.
const PLACES: usize = 3;
/// How long a lost connection is tried again before a read fails.
const PATIENCE: Duration = Duration::from_secs(120);

impl Files<'_> {
    /// Streams a file from whichever server holds it: a reader that serves only verified bytes and seeks anywhere.
    ///
    /// # Errors
    ///
    /// Fails when no server holds the file, or its last chunk does not open or is not the one the reference names.
    pub async fn stream(&self, reference: &FileReference) -> Result<FileStream> {
        let host = self
            .client
            .for_domain(&self.current_host(reference).await?)
            .await?;
        host.files().stream_here(reference, None).await
    }

    /// Streams a file held by this client's server, with a container proof.
    ///
    /// # Errors
    ///
    /// Fails when the proof is refused, or as [`Self::stream`] does.
    pub async fn stream_here(
        &self,
        reference: &FileReference,
        proof: Option<&[u8]>,
    ) -> Result<FileStream> {
        let download = self.open(&reference.file_uuid, proof).await?;
        let count = require_shape(reference, &download.file)?;
        let source = ChunkSource {
            client: self.client.clone(),
            reference: reference.clone(),
            proof: proof.map(<[u8]>::to_vec),
            final_size: download.file.final_size,
            data: self.data()?,
            transfer: tokio::sync::Mutex::new(download.transfer),
            last: Vec::new(),
        };
        // the last chunk comes first, since its index checks every other chunk
        let last = source.fetch_once(count - 1, None).await?;
        let tail = fc::tail(&last, reference.size, reference.chunk_size).to_vec();
        let source = Arc::new(ChunkSource { last, ..source });
        let fetch: Fetch = Arc::new(move |index| {
            let source = source.clone();
            Box::pin(async move { source.fetch(index, Some(&source.last)).await })
        });
        Ok(FileStream::new(
            reference.size as u64,
            reference.chunk_size,
            count,
            tail,
            fetch,
        ))
    }
}

/// Fetches a chunk other than the last, opened and checked.
type Fetch = Arc<dyn Fn(i64) -> crate::BoxFuture<'static, Result<Vec<u8>>> + Send + Sync>;

/// What a stream fetches its chunks with, shared by the tasks that fetch them.
struct ChunkSource {
    client: SocialboxClient,
    reference: FileReference,
    proof: Option<Vec<u8>>,
    final_size: i64,
    data: DataTransferClient,
    transfer: tokio::sync::Mutex<Transfer>,
    last: Vec<u8>,
}

impl ChunkSource {
    /// A chunk, waiting for the connection to come back when it is lost.
    async fn fetch(&self, index: i64, last: Option<&[u8]>) -> Result<Vec<u8>> {
        let started = Instant::now();
        loop {
            match self.fetch_once(index, last).await {
                Err(e) if e.is_transport_failure() && started.elapsed() < PATIENCE => {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    if !self.client.is_connected() {
                        self.client.resume_connection().await;
                    }
                }
                done => return done,
            }
        }
    }

    async fn fetch_once(&self, index: i64, last: Option<&[u8]>) -> Result<Vec<u8>> {
        let files = self.client.files();
        let (file_uuid, proof) = (self.reference.file_uuid, self.proof.clone());
        let ticket = Ticket {
            current: tokio::sync::Mutex::new(self.transfer.lock().await.clone()),
            renew: Box::new(move || {
                let proof = proof.clone();
                Box::pin(
                    async move { Ok(files.open(&file_uuid, proof.as_deref()).await?.transfer) },
                )
            }),
        };
        let chunk = fetch_chunk(
            &self.data,
            &ticket,
            &self.reference,
            self.final_size,
            index,
            last,
        )
        .await;
        // a renewed ticket serves the chunks after this one too
        *self.transfer.lock().await = ticket.current.into_inner();
        chunk
    }
}

enum Chunk {
    Fetching(JoinHandle<Result<Vec<u8>>>),
    /// The plaintext, and when it was last read.
    Ready(Vec<u8>, u64),
}

/// A file being streamed: an [`AsyncRead`] and [`AsyncSeek`] over its plaintext.
///
/// Each read fetches the chunk it needs, checked against the file's index, and what follows in the background within the
/// server's `max_transfers` ([`Self::set_read_ahead`]). Chunks read before stay until their room is needed, so going
/// back a little, or reading two places in turn, fetches nothing again. Dropping the stream stops its fetches.
pub struct FileStream {
    size: u64,
    chunk_size: i64,
    count: i64,
    tail: Vec<u8>,
    fetch: Fetch,
    chunks: HashMap<i64, Chunk>,
    /// The chunks last read at each place, the current one last.
    places: VecDeque<i64>,
    read_ahead: u64,
    clock: u64,
    position: u64,
}

impl std::fmt::Debug for FileStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileStream")
            .field("size", &self.size)
            .field("position", &self.position)
            .finish_non_exhaustive()
    }
}

impl FileStream {
    fn new(size: u64, chunk_size: i64, count: i64, tail: Vec<u8>, fetch: Fetch) -> Self {
        Self {
            size,
            chunk_size,
            count,
            tail,
            fetch,
            chunks: HashMap::new(),
            places: VecDeque::new(),
            read_ahead: READ_AHEAD,
            clock: 0,
            position: 0,
        }
    }

    /// The file's size, in bytes.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Where the next read starts.
    #[must_use]
    pub fn position(&self) -> u64 {
        self.position
    }

    /// How many bytes to fetch before they are asked for: for a player, what it plays in half a minute. At most 32 MiB
    /// are held, and the chunk being read always comes first.
    pub fn set_read_ahead(&mut self, bytes: u64) {
        self.read_ahead = bytes;
    }

    /// Chunks that fit in memory.
    fn room(&self) -> i64 {
        ((MEMORY / self.chunk_size as u64) as i64).max(4)
    }

    /// Chunks read ahead, leaving room for those the other places hold.
    fn ahead(&self) -> i64 {
        let wanted = self.read_ahead.div_ceil(self.chunk_size as u64) as i64;
        let share = self.room() / self.places.len().max(1) as i64 - 1;
        wanted.clamp(1, share.max(1))
    }

    /// Notes that `index` is read, starts fetching what it needs next, and lets go of what no longer fits.
    fn window(&mut self, index: i64) {
        self.clock += 1;
        // reading on from a place moves it, anything else is a jump to a new one
        let near = |place: &i64| (*place..=*place + 1).contains(&index);
        let known = self.places.iter().position(near);
        if let Some(at) = known {
            self.places.remove(at);
        }
        self.places.push_back(index);
        if self.places.len() > PLACES {
            self.places.pop_front();
        }
        let end = (index + self.ahead()).min(self.count - 2);
        if known.is_none() {
            // what is still being read ahead elsewhere is in the way now; what comes next there stays, in case it is read
            // in turn, and so does what has arrived
            let places = &self.places;
            self.chunks.retain(|&at, chunk| match chunk {
                Chunk::Fetching(handle)
                    if !handle.is_finished()
                        && !(index..=end).contains(&at)
                        && !places.iter().any(|p| (*p..=*p + 1).contains(&at)) =>
                {
                    handle.abort();
                    false
                }
                _ => true,
            });
        }
        for next in index..=end {
            self.chunks
                .entry(next)
                .or_insert_with(|| Chunk::Fetching(tokio::spawn((self.fetch)(next))));
        }
        let mut read: Vec<(u64, i64)> = (self.chunks.iter())
            .filter(|(at, _)| !(index..=end).contains(*at))
            .filter_map(|(at, chunk)| match chunk {
                Chunk::Ready(_, used) => Some((*used, *at)),
                Chunk::Fetching(handle) => handle.is_finished().then_some((0, *at)),
            })
            .collect();
        read.sort_unstable();
        let over = (self.chunks.len() as i64 - self.room()).max(0) as usize;
        for (_, at) in read.into_iter().take(over) {
            self.chunks.remove(&at);
        }
    }
}

impl AsyncRead for FileStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        if this.position >= this.size || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let index = (this.position / this.chunk_size as u64) as i64;
        let offset = (this.position - index as u64 * this.chunk_size as u64) as usize;
        let chunk = if index == this.count - 1 {
            &this.tail
        } else {
            this.window(index);
            let slot = this
                .chunks
                .get_mut(&index)
                .expect("the window holds the chunk read");
            if let Chunk::Fetching(handle) = slot {
                let fetched = match std::task::ready!(Pin::new(handle).poll(cx)) {
                    Ok(Ok(plaintext)) => Ok(plaintext),
                    Ok(Err(e)) => Err(std::io::Error::other(e)),
                    Err(e) => Err(std::io::Error::other(e)),
                };
                match fetched {
                    Ok(plaintext) => *slot = Chunk::Ready(plaintext, 0),
                    Err(e) => {
                        // forgotten, so the next read fetches it again
                        this.chunks.remove(&index);
                        return Poll::Ready(Err(e));
                    }
                }
            }
            let Some(Chunk::Ready(plaintext, used)) = this.chunks.get_mut(&index) else {
                unreachable!()
            };
            *used = this.clock;
            &*plaintext
        };
        let count = buf.remaining().min(chunk.len() - offset);
        buf.put_slice(&chunk[offset..offset + count]);
        this.position += count as u64;
        Poll::Ready(Ok(()))
    }
}

impl AsyncSeek for FileStream {
    fn start_seek(mut self: Pin<&mut Self>, position: SeekFrom) -> std::io::Result<()> {
        let target = match position {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::Current(d) => self.position.checked_add_signed(d),
            SeekFrom::End(d) => self.size.checked_add_signed(d),
        };
        self.position = target.ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "a negative position")
        })?;
        Ok(())
    }

    fn poll_complete(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<u64>> {
        Poll::Ready(Ok(self.position))
    }
}

impl Drop for FileStream {
    fn drop(&mut self) {
        for chunk in self.chunks.values() {
            if let Chunk::Fetching(handle) = chunk {
                handle.abort();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::locks::Lock;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};

    const CHUNK: i64 = 1_000;

    /// A file of `count` chunks and a tail whose bytes are their chunk's number, and the chunks fetched of it.
    fn stream(count: i64) -> (FileStream, Arc<Mutex<Vec<i64>>>) {
        let fetched = Arc::new(Mutex::new(vec![]));
        let seen = fetched.clone();
        let fetch: Fetch = Arc::new(move |index| {
            seen.locked().push(index);
            Box::pin(async move { Ok(vec![index as u8; CHUNK as usize]) })
        });
        let size = (count * CHUNK + 10) as u64;
        let tail = vec![count as u8; 10];
        (
            FileStream::new(size, CHUNK, count + 1, tail, fetch),
            fetched,
        )
    }

    async fn read(stream: &mut FileStream, at: i64) -> u8 {
        stream
            .seek(SeekFrom::Start((at * CHUNK) as u64))
            .await
            .unwrap();
        let mut byte = [0];
        stream.read_exact(&mut byte).await.unwrap();
        byte[0]
    }

    #[tokio::test]
    async fn an_index_at_the_end_fetches_nothing_twice() {
        let (mut stream, fetched) = stream(40);
        stream.set_read_ahead(3 * CHUNK as u64);
        assert_eq!(read(&mut stream, 0).await, 0);
        assert_eq!(read(&mut stream, 38).await, 38);
        assert_eq!(read(&mut stream, 40).await, 40, "the tail is at hand");
        // sound and pictures stored apart, read in turn
        for step in 0..15 {
            assert_eq!(read(&mut stream, step).await, step as u8);
            assert_eq!(read(&mut stream, 20 + step).await, 20 + step as u8);
        }
        let mut all = fetched.locked().clone();
        all.sort_unstable();
        // what was being read ahead of the first place may be let go at a jump, and come once more
        let twice = all.windows(2).filter(|w| w[0] == w[1]).count();
        assert!(twice <= 2, "{all:?}");
    }

    #[tokio::test]
    async fn going_back_a_little_fetches_nothing() {
        let (mut stream, fetched) = stream(20);
        for at in 0..10 {
            read(&mut stream, at).await;
        }
        let before = fetched.locked().len();
        assert_eq!(read(&mut stream, 4).await, 4);
        assert_eq!(fetched.locked().len(), before);
    }

    #[tokio::test]
    async fn holds_no_more_than_its_room() {
        let (mut stream, _) = stream(10);
        // as if each chunk were 8 MB, of which four fit
        stream.chunk_size = MEMORY as i64 / 4;
        for index in 0..9 {
            stream.window(index);
            for chunk in stream.chunks.values_mut() {
                *chunk = Chunk::Ready(vec![], 0);
            }
            assert!(stream.chunks.len() <= 5, "{}", stream.chunks.len());
        }
    }

    #[tokio::test]
    async fn a_failed_read_goes_on_where_it_stopped() {
        let (mut stream, fetched) = stream(10);
        let (whole, cut) = (stream.fetch.clone(), Arc::new(Mutex::new(true)));
        stream.fetch = Arc::new(move |index| {
            // the connection drops once, at chunk 3
            if index == 3 && std::mem::take(&mut *cut.locked()) {
                return Box::pin(async { Err(crate::error::Error::crypto("cut")) });
            }
            whole(index)
        });
        stream.set_read_ahead(1);
        let mut all = vec![];
        assert!(stream.read_to_end(&mut all).await.is_err());
        assert_eq!(all.len() as i64, 3 * CHUNK);
        stream.read_to_end(&mut all).await.unwrap();
        let expected: Vec<u8> = (0..10)
            .flat_map(|n| vec![n; CHUNK as usize])
            .chain([10; 10])
            .collect();
        assert_eq!(all, expected);
        assert_eq!(fetched.locked().len(), 10, "nothing came twice");
    }
}
