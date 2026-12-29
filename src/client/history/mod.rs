//! A device's local history, archived on disk.
//!
//! It holds the account's own update streams (and whatever else a client keeps), sealed under the account's archive
//! keys.

mod direct;
mod handoffs;
mod mail;
mod objects;
mod positions;

pub use handoffs::HANDOFF;
pub use objects::KeptAccount;

use crate::client::{SocialboxClient, StreamUpdate, UpdateStream};
use crate::encoding::{Encoding, Value, encode, from_value, map_get};
use crate::error::{Error, Result, VerificationReason};
use crate::files::FileKey;
use crate::files::archive::{
    ArchiveFile, ArchiveOptions, ArchiveRecord, ArchiveSet, BlobSource, KeyChooser,
};
use crate::locks::Lock;
use crate::objects::{PeerAddress, UpdatePage, stream};
use crate::protocol::now_ms;
use direct::{SEALED_DIRECT_MARK, direct_record};
pub(crate) use handoffs::HANDOFF_LIFETIME;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};

const OBJECT_EXTENSION: &str = ".sbx";
const MAIL_MARK: &str = "mail";
const ARRIVALS_MARK: &str = "arrivals";
const DIRECT_ARRIVALS_MARK: &str = "direct-arrivals";
const SEQ_MARK: &str = "seq:";

/// The archive of kept mail.
pub const MAIL: &str = "mail";

#[derive(Default)]
struct State {
    open: HashMap<String, ArchiveSet>,
    cursors: HashMap<String, i64>,
    marks: HashMap<String, i64>,
    dirty: bool,
    unlocked: bool,
    problem: Option<String>,
    attempted: i64,
    set_aside: Option<PathBuf>,
    excluded: bool,
    /// Why the key ring could not be fetched, so a key missing from it may still come.
    keys_problem: Option<String>,
}

impl State {
    /// Sets a mark unless it is set; returns it.
    fn mark(&mut self, name: &str, value: i64) -> i64 {
        self.dirty |= !self.marks.contains_key(name);
        *self.marks.entry(name.into()).or_insert(value)
    }
}

struct Inner {
    client: SocialboxClient,
    directory: PathBuf,
    state: Mutex<State>,
    flusher: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// The last entry's signature of every author's kept log.
    authors: Mutex<HashMap<PeerAddress, Vec<u8>>>,
    /// The arrivals another device was already asked for.
    asked: Mutex<HashSet<String>>,
}

/// A device's local history, archived on disk.
///
/// It holds the account's own update streams (and whatever else a client keeps), sealed under the account's archive
/// keys.
#[derive(Clone)]
pub struct LocalHistory {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for LocalHistory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalHistory")
            .field("directory", &self.inner.directory)
            .finish_non_exhaustive()
    }
}

/// An [`UpdateStream`] whose pages the history keeps before handing them on.
#[derive(Debug)]
pub struct HistoryStream {
    stream: UpdateStream,
    history: Option<LocalHistory>,
    /// An update taken from the stream that is not kept yet, when `next` was cancelled.
    pending: Option<StreamUpdate>,
    /// The streams a page could not be kept of. What follows it is not kept either, so nothing is left out unseen.
    behind: HashSet<String>,
}

impl From<UpdateStream> for HistoryStream {
    fn from(stream: UpdateStream) -> Self {
        Self {
            stream,
            history: None,
            pending: None,
            behind: HashSet::new(),
        }
    }
}

impl HistoryStream {
    /// The next update, kept first; `None` once stopped. An update is not lost when the future is dropped.
    pub async fn next(&mut self) -> Option<StreamUpdate> {
        if self.pending.is_none() {
            self.pending = Some(self.stream.next().await?);
        }
        if let (Some(h), Some(update)) = (&self.history, &self.pending) {
            match update {
                StreamUpdate::Page(page) => {
                    if page.reset {
                        self.behind.remove(&page.stream);
                    }
                    if !self.behind.contains(&page.stream)
                        && let Err(e) = h.on_update(page).await
                    {
                        // the cursor stays where it was, so the next follow reads the page again
                        tracing::warn!("the history could not keep an update: {e}");
                        self.behind.insert(page.stream.clone());
                    }
                }
                StreamUpdate::Reset(stream) => {
                    self.behind.remove(stream);
                    h.on_reset(stream);
                }
                StreamUpdate::Event(_) => {}
            }
        }
        self.pending.take()
    }

    /// The update stream the history keeps pages of.
    #[must_use]
    pub fn stream(&self) -> &UpdateStream {
        &self.stream
    }
}

impl LocalHistory {
    pub(crate) async fn open(client: &SocialboxClient, directory: &Path) -> Result<Self> {
        std::fs::create_dir_all(directory)?;
        let history = Self {
            inner: Arc::new(Inner {
                client: client.clone(),
                directory: directory.into(),
                state: Mutex::default(),
                flusher: Mutex::new(None),
                authors: Mutex::default(),
                asked: Mutex::default(),
            }),
        };
        history.refresh_keys().await;
        history.unlock();
        let weak: Weak<Inner> = Arc::downgrade(&history.inner);
        let flusher = tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
            loop {
                tick.tick().await;
                let Some(inner) = weak.upgrade() else { return };
                if let Err(e) = (LocalHistory { inner }).flush() {
                    tracing::warn!("the history could not be flushed: {e}");
                }
            }
        });
        *history.inner.flusher.locked() = Some(flusher);
        client.attach_history(Some(history.clone()));
        Ok(history)
    }

    /// Fetches the key ring, so archives of newer generations open (the key chooser only reads the local ring).
    async fn refresh_keys(&self) {
        if self.inner.client.address().is_none() {
            return;
        }
        let fetched = self.inner.client.require_key_ring().await;
        let mut state = self.inner.state.locked();
        state.keys_problem = None;
        match fetched {
            Ok(_) => {}
            Err(Error::Verification {
                reason: VerificationReason::SessionExcluded,
                ..
            }) => state.excluded = true,
            Err(e) => state.keys_problem = Some(e.to_string()),
        }
    }

    fn chooser(&self) -> KeyChooser {
        let client = self.inner.client.clone();
        Arc::new(move |header| client.archive_key_for(&header.secret_ids()))
    }

    fn lock_key(&self) -> Result<FileKey> {
        self.inner.client.archive_lock()
    }

    /// The directory the history is kept in.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.inner.directory
    }

    /// Follows the account's own streams from where the history left them, keeping every page.
    pub async fn follow(&self) -> HistoryStream {
        if !self.is_unlocked() {
            self.refresh_keys().await;
        }
        let keeping = self.unlock();
        let cursors = self.cursors();
        let mut streams: Vec<(String, Option<i64>)> = UpdateStream::own_streams(&self.inner.client)
            .into_iter()
            .map(|s| {
                (
                    s.clone(),
                    keeping.then(|| cursors.get(&s).copied().unwrap_or(0)),
                )
            })
            .collect();
        if keeping {
            for (s, c) in cursors {
                if !streams.iter().any(|(k, _)| *k == s) {
                    streams.push((s, Some(c)));
                }
            }
        }
        HistoryStream {
            stream: UpdateStream::start(&self.inner.client, streams),
            history: keeping.then(|| self.clone()),
            pending: None,
            behind: HashSet::new(),
        }
    }

    /// Keeps a page of a stream.
    ///
    /// # Errors
    ///
    /// Fails when the local history cannot be read or written.
    pub async fn on_update(&self, page: &UpdatePage) -> Result<()> {
        let is_new = |state: &State| {
            let kept = state.cursors.get(&page.stream).copied().unwrap_or(0);
            let same = page.items.is_empty() && page.cursor == kept;
            state.unlocked && !same && (page.reset || page.cursor > kept)
        };
        if !is_new(&self.inner.state.locked()) {
            return Ok(());
        }
        let mut records = Vec::with_capacity(page.items.len());
        let mut sealed = false;
        for (seq, item) in (page.after + 1..).zip(&page.items) {
            records.push(if page.stream == stream::DIRECT {
                let envelope = from_value(item.clone())?;
                let event = self.inner.client.chats().open_direct(envelope).await;
                sealed |= event.event.is_none();
                direct_record(&event)?
            } else {
                to_record(&page.stream, seq, item)?
            });
        }
        let mut state = self.inner.state.locked();
        // the lock was free while the events were opened
        if !is_new(&state) {
            return Ok(());
        }
        let archive = self.archive_locked(&mut state, &page.stream)?;
        for record in records {
            archive.append(record, vec![])?;
        }
        if sealed {
            state.mark(SEALED_DIRECT_MARK, now_ms());
        }
        state.cursors.insert(page.stream.clone(), page.cursor);
        state.dirty = true;
        Ok(())
    }

    /// Forgets a stream's position (it started over).
    pub fn on_reset(&self, name: &str) {
        let mut state = self.inner.state.locked();
        state.cursors.remove(name);
        if name == stream::DIRECT {
            state.marks.insert(DIRECT_ARRIVALS_MARK.into(), now_ms());
        }
        state.dirty = true;
    }

    /// Appends a record to an archive; returns its sequence number.
    ///
    /// # Errors
    ///
    /// Fails when the local history cannot be read or written.
    pub fn append(&self, name: &str, record: ArchiveRecord, blobs: Vec<BlobSource>) -> Result<i64> {
        let mut state = self.inner.state.locked();
        let seq = self
            .archive_locked(&mut state, name)?
            .append(record, blobs)?;
        state.dirty = true;
        Ok(seq)
    }

    /// Works with an archive (opened on first use).
    ///
    /// # Errors
    ///
    /// Fails when the archive cannot be opened, or with the closure's error.
    pub fn with_archive<R>(
        &self,
        name: &str,
        f: impl FnOnce(&mut ArchiveSet) -> Result<R>,
    ) -> Result<R> {
        let mut state = self.inner.state.locked();
        f(self.archive_locked(&mut state, name)?)
    }

    fn archive_locked<'s>(&self, state: &'s mut State, name: &str) -> Result<&'s mut ArchiveSet> {
        self.require_unlocked(state)?;
        let file = file_name(name);
        if !state.open.contains_key(&file) {
            let archive = ArchiveSet::open(
                &self.inner.directory,
                &file,
                ArchiveOptions::of(name, vec![self.lock_key()?]),
                self.chooser(),
            )?;
            if state
                .marks
                .get(&format!("{SEQ_MARK}{file}"))
                .is_some_and(|m| archive.last_seq() < *m)
            {
                return Err(Error::verification(
                    VerificationReason::Integrity,
                    format!(
                        "The archive {name} is shorter than this device left it: it was rolled back or damaged"
                    ),
                ));
            }
            state.open.insert(file.clone(), archive);
        }
        Ok(state.open.get_mut(&file).unwrap())
    }

    fn exists(&self, name: &str) -> bool {
        ArchiveSet::part_path(&self.inner.directory, &file_name(name), 1).exists()
    }

    /// Whether an archive holds live records.
    ///
    /// # Errors
    ///
    /// Fails when the local history cannot be read.
    pub fn has(&self, name: &str) -> Result<bool> {
        if !self.exists(name) {
            return Ok(false);
        }
        self.flush()?;
        self.with_archive(name, |a| Ok(!a.latest()?.is_empty()))
    }

    /// The names of the archives.
    ///
    /// # Errors
    ///
    /// Fails when the history directory cannot be read.
    pub fn list(&self) -> Result<Vec<String>> {
        Ok(ArchiveSet::list(&self.inner.directory)?
            .iter()
            .filter_map(|f| name_of(f))
            .collect())
    }

    /// Copies an archive's live records into another directory, sealed under a password or in the clear; returns the
    /// file name.
    ///
    /// # Errors
    ///
    /// Fails when the archive cannot be read, or the copy cannot be written.
    pub fn export(
        &self,
        name: &str,
        target: &Path,
        password: Option<&str>,
        replace: bool,
    ) -> Result<String> {
        let file = file_name(name);
        if std::path::absolute(target)? == std::path::absolute(&self.inner.directory)? {
            return Err(Error::invalid(
                "Export into another directory than the history's own",
            ));
        }
        self.flush()?;
        let locks = password
            .map(|p| vec![FileKey::Password(p.into())])
            .unwrap_or_default();
        self.with_archive(name, |a| {
            ArchiveSet::copy_latest(a, target, &file, ArchiveOptions::of(name, locks), replace)
        })?;
        Ok(file)
    }

    /// Takes in an archive [`Self::export`] wrote (from `source`, sealed under `password` or in the clear), as the
    /// archive `name` of this history: its live records join the archive, except keys this history already holds,
    /// which stay as they are. Returns how many records it took in.
    ///
    /// # Errors
    ///
    /// Fails when the export does not open with the password, or this history cannot be written.
    pub fn import(&self, name: &str, source: &Path, password: Option<&str>) -> Result<usize> {
        let file = file_name(name);
        let key = password.map(|p| FileKey::Password(p.into()));
        let exported = ArchiveSet::read(source, &file, Arc::new(move |_| key.clone()))?;
        let records = exported.latest()?;
        self.with_archive(name, |archive| {
            let mut taken = 0;
            for record in records {
                if archive.get(&record.key)?.is_some() {
                    continue;
                }
                let mut blobs = Vec::new();
                for blob in &record.blobs {
                    blobs.push(BlobSource::of_bytes(
                        &blob.name,
                        blob.content_type.as_deref(),
                        exported.read_blob(blob)?,
                    ));
                }
                archive.append(
                    ArchiveRecord {
                        seq: 0,
                        blobs: vec![],
                        ..record
                    },
                    blobs,
                )?;
                taken += 1;
            }
            archive.flush()?;
            Ok(taken)
        })
    }

    /// Writes everything, closes the archives and detaches from the client.
    ///
    /// # Errors
    ///
    /// Fails when writing fails; the history is detached regardless.
    pub async fn close(&self) -> Result<()> {
        if let Some(f) = self.inner.flusher.locked().take() {
            f.abort();
        }
        if self.inner.client.history().is_some_and(|h| h.same(self)) {
            self.inner.client.sync().keep_written().await;
        }
        let mut state = self.inner.state.locked();
        state.dirty = true;
        let flushed = self.flush_locked(&mut state);
        let mut failure = None;
        for (_, mut archive) in state.open.drain() {
            if let Err(e) = archive.close() {
                failure = Some(e);
            }
        }
        drop(state);
        self.inner.client.detach_history(self);
        flushed?;
        failure.map_or(Ok(()), Err)
    }

    pub(crate) fn same(&self, other: &LocalHistory) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// Whether a directory holds a history.
    #[must_use]
    pub fn has_history(directory: &Path) -> bool {
        std::fs::read_dir(directory)
            .is_ok_and(|mut d| d.any(|e| e.is_ok_and(|e| ArchiveFile::is_archive(&e.path()))))
    }
}

fn to_record(stream: &str, seq: i64, item: &Value) -> Result<ArchiveRecord> {
    let text = |v: &Value| v.as_str().map_or_else(|| v.to_string(), str::to_owned);
    let key = [
        "item_uuid",
        "message_uuid",
        "event_uuid",
        "record_uuid",
        "file_uuid",
        "uuid",
    ]
    .iter()
    .find_map(|f| map_get(item, f).filter(|v| !v.is_nil()).map(text));
    let time = ["received", "created", "time", "updated"]
        .iter()
        .find_map(|f| map_get(item, f).and_then(Value::as_i64))
        .unwrap_or_else(now_ms);
    let deleted = map_get(item, "deleted").and_then(Value::as_bool) == Some(true);
    ArchiveRecord::new(
        &key.unwrap_or_else(|| format!("{stream}#{seq}")),
        stream,
        time,
        deleted,
        encode(Encoding::Msgpack, item)?,
    )
}

/// An archive name as a file name: unsafe bytes become `_xx`.
#[must_use]
pub fn file_name(name: &str) -> String {
    let mut file = String::with_capacity(name.len() + 8);
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'@' | b'.' | b'+' | b'-') {
            file.push(byte as char);
        } else {
            file.push_str(&format!("_{byte:02x}"));
        }
    }
    file
}

/// The archive name of a file name (`None` if it is not one).
#[must_use]
pub fn name_of(file: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(file.len());
    let mut chars = file.bytes();
    while let Some(c) = chars.next() {
        if c != b'_' {
            bytes.push(c);
            continue;
        }
        let hex = [chars.next()?, chars.next()?];
        bytes.push(u8::from_str_radix(std::str::from_utf8(&hex).ok()?, 16).ok()?);
    }
    let name = String::from_utf8(bytes).ok()?;
    (file_name(&name) == file).then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names_round_trip() {
        assert_eq!(
            file_name("chat:!main@coffee.com"),
            "chat_3a_21main@coffee.com"
        );
        assert_eq!(
            name_of(&file_name("chat:!main@coffee.com")).as_deref(),
            Some("chat:!main@coffee.com")
        );
        assert_eq!(name_of("mail"), Some("mail".into()));
        assert_eq!(name_of("bad_zz"), None);
        assert_eq!(name_of("_41"), None);
        assert_eq!(file_name("é"), "_c3_a9");
    }

    #[test]
    fn records_take_their_key_and_time() {
        let item = crate::encoding::map([
            ("message_uuid", "m1".into()),
            ("created", Value::from(5)),
            ("deleted", Value::Boolean(true)),
        ]);
        let record = to_record("direct", 3, &item).unwrap();
        assert_eq!(
            (record.key.as_str(), record.time, record.deleted),
            ("m1", 5, true)
        );
        assert_eq!(
            to_record("direct", 3, &Value::from(1)).unwrap().key,
            "direct#3"
        );
    }
}
