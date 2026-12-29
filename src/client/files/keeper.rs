//! A keeper: a device that holds a copy of every file of the drive, so that a moved account's files are hosted again.

use super::{ENTRIES, Files, blocking, require_source};
use crate::BoxFuture;
use crate::client::inbox::MailboxEntry;
use crate::error::{Error, Result, StandardError};
use crate::files::archive::BlobSource;
use crate::files::{FileKey, open_blob_file, write_blob_file};
use crate::locks::Lock;
use crate::objects::{FileEntry, FileInfo, FileReference, FileStatus};
use crate::protocol::now_ms;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use uuid::Uuid;

const COPY_MIME: &str = "socialbox/x-file-copy";
const COPY_BLOB: &str = "file";
const KEEP_RETRY: i64 = 600_000;

/// What a keeper knows of its copies.
#[derive(Debug, Clone)]
pub(super) struct Kept {
    directory: PathBuf,
    complete: bool,
    /// The head of the drive's entries the copies were made of.
    head: i64,
    at: i64,
}

/// How the drive and the files its server stores differ.
#[derive(Debug, Clone, Default)]
pub struct Reconciliation {
    /// The entries whose file the server does not store.
    pub missing: Vec<FileEntry>,
    /// The stored files no entry names, other than those of a board's or chat's container, which never have one.
    pub unnamed: Vec<FileInfo>,
}

fn copy_path(directory: &Path, reference: &FileReference) -> PathBuf {
    directory.join(format!("{}.sbx", reference.file_uuid))
}

fn copy_key(reference: &FileReference) -> FileKey {
    FileKey::Secret {
        id: COPY_BLOB.into(),
        key: reference.key.to_vec(),
    }
}

impl Files<'_> {
    /// Keeps a copy of every file of the drive in a directory, sealed under the files' own keys. The account's other
    /// devices, and the contacts it shared files with, can then have them hosted again after a move.
    pub fn keep(&self, directory: &Path) {
        *self.client.inner.files.kept.locked() = Some(Kept {
            directory: directory.to_owned(),
            complete: false,
            head: -1,
            at: 0,
        });
        self.keep_soon();
    }

    /// Stops keeping copies. The ones made stay in the directory.
    pub fn stop_keeping(&self) {
        *self.client.inner.files.kept.locked() = None;
    }

    /// Whether this device holds a copy of every file of the drive.
    #[must_use]
    pub fn is_keeper(&self) -> bool {
        let kept = self.client.inner.files.kept.locked();
        kept.as_ref().is_some_and(|k| k.complete)
    }

    /// Updates the copies after the drive changed, and tries failed ones again.
    pub(crate) fn on_synced(&self, head: Option<i64>) {
        let due = self
            .client
            .inner
            .files
            .kept
            .locked()
            .as_ref()
            .is_some_and(|k| {
                head.is_some_and(|h| h != k.head) || (!k.complete && now_ms() - k.at > KEEP_RETRY)
            });
        if due {
            self.keep_soon();
        }
    }

    fn keep_soon(&self) {
        if self.client.inner.files.keeping.swap(true, Ordering::SeqCst) {
            return;
        }
        let client = self.client.clone();
        let keeping: BoxFuture<'static, ()> = Box::pin(async move {
            let updated = client.files().update_copies().await;
            let state = &client.inner.files;
            if updated.is_err()
                && let Some(kept) = state.kept.locked().as_mut()
            {
                kept.at = now_ms();
            }
            state.keeping.store(false, Ordering::SeqCst);
        });
        tokio::spawn(keeping);
    }

    /// Makes the copies this device lacks and deletes the ones of deleted files; returns the entries it could not copy.
    ///
    /// # Errors
    ///
    /// Fails when this device keeps no files, or the drive or the directory cannot be read.
    pub async fn update_copies(&self) -> Result<Vec<FileEntry>> {
        let _updating = self.client.inner.files.updating.lock().await;
        let root = self.kept_directory();
        let root = root.ok_or_else(|| Error::invalid("this device keeps no files"))?;
        let fresh = match self.client.sync().pull().await {
            Err(e) if e.is_transport_failure() => false,
            pulled => {
                pulled?;
                true
            }
        };
        let head = self.client.sync().head(ENTRIES).await?;
        let directory = self.copies(&root).await?;
        tokio::fs::create_dir_all(&directory).await?;
        let mut missing = Vec::new();
        let mut names = HashSet::new();
        for entry in self.list_entries().await? {
            let copy = copy_path(&directory, &entry.reference);
            let held = copy.exists() || self.make_copy(&entry.reference, &copy).await.is_ok();
            names.insert(copy);
            if !held {
                missing.push(entry);
            }
        }
        if fresh {
            let mut held = tokio::fs::read_dir(&directory).await?;
            while let Some(file) = held.next_entry().await? {
                if !names.contains(&file.path()) {
                    let _ = tokio::fs::remove_file(file.path()).await;
                }
            }
        }
        if let Some(kept) = self.client.inner.files.kept.locked().as_mut()
            && kept.directory == root
        {
            kept.head = head;
            kept.at = now_ms();
            kept.complete = missing.is_empty();
        }
        Ok(missing)
    }

    fn kept_directory(&self) -> Option<PathBuf> {
        let kept = self.client.inner.files.kept.locked();
        kept.as_ref().map(|k| k.directory.clone())
    }

    /// The account's own directory below a keeper's.
    async fn copies(&self, root: &Path) -> Result<PathBuf> {
        let state = self.client.resolve_own_state().await?;
        let id = state
            .account_id()
            .ok_or_else(|| Error::invalid("the account has no log"))?;
        Ok(root.join(hex::encode(&id[..16])))
    }

    async fn make_copy(&self, reference: &FileReference, copy: &Path) -> Result<()> {
        let plain = copy.with_extension("part");
        let made = async {
            let host = self.current_host(reference).await?;
            let host = self.client.for_domain(&host).await?;
            host.files().download_here(reference, &plain, None).await?;
            let (plain, copy, key) = (plain.clone(), copy.to_owned(), copy_key(reference));
            blocking(move || {
                let blob = BlobSource::of_path(COPY_BLOB, None, &plain)?;
                write_blob_file(&copy, COPY_MIME, blob, &[key])
            })
            .await
        }
        .await;
        let _ = tokio::fs::remove_file(&plain).await;
        made
    }

    /// Writes this device's copy of a file to a path; `false` when it holds none that is whole.
    ///
    /// # Errors
    ///
    /// Fails when the account's log cannot be read.
    pub async fn restore_copy(&self, reference: &FileReference, target: &Path) -> Result<bool> {
        let Some(root) = self.kept_directory() else {
            return Ok(false);
        };
        let copy = copy_path(&self.copies(&root).await?, reference);
        if !copy.exists() {
            return Ok(false);
        }
        let restored = async {
            let (from, to, key) = (copy.clone(), target.to_owned(), copy_key(reference));
            blocking(move || open_blob_file(&from, COPY_MIME, COPY_BLOB, &key, &to)).await?;
            require_source(reference, target).await
        }
        .await;
        let Err(e) = restored else {
            return Ok(true);
        };
        let _ = tokio::fs::remove_file(target).await;
        if !e.is_read_failure() {
            // a damaged copy is made again
            let _ = tokio::fs::remove_file(&copy).await;
            if let Some(kept) = self.client.inner.files.kept.locked().as_mut() {
                kept.complete = false;
            }
        }
        Ok(false)
    }

    /// Answers the `files.request` messages of the account's own devices and its contacts, when this device keeps
    /// copies, and returns the files hosted again.
    pub(crate) async fn answer_requests(&self, entries: &[MailboxEntry]) -> Result<Vec<Uuid>> {
        if self.kept_directory().is_none() {
            return Ok(vec![]);
        }
        let (mut hosted, mut done) = (vec![], vec![]);
        for entry in entries {
            if !entry.verification.is_verified() || entry.stamp.is_none() {
                continue;
            }
            // anything else is left for the requester to ask again
            if let Ok(Some(uuid)) = self.answer_request(entry, &mut done).await {
                hosted.push(uuid);
            }
        }
        self.client.inbox().delete_for_good(&done).await?;
        Ok(hosted)
    }

    async fn answer_request(
        &self,
        entry: &MailboxEntry,
        done: &mut Vec<MailboxEntry>,
    ) -> Result<Option<Uuid>> {
        let message = self.client.inbox().open(entry).await?.message;
        let requester = message.from;
        let file_uuid: Uuid = message
            .content
            .get("file_uuid")
            .and_then(|v| v.as_str())
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| Error::invalid("a file request names no file"))?;
        done.push(entry.clone());
        let mut entries = self.list_entries().await?.into_iter();
        let Some(file) = entries.find(|e| e.reference.file_uuid == file_uuid) else {
            return Ok(None);
        };
        let mine = Some(&requester) == self.client.address();
        if file.refused.contains(&requester)
            || (!mine && self.client.contacts().get(&requester).await?.is_none())
        {
            return Ok(None);
        }
        let directory =
            std::env::temp_dir().join(format!("socialbox-keeper-{}", crate::crypto::uuid_v7()));
        tokio::fs::create_dir_all(&directory).await?;
        let plain = directory.join("file");
        let rehosted = async {
            if !self.restore_copy(&file.reference, &plain).await? {
                return Ok(false);
            }
            match self.rehost(&file.reference, &plain).await {
                // another device was faster
                Err(e) if !e.is(StandardError::Conflict) => Err(e),
                _ => Ok(true),
            }
        }
        .await;
        let _ = tokio::fs::remove_dir_all(&directory).await;
        if !rehosted? {
            return Ok(None);
        }
        if !mine {
            self.grant(&file_uuid, &[requester]).await?;
        }
        Ok(Some(file_uuid))
    }

    /// Compares the drive with the files the account's server stores.
    ///
    /// # Errors
    ///
    /// Fails when either cannot be read.
    pub async fn reconcile(&self) -> Result<Reconciliation> {
        let mut stored: HashMap<Uuid, FileInfo> = HashMap::new();
        for page in 1.. {
            let files = self.list(None, page, None).await?;
            let last = !files.more || files.items.is_empty();
            stored.extend(files.items.into_iter().map(|f| (f.file_uuid, f)));
            if last {
                break;
            }
        }
        let mut missing = Vec::new();
        for entry in self.list_entries().await? {
            if entry.reference.host() == self.client.domain()
                && stored.remove(&entry.reference.file_uuid).is_none()
            {
                missing.push(entry);
            }
        }
        for waiting in self.handed_files().await? {
            stored.remove(&waiting.file_uuid);
        }
        let mut unnamed: Vec<FileInfo> = stored.into_values().collect();
        unnamed.retain(|f| f.status == FileStatus::Complete && f.container.is_none());
        Ok(Reconciliation { missing, unnamed })
    }
}
