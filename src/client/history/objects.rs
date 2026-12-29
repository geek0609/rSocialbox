//! What is kept beside the streams: single objects, state files, authors, space records and the own account.

use super::{LocalHistory, OBJECT_EXTENSION, file_name};
use crate::encoding::{Encoding, decode_typed};
use crate::error::{Error, Result};
use crate::files::archive::ArchiveRecord;
use crate::files::portable::AuthorProof;
use crate::files::{SocialboxFile, read_header, write_atomically};
use crate::locks::Lock;
use crate::objects::{AccountLogEntry, KeyBox, PeerAddress, SealedRecord, TransparencyProof};
use crate::protocol::now_ms;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const STATE_MIME: &str = "socialbox/x-history-state";
const AUTHORS: &str = "authors";
const ACCOUNT: &str = "account.sbx";
const ACCOUNT_MIME: &str = "socialbox/x-account";

/// The account's own log and the box of its secrets, kept so that a device can read its history without a server.
#[serde_with::skip_serializing_none]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeptAccount {
    /// The account's log.
    #[serde(default)]
    pub entries: Vec<AccountLogEntry>,
    /// The receipts of its entries.
    #[serde(default)]
    pub receipts: Vec<TransparencyProof>,
    /// The secrets, sealed to the account's own key.
    #[serde(rename = "box")]
    pub key_box: Option<KeyBox>,
}

impl LocalHistory {
    /// Keeps an author's log when it grew, so that what it signed still verifies without its server.
    pub(crate) fn keep_author(&self, proof: &AuthorProof) {
        let Some(head) = proof.entries.last().map(|e| e.signature.0.clone()) else {
            return;
        };
        if !self.is_unlocked() {
            return;
        }
        let mut authors = self.inner.authors.locked();
        let kept = authors.get(&proof.address).cloned().or_else(|| {
            let held = self.author(&proof.address)?;
            held.entries.last().map(|e| e.signature.0.clone())
        });
        let name = proof.address.to_string();
        // tried again with the next proof when it could not be written
        if kept.as_ref() == Some(&head) || self.keep(AUTHORS, &name, now_ms(), proof).is_ok() {
            authors.insert(proof.address.clone(), head);
        }
    }

    /// The log of an author, as it was last kept.
    pub(crate) fn author(&self, address: &PeerAddress) -> Option<AuthorProof> {
        if !self.is_unlocked() || !self.exists(AUTHORS) {
            return None;
        }
        self.get(AUTHORS, &address.to_string()).ok().flatten()
    }

    /// Keeps the sealed records of a private space. The origin still holds them, so a failure loses nothing.
    pub(crate) fn keep_records(&self, space: &str, records: &[SealedRecord]) {
        if records.is_empty() || !self.is_unlocked() {
            return;
        }
        let kept = (|| {
            let mut state = self.inner.state.locked();
            let archive = self.archive_locked(&mut state, space)?;
            for record in records {
                let key = record.record_uuid.to_string();
                if archive.get(&key)?.is_none() {
                    let kept = ArchiveRecord::of(&key, space, record.stored, record)?;
                    archive.append(kept, vec![])?;
                }
            }
            state.dirty = true;
            Ok::<_, Error>(())
        })();
        if let Err(e) = kept {
            tracing::warn!("the history could not keep records of {space}: {e}");
        }
    }

    /// The kept records of a private space, in the origin's order.
    pub(crate) fn records(&self, space: &str) -> Vec<SealedRecord> {
        if !self.is_unlocked() || !self.exists(space) {
            return vec![];
        }
        let kept = self.with_archive(space, |a| a.latest()).unwrap_or_default();
        let mut records: Vec<SealedRecord> = kept
            .iter()
            .filter(|r| !r.deleted)
            .filter_map(|r| r.object().ok().flatten())
            .collect();
        records.sort_by_key(|r| r.modseq);
        records
    }

    /// Keeps the account's own log, in the clear: only its box holds secrets, and that is sealed.
    pub(crate) fn save_account(&self, account: &KeptAccount) -> Result<()> {
        self.require_unlocked(&mut self.inner.state.locked())?;
        write_atomically(
            &self.inner.directory.join(ACCOUNT),
            &SocialboxFile::of(ACCOUNT_MIME, vec![], account)?.to_bytes(&[])?,
        )
    }

    /// The account a history directory belongs to.
    pub(crate) fn load_account(directory: &Path) -> Result<Option<KeptAccount>> {
        let path = directory.join(ACCOUNT);
        if !path.exists() {
            return Ok(None);
        }
        SocialboxFile::from_bytes(&std::fs::read(path)?, None)?
            .require(ACCOUNT_MIME)?
            .object()
            .map(Some)
    }

    /// Keeps an object under a key.
    ///
    /// # Errors
    ///
    /// Fails when the local history cannot be read or written.
    pub fn keep<T: Serialize>(&self, name: &str, key: &str, time: i64, object: &T) -> Result<()> {
        self.append(name, ArchiveRecord::of(key, name, time, object)?, vec![])
            .map(drop)
    }

    /// Forgets a key.
    ///
    /// # Errors
    ///
    /// Fails when the local history cannot be read or written.
    pub fn forget(&self, name: &str, key: &str) -> Result<()> {
        let mut state = self.inner.state.locked();
        let archive = self.archive_locked(&mut state, name)?;
        let time = archive.get(key)?.map_or_else(now_ms, |r| r.time);
        archive.append(ArchiveRecord::deletion(key, name, time)?, vec![])?;
        state.dirty = true;
        Ok(())
    }

    /// The object kept under a key.
    ///
    /// # Errors
    ///
    /// Fails when the local history cannot be read.
    pub fn get<T: DeserializeOwned>(&self, name: &str, key: &str) -> Result<Option<T>> {
        match self.with_archive(name, |a| a.get(key))? {
            Some(r) => r.object(),
            None => Ok(None),
        }
    }

    /// The newest `limit` objects older than a time, newest first.
    ///
    /// # Errors
    ///
    /// Fails when the local history cannot be read.
    pub fn before<T: DeserializeOwned>(
        &self,
        name: &str,
        before: i64,
        limit: usize,
    ) -> Result<Vec<T>> {
        if limit == 0 || !self.exists(name) {
            return Ok(vec![]);
        }
        self.with_archive(name, |a| a.before(before, limit))?
            .iter()
            .map(|r| decode_typed(Encoding::Msgpack, &r.object))
            .collect()
    }

    fn state_path(&self, name: &str) -> PathBuf {
        self.inner
            .directory
            .join(format!("state-{}{OBJECT_EXTENSION}", file_name(name)))
    }

    /// Saves a client's state object, sealed.
    ///
    /// # Errors
    ///
    /// Fails when the local history cannot be read or written.
    pub fn save_state<T: Serialize>(&self, name: &str, state: &T) -> Result<()> {
        self.require_unlocked(&mut self.inner.state.locked())?;
        write_atomically(
            &self.state_path(name),
            &SocialboxFile::of(STATE_MIME, vec![], state)?.to_bytes(&[self.lock_key()?])?,
        )
    }

    /// Loads a saved state object.
    ///
    /// # Errors
    ///
    /// Fails when the local history cannot be read.
    pub fn load_state<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>> {
        let path = self.state_path(name);
        if !path.exists() {
            return Ok(None);
        }
        self.require_unlocked(&mut self.inner.state.locked())?;
        let bytes = std::fs::read(path)?;
        let key = self
            .inner
            .client
            .archive_key_for(&read_header(&bytes)?.secret_ids());
        SocialboxFile::from_bytes(&bytes, key.as_ref())?
            .require(STATE_MIME)?
            .object()
            .map(Some)
    }
}
