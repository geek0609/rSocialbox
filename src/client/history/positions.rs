//! Where the history stands: stream positions and marks, unlocking, and recovering from a damaged directory.

use super::{LocalHistory, SEQ_MARK, State};
use crate::error::{Error, Result};
use crate::files::archive::ArchiveSet;
use crate::files::{SocialboxFile, read_header, write_atomically};
use crate::locks::Lock;
use crate::protocol::now_ms;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

const CURSORS: &str = "cursors.sbx";
const CURSORS_MIME: &str = "socialbox/x-history-cursors";
const SET_ASIDE: &str = "set-aside";
const RETRY_INTERVAL: i64 = 15_000;

#[derive(Default, Serialize, Deserialize)]
struct Cursors {
    pub(super) cursors: Option<HashMap<String, i64>>,
    pub(super) marks: Option<HashMap<String, i64>>,
}

impl LocalHistory {
    /// Writes what is pending and the cursors.
    ///
    /// # Errors
    ///
    /// Fails when writing fails.
    pub fn flush(&self) -> Result<()> {
        let mut state = self.inner.state.locked();
        self.flush_locked(&mut state)
    }

    pub(super) fn flush_locked(&self, state: &mut State) -> Result<()> {
        if !state.dirty || !state.unlocked {
            return Ok(());
        }
        let State { open, marks, .. } = state;
        for (file, archive) in open.iter_mut() {
            archive.flush()?;
            marks.insert(format!("{SEQ_MARK}{file}"), archive.last_seq());
        }
        self.save_cursors(state)?;
        state.dirty = false;
        Ok(())
    }

    /// The kept position of every stream.
    #[must_use]
    pub fn cursors(&self) -> HashMap<String, i64> {
        self.inner.state.locked().cursors.clone()
    }

    /// Whether the history is open.
    #[must_use]
    pub fn is_unlocked(&self) -> bool {
        self.inner.state.locked().unlocked
    }

    /// Why the history did not open yet.
    #[must_use]
    pub fn problem(&self) -> Option<String> {
        self.inner.state.locked().problem.clone()
    }

    /// Where an unreadable history was moved to.
    #[must_use]
    pub fn set_aside(&self) -> Option<PathBuf> {
        self.inner.state.locked().set_aside.clone()
    }

    /// Opens the history now if it did not open yet; `false` while it cannot be read.
    #[allow(clippy::must_use_candidate, reason = "called for opening the history")]
    pub fn unlock(&self) -> bool {
        self.unlock_locked(&mut self.inner.state.locked(), true)
    }

    fn unlock_locked(&self, state: &mut State, force: bool) -> bool {
        if state.unlocked {
            return true;
        }
        let now = now_ms();
        if !force && now - state.attempted < RETRY_INTERVAL {
            return false;
        }
        state.attempted = now;
        match self.open_set(state) {
            Ok(()) => {
                state.unlocked = true;
                state.problem = None;
                true
            }
            Err(e) => {
                state.problem = Some(e.to_string());
                false
            }
        }
    }

    pub(super) fn require_unlocked(&self, state: &mut State) -> Result<()> {
        if !state.unlocked && !self.unlock_locked(state, false) {
            return Err(Error::invalid(
                state
                    .problem
                    .clone()
                    .unwrap_or_else(|| "The local history is not open".into()),
            ));
        }
        Ok(())
    }

    fn open_set(&self, state: &mut State) -> Result<()> {
        let path = self.inner.directory.join(CURSORS);
        if !path.exists() {
            return Ok(());
        }
        let read = std::fs::read(&path)
            .map_err(Error::from)
            .and_then(|b| Ok((read_header(&b)?.secret_ids(), b)));
        let (ids, bytes) = match read {
            Ok(r) => r,
            Err(e) => return self.recover_cursors(state, &path, &e),
        };
        let Some(key) = self.inner.client.archive_key_for(&ids) else {
            if let Some(problem) = &state.keys_problem {
                return Err(Error::invalid(format!(
                    "The key of the local history could not be fetched: {problem}"
                )));
            }
            let reason = if state.excluded {
                "this session was left out of the generation that locks it"
            } else {
                "it is locked by keys that are not this account's"
            };
            return self.move_aside(state, reason);
        };
        match SocialboxFile::from_bytes(&bytes, Some(&key))
            .and_then(|f| f.require(CURSORS_MIME)?.object::<Cursors>())
        {
            Ok(stored) => {
                state.cursors.extend(stored.cursors.unwrap_or_default());
                state.marks.extend(stored.marks.unwrap_or_default());
                Ok(())
            }
            Err(e) if self.archives_open() => self.recover_cursors(state, &path, &e),
            Err(_) => self.move_aside(state, "it does not open with this account's archive key"),
        }
    }

    fn archives_open(&self) -> bool {
        let Ok(names) = ArchiveSet::list(&self.inner.directory) else {
            return true;
        };
        names.is_empty()
            || names
                .iter()
                .any(|n| ArchiveSet::read(&self.inner.directory, n, self.chooser()).is_ok())
    }

    fn recover_cursors(&self, state: &mut State, path: &Path, cause: &Error) -> Result<()> {
        let kept = self
            .inner
            .directory
            .join(format!("{CURSORS}.damaged-{}", now_ms()));
        std::fs::rename(path, &kept).map_err(|e| {
            Error::invalid(format!(
                "The damaged history cursors could not be moved aside: {e}"
            ))
        })?;
        state.cursors.clear();
        state.marks.clear();
        tracing::warn!(
            "the history cursors were damaged ({cause}); kept as {}, the streams are read again from the start",
            kept.display()
        );
        Ok(())
    }

    fn move_aside(&self, state: &mut State, reason: &str) -> Result<()> {
        self.lock_key()?;
        let target = self.inner.directory.join(SET_ASIDE).join(format!(
            "{}-{}",
            now_ms(),
            &crate::crypto::uuid_v7().to_string()[..8]
        ));
        std::fs::create_dir_all(&target)?;
        for entry in std::fs::read_dir(&self.inner.directory)? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                std::fs::rename(entry.path(), target.join(entry.file_name()))?;
            }
        }
        state.cursors.clear();
        state.marks.clear();
        tracing::warn!(
            "the local history was set aside to {} because {reason}; a new history was started",
            target.display()
        );
        state.set_aside = Some(target);
        Ok(())
    }

    fn save_cursors(&self, state: &State) -> Result<()> {
        if !state.unlocked {
            return Ok(());
        }
        let cursors = Cursors {
            cursors: Some(state.cursors.clone()),
            marks: Some(state.marks.clone()),
        };
        write_atomically(
            &self.inner.directory.join(CURSORS),
            &SocialboxFile::of(CURSORS_MIME, vec![], &cursors)?.to_bytes(&[self.lock_key()?])?,
        )
    }
}
