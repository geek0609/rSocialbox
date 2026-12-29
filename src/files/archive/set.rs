//! A numbered set of archive files read and written as one archive.

use super::DEFAULT_CHECKPOINT_EVERY;
use super::blobs::{BlobReference, BlobSource};
use super::file::{ArchiveFile, ArchiveOptions, KeyChooser};
use super::record::ArchiveRecord;
use crate::crypto::random_bytes;
use crate::error::{Error, Result};
use crate::files::{ARCHIVE_EXTENSION, FileKey};
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// An archive: its parts, `name.sba`, `name.000002.sba`, …, in a directory; one writer at a time.
pub struct ArchiveSet {
    pub(super) directory: PathBuf,
    pub(super) name: String,
    pub(super) options: Option<ArchiveOptions>,
    pub(super) keys: KeyChooser,
    pub(super) parts: Vec<ArchiveFile>,
    pub(super) lock: Option<File>,
}

impl std::fmt::Debug for ArchiveSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArchiveSet")
            .field("directory", &self.directory)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

pub(super) fn part_number(file: &str, name: &str) -> Option<u32> {
    let stem = file.strip_suffix(ARCHIVE_EXTENSION)?;
    let (base, number) = stem.rsplit_once('.')?;
    (base == name && number.len() == 6 && number.bytes().all(|b| b.is_ascii_digit()))
        .then(|| number.parse().ok())
        .flatten()
}

pub(super) fn is_numbered_part(file: &str) -> bool {
    file.strip_suffix(ARCHIVE_EXTENSION)
        .and_then(|s| s.rsplit_once('.'))
        .is_some_and(|(_, n)| n.len() == 6 && n.bytes().all(|b| b.is_ascii_digit()))
}

impl ArchiveSet {
    /// Opens an archive for writing (creating it when missing).
    ///
    /// # Errors
    ///
    /// Fails when the directory cannot be created, another process holds the archive's lock, or an existing part does
    /// not open with the keys.
    pub fn open(
        directory: &Path,
        name: &str,
        options: ArchiveOptions,
        keys: KeyChooser,
    ) -> Result<Self> {
        let options = options.clamped();
        std::fs::create_dir_all(directory)?;
        let lock_path = directory.join(format!("{name}{ARCHIVE_EXTENSION}.lock"));
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_path)?;
        lock.try_lock().map_err(|e| match e {
            TryLockError::WouldBlock => {
                Error::invalid(format!("The archive {name} is open for writing elsewhere"))
            }
            TryLockError::Error(e) => e.into(),
        })?;
        let mut parts = open_parts(directory, name, &keys, true, options.checkpoint_every)?;
        if parts.is_empty() {
            parts.push(ArchiveFile::create(
                &Self::part_path(directory, name, 1),
                &options,
                1,
                1,
            )?);
        }
        let set = Self {
            directory: directory.into(),
            name: name.into(),
            options: Some(options),
            keys,
            parts,
            lock: Some(lock),
        };
        set.verify()?;
        Ok(set)
    }

    /// Opens an archive for reading.
    ///
    /// # Errors
    ///
    /// Fails when the archive has no parts, or a part does not open with the keys.
    pub fn read(directory: &Path, name: &str, keys: KeyChooser) -> Result<Self> {
        let parts = open_parts(directory, name, &keys, false, DEFAULT_CHECKPOINT_EVERY)?;
        if parts.is_empty() {
            return Err(Error::invalid(format!(
                "No archive {}",
                Self::part_path(directory, name, 1).display()
            )));
        }
        let set = Self {
            directory: directory.into(),
            name: name.into(),
            options: None,
            keys,
            parts,
            lock: None,
        };
        set.verify()?;
        Ok(set)
    }

    /// The names of the archives in a directory.
    ///
    /// # Errors
    ///
    /// Fails when the directory cannot be read.
    pub fn list(directory: &Path) -> Result<Vec<String>> {
        if !directory.is_dir() {
            return Ok(vec![]);
        }
        let mut names: Vec<String> = std::fs::read_dir(directory)?
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|f| f.ends_with(ARCHIVE_EXTENSION) && !is_numbered_part(f))
            .map(|f| f[..f.len() - ARCHIVE_EXTENSION.len()].to_owned())
            .collect();
        names.sort();
        Ok(names)
    }

    /// The path of a part.
    #[must_use]
    pub fn part_path(directory: &Path, name: &str, part: u32) -> PathBuf {
        if part == 1 {
            directory.join(format!("{name}{ARCHIVE_EXTENSION}"))
        } else {
            directory.join(format!("{name}.{part:06}{ARCHIVE_EXTENSION}"))
        }
    }

    fn verify(&self) -> Result<()> {
        let mut identity = None;
        let mut next_seq = 1;
        for part in &self.parts {
            match identity {
                None => identity = Some(part.archive_uuid),
                Some(id) if id != part.archive_uuid => {
                    return Err(Error::integrity(format!(
                        "{} belongs to another archive",
                        part.path.display()
                    )));
                }
                _ => {}
            }
            if Self::part_path(&self.directory, &self.name, part.part).file_name()
                != part.path.file_name()
            {
                return Err(Error::integrity(format!(
                    "{} is not part {}",
                    part.path.display(),
                    part.part
                )));
            }
            if part.first_seq < next_seq {
                return Err(Error::integrity(format!(
                    "{} repeats sequence numbers of an earlier part",
                    part.path.display()
                )));
            }
            next_seq = part.next_seq;
        }
        Ok(())
    }

    fn options(&self) -> Result<&ArchiveOptions> {
        self.options
            .as_ref()
            .ok_or_else(|| Error::invalid(format!("The archive {} is open for reading", self.name)))
    }

    /// Appends a record with blobs; returns its sequence number.
    ///
    /// # Errors
    ///
    /// Fails when the archive is open only for reading, or writing a blob or the record fails.
    pub fn append(&mut self, mut record: ArchiveRecord, blobs: Vec<BlobSource>) -> Result<i64> {
        self.options()?;
        let last = self.writable_part()?;
        for blob in blobs {
            record.blobs.push(last.append_blob(blob)?);
        }
        last.append(record)
    }

    fn writable_part(&mut self) -> Result<&mut ArchiveFile> {
        let options = self.options()?.clone();
        let last = self
            .parts
            .last_mut()
            .ok_or_else(|| Error::invalid("The archive has no parts"))?;
        if last.size() < options.part_max_bytes && last.damage.is_none() {
            return Ok(self.parts.last_mut().unwrap());
        }
        last.flush()?;
        let number = last.part + 1;
        let options = ArchiveOptions {
            archive_uuid: last.archive_uuid,
            ..options
        };
        let first_seq = self.parts.iter().map(|p| p.next_seq).max().unwrap_or(1);
        let next = ArchiveFile::create(
            &Self::part_path(&self.directory, &self.name, number),
            &options,
            number,
            first_seq,
        )?;
        self.parts.push(next);
        Ok(self.parts.last_mut().unwrap())
    }

    /// Writes pending records.
    ///
    /// # Errors
    ///
    /// Fails when writing fails.
    pub fn flush(&mut self) -> Result<()> {
        if self.options.is_some()
            && let Some(last) = self.parts.last_mut()
        {
            last.flush()?;
        }
        Ok(())
    }

    /// Whether records wait to be written.
    pub fn is_dirty(&self) -> bool {
        self.options.is_some() && self.parts.last().is_some_and(ArchiveFile::is_dirty)
    }

    /// Locks every encrypted part with other keys.
    ///
    /// # Errors
    ///
    /// Fails when the archive is open only for reading, or rewriting a part fails.
    pub fn rewrap(&mut self, locks: &[FileKey]) -> Result<()> {
        let checkpoint_every = self.options()?.checkpoint_every;
        let count = self.parts.len();
        for i in 0..count {
            if !self.parts[i].header.is_encrypted() {
                continue;
            }
            if i + 1 < count {
                let path = self.parts[i].path.clone();
                ArchiveFile::open(&path, &self.keys, true, checkpoint_every)?.rewrap(locks)?;
                let first = locks[0].clone();
                let chooser: KeyChooser = Arc::new(move |_| Some(first.clone()));
                self.parts[i] = ArchiveFile::open(&path, &chooser, false, checkpoint_every)?;
            } else {
                self.parts[i].rewrap(locks)?;
            }
        }
        Ok(())
    }

    /// The newest record of a key.
    ///
    /// # Errors
    ///
    /// Fails when a part cannot be read or a block does not open.
    pub fn get(&self, key: &str) -> Result<Option<ArchiveRecord>> {
        for part in self.parts.iter().rev() {
            if let Some(r) = part.get(key)? {
                return Ok(Some(r));
            }
        }
        Ok(None)
    }

    /// Copies a blob out, checking it.
    ///
    /// # Errors
    ///
    /// Fails when the archive has no such part, or the blob cannot be read or does not check.
    pub fn copy_blob(&self, blob: &BlobReference, out: &mut dyn Write) -> Result<()> {
        self.parts
            .iter()
            .find(|p| p.part == blob.part)
            .ok_or_else(|| Error::invalid(format!("The archive has no part {}", blob.part)))?
            .copy_blob(blob, out)
    }

    /// A blob's bytes.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::copy_blob`] does.
    pub fn read_blob(&self, blob: &BlobReference) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(blob.size.min(64 * 1024 * 1024) as usize);
        self.copy_blob(blob, &mut out)?;
        Ok(out)
    }

    /// Every record, in order.
    pub fn scan(&self) -> impl Iterator<Item = Result<ArchiveRecord>> + '_ {
        self.parts.iter().flat_map(ArchiveFile::scan)
    }

    /// Records with times in a range.
    pub fn between(&self, from: i64, to: i64) -> impl Iterator<Item = Result<ArchiveRecord>> + '_ {
        self.parts.iter().flat_map(move |p| p.between(from, to))
    }

    /// Records with sequence numbers in a range.
    pub fn range(
        &self,
        from_seq: i64,
        to_seq: i64,
    ) -> impl Iterator<Item = Result<ArchiveRecord>> + '_ {
        self.parts
            .iter()
            .flat_map(move |p| p.range(from_seq, to_seq))
    }

    /// The newest `limit` live records (one per key) older than `before`, newest first.
    ///
    /// # Errors
    ///
    /// Fails when a part cannot be read or a block does not open.
    pub fn before(&self, before: i64, limit: usize) -> Result<Vec<ArchiveRecord>> {
        if limit == 0 {
            return Ok(vec![]);
        }
        let mut seen = HashSet::new();
        let mut page: std::collections::BTreeMap<(i64, String), ArchiveRecord> =
            std::collections::BTreeMap::new();
        let mut consider =
            |record: &ArchiveRecord,
             page: &mut std::collections::BTreeMap<(i64, String), ArchiveRecord>| {
                if !seen.insert(record.key.clone()) || record.deleted || record.time >= before {
                    return;
                }
                let oldest = page.keys().next().map(|(t, _)| *t);
                if page.len() < limit {
                    page.insert((record.time, record.key.clone()), record.clone());
                } else if oldest.is_some_and(|t| record.time > t) {
                    page.pop_first();
                    page.insert((record.time, record.key.clone()), record.clone());
                }
            };
        for part in self.parts.iter().rev() {
            for record in part.pending.iter().rev() {
                consider(record, &mut page);
            }
            for block in part.index.iter().rev() {
                if page.len() >= limit
                    && page
                        .keys()
                        .next()
                        .is_some_and(|(t, _)| block.prefix_max_time < *t)
                {
                    break;
                }
                for record in part.read_block(block)?.iter().rev() {
                    consider(record, &mut page);
                }
            }
        }
        Ok(page.into_values().rev().collect())
    }

    /// The live records: the newest of each key, unless it is a deletion.
    ///
    /// # Limitations
    ///
    /// Every key is held in memory, which suits client-sized archives.
    ///
    /// # Errors
    ///
    /// Fails when a part cannot be read or a block does not open.
    pub fn latest(&self) -> Result<Vec<ArchiveRecord>> {
        let mut newest: HashMap<String, (i64, bool)> = HashMap::new();
        for record in self.scan() {
            let record = record?;
            newest.insert(record.key.clone(), (record.seq, record.deleted));
        }
        let mut live = Vec::new();
        for record in self.scan() {
            let record = record?;
            if !record.deleted && newest.get(&record.key) == Some(&(record.seq, false)) {
                live.push(record);
            }
        }
        Ok(live)
    }

    /// Copies the live records (and their blobs) of an archive into a new one.
    ///
    /// # Errors
    ///
    /// Fails when the target exists and `replace` is false, or reading the source or writing the copy fails.
    pub fn copy_latest(
        source: &ArchiveSet,
        directory: &Path,
        name: &str,
        options: ArchiveOptions,
        replace: bool,
    ) -> Result<()> {
        if Self::part_path(directory, name, 1).exists() {
            if !replace {
                return Err(Error::invalid(format!(
                    "{} exists",
                    Self::part_path(directory, name, 1).display()
                )));
            }
            delete_parts(directory, name)?;
        }
        let mut target = Self::open(directory, name, options, Arc::new(|_| None))?;
        for record in source.latest()? {
            let mut blobs = Vec::new();
            for blob in &record.blobs {
                blobs.push(BlobSource::of_bytes(
                    &blob.name,
                    blob.content_type.as_deref(),
                    source.read_blob(blob)?,
                ));
            }
            target.append(
                ArchiveRecord {
                    seq: 0,
                    blobs: vec![],
                    ..record
                },
                blobs,
            )?;
        }
        target.close()
    }

    /// Rewrites the archive with only its live records.
    ///
    /// # Errors
    ///
    /// Fails when the archive is open only for reading, or reading or writing fails; the archive is left as it was.
    pub fn compact(&mut self) -> Result<()> {
        let options = self.options()?.clone();
        self.flush()?;
        let temporary = format!("{}.compacting-{}", self.name, hex::encode(random_bytes(4)));
        let first = self
            .parts
            .first()
            .ok_or_else(|| Error::invalid("The archive has no parts"))?;
        let options = ArchiveOptions {
            archive_uuid: first.archive_uuid,
            kind: first.kind.clone(),
            properties: first.properties.clone(),
            ..options
        };
        Self::copy_latest(self, &self.directory, &temporary, options, true)?;
        for mut part in self.parts.drain(..) {
            part.close()?;
        }
        delete_parts(&self.directory, &self.name)?;
        let mut number = 1;
        while Self::part_path(&self.directory, &temporary, number).exists() {
            std::fs::rename(
                Self::part_path(&self.directory, &temporary, number),
                Self::part_path(&self.directory, &self.name, number),
            )?;
            number += 1;
        }
        let _ = std::fs::remove_file(
            self.directory
                .join(format!("{temporary}{ARCHIVE_EXTENSION}.lock")),
        );
        let checkpoint_every = self.options()?.checkpoint_every;
        self.parts = open_parts(
            &self.directory,
            &self.name,
            &self.keys,
            true,
            checkpoint_every,
        )?;
        Ok(())
    }

    /// How many records it holds.
    #[must_use]
    pub fn record_count(&self) -> i64 {
        self.parts.iter().map(|p| p.records).sum()
    }

    /// The newest sequence number.
    #[must_use]
    pub fn last_seq(&self) -> i64 {
        self.parts.iter().map(|p| p.next_seq).max().unwrap_or(1) - 1
    }

    /// The archive's parts, in order.
    #[must_use]
    pub fn parts(&self) -> &[ArchiveFile] {
        &self.parts
    }

    /// What the archive holds.
    #[must_use]
    pub fn kind(&self) -> &str {
        self.parts.first().map_or("", |p| p.kind.as_str())
    }

    /// The archive's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Writes what is pending and releases the archive.
    ///
    /// # Errors
    ///
    /// Fails with the last error a part returned; every part is closed regardless.
    pub fn close(&mut self) -> Result<()> {
        let mut failure = None;
        for part in &mut self.parts {
            if let Err(e) = part.close() {
                failure = Some(e);
            }
        }
        if let Some(lock) = self.lock.take() {
            let _ = lock.unlock();
        }
        failure.map_or(Ok(()), Err)
    }
}

impl Drop for ArchiveSet {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

pub(super) fn open_parts(
    directory: &Path,
    name: &str,
    keys: &KeyChooser,
    writable: bool,
    checkpoint_every: usize,
) -> Result<Vec<ArchiveFile>> {
    let mut numbers = Vec::new();
    if ArchiveSet::part_path(directory, name, 1).exists() {
        numbers.push(1);
    }
    if directory.is_dir() {
        for entry in std::fs::read_dir(directory)? {
            if let Some(n) = entry?
                .file_name()
                .to_str()
                .and_then(|f| part_number(f, name))
            {
                numbers.push(n);
            }
        }
    }
    numbers.sort_unstable();
    let last = numbers.len().saturating_sub(1);
    numbers
        .iter()
        .enumerate()
        .map(|(i, n)| {
            ArchiveFile::open(
                &ArchiveSet::part_path(directory, name, *n),
                keys,
                writable && i == last,
                checkpoint_every,
            )
        })
        .collect()
}

pub(super) fn delete_parts(directory: &Path, name: &str) -> Result<()> {
    let _ = std::fs::remove_file(ArchiveSet::part_path(directory, name, 1));
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        if entry
            .file_name()
            .to_str()
            .and_then(|f| part_number(f, name))
            .is_some()
        {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}
