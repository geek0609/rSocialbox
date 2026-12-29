//! One archive file (`.sba`): its header, sections, blocks and footer.

use super::blobs::{BlobReference, BlobSource, copy_blob, read_blob_info, write_blob};
use super::index::Block;
use super::record::ArchiveRecord;
use super::{
    CACHE_BLOCKS, DEFAULT_BLOCK_SIZE, DEFAULT_CHECKPOINT_EVERY, DEFAULT_PART_SIZE, FOOTER_MAGIC,
    FOOTER_PAYLOAD, FOOTER_SECTION, Frame, HEADER_SIZE, MAX_SECTION, crc32c, deflate, frame_bytes,
    inflate, malformed, map, number, open_section, read_frame, read_payload, seal_section,
};
use crate::crypto::{KEY_LENGTH, random_bytes};
use crate::encoding::{Encoding, Value, decode, encode, map_get};
use crate::error::{Error, Result};
use crate::files::{
    ARCHIVE, FLAG_ARCHIVE, FLAG_ENCRYPTED, FRAME, FileKey, Header, TAG_BLOB, TAG_BLOCK,
    TAG_CHECKPOINT, TAG_FOOTER, TAG_OBJECT, encode_header, protect, read_exact_at,
    read_file_header, unlock, write_all_at,
};
use crate::locks::Lock;
use crate::protocol::now_ms;
use std::collections::{HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

/// How an archive is written.
#[derive(Debug, Clone)]
pub struct ArchiveOptions {
    /// The archive's identity (shared by its parts).
    pub archive_uuid: Uuid,
    /// What the archive holds, as its readers name it.
    pub kind: String,
    /// What locks new parts (none: cleartext).
    pub locks: Vec<FileKey>,
    /// Whether blocks are compressed.
    pub compress: bool,
    /// Bytes of records per block.
    pub block_size: usize,
    /// Size past which a new part starts.
    pub part_max_bytes: u64,
    /// How many blocks are written between checkpoints.
    pub checkpoint_every: usize,
    /// Properties sealed into each part.
    pub properties: Vec<(Value, Value)>,
}

impl ArchiveOptions {
    /// Default options for an archive of a kind.
    #[must_use]
    pub fn of(kind: &str, locks: Vec<FileKey>) -> Self {
        Self {
            archive_uuid: crate::crypto::uuid_v7(),
            kind: kind.into(),
            locks,
            compress: true,
            block_size: DEFAULT_BLOCK_SIZE,
            part_max_bytes: DEFAULT_PART_SIZE,
            checkpoint_every: DEFAULT_CHECKPOINT_EVERY,
            properties: vec![],
        }
    }

    pub(super) fn clamped(mut self) -> Self {
        self.block_size = self.block_size.clamp(4 * 1024, 64 * 1024 * 1024);
        self.part_max_bytes = self.part_max_bytes.max(1024 * 1024);
        self.checkpoint_every = self.checkpoint_every.clamp(1, 4096);
        self
    }
}

/// Picks the key that unlocks a part from its header.
pub type KeyChooser = Arc<dyn Fn(&Header) -> Option<FileKey> + Send + Sync>;

/// One part (`.sba` file) of an archive.
pub struct ArchiveFile {
    pub(super) path: PathBuf,
    pub(super) file: File,
    pub(super) header: Header,
    pub(super) file_key: Option<Vec<u8>>,
    pub(super) writable: bool,
    pub(super) archive_uuid: Uuid,
    pub(super) part: u32,
    pub(super) first_seq: i64,
    pub(super) kind: String,
    pub(super) properties: Vec<(Value, Value)>,
    pub(super) compress: bool,
    pub(super) block_size: usize,
    pub(super) checkpoint_every: usize,
    pub(super) index: Vec<Block>,
    pub(super) cache: Mutex<VecDeque<(u64, Arc<Vec<ArchiveRecord>>)>>,
    pub(super) since_checkpoint: Vec<Block>,
    pub(super) pending: Vec<ArchiveRecord>,
    pub(super) pending_bytes: usize,
    pub(super) data_end: u64,
    pub(super) footer_present: bool,
    pub(super) last_checkpoint: i64,
    pub(super) next_seq: i64,
    pub(super) records: i64,
    pub(super) damage: Option<String>,
}

impl std::fmt::Debug for ArchiveFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArchiveFile")
            .field("path", &self.path)
            .field("part", &self.part)
            .finish_non_exhaustive()
    }
}

pub(super) struct Footer {
    pub(super) checkpoint: i64,
    pub(super) data_end: u64,
    pub(super) next_seq: i64,
    pub(super) records: i64,
}

impl ArchiveFile {
    fn new(
        path: &Path,
        file: File,
        header: Header,
        file_key: Option<Vec<u8>>,
        writable: bool,
        descriptor: &Value,
        checkpoint_every: usize,
    ) -> Result<Self> {
        let archive_uuid = map_get(descriptor, "archive_uuid")
            .and_then(Value::as_str)
            .and_then(|u| Uuid::parse_str(u).ok())
            .ok_or_else(|| malformed("description"))?;
        let compress = header.property("compression").and_then(Value::as_str) == Some("zlib");
        let block_size = header
            .property("block_size")
            .and_then(Value::as_i64)
            .map_or(DEFAULT_BLOCK_SIZE, |s| {
                s.clamp(4096, 64 * 1024 * 1024) as usize
            });
        let first_seq = number(map_get(descriptor, "first_seq"))?;
        Ok(Self {
            path: path.to_owned(),
            file,
            header,
            file_key,
            writable,
            archive_uuid,
            part: number(map_get(descriptor, "part"))? as u32,
            first_seq,
            kind: map_get(descriptor, "type")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            properties: match map_get(descriptor, "properties") {
                Some(Value::Map(m)) => m.clone(),
                _ => vec![],
            },
            compress,
            block_size,
            checkpoint_every,
            index: Vec::new(),
            cache: Mutex::new(VecDeque::new()),
            since_checkpoint: Vec::new(),
            pending: Vec::new(),
            pending_bytes: 0,
            data_end: 0,
            footer_present: false,
            last_checkpoint: -1,
            next_seq: first_seq,
            records: 0,
            damage: None,
        })
    }

    fn key(&self) -> Option<&[u8]> {
        self.file_key.as_deref()
    }

    /// Creates a part.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be created or its header written.
    pub fn create(
        path: &Path,
        options: &ArchiveOptions,
        part: u32,
        first_seq: i64,
    ) -> Result<Self> {
        let mut cleartext: Vec<(Value, Value)> = vec![
            (
                "archive_uuid".into(),
                options.archive_uuid.to_string().into(),
            ),
            ("part".into(), Value::from(i64::from(part))),
            ("first_seq".into(), Value::from(first_seq)),
            (
                "compression".into(),
                if options.compress { "zlib" } else { "none" }.into(),
            ),
            ("block_size".into(), Value::from(options.block_size as i64)),
            ("created".into(), Value::from(now_ms())),
        ];
        let mut flags = FLAG_ARCHIVE;
        let file_key = (!options.locks.is_empty()).then(|| random_bytes(KEY_LENGTH));
        if let Some(k) = &file_key {
            cleartext.push(("protection".into(), protect(k, ARCHIVE, &options.locks)?));
            flags |= FLAG_ENCRYPTED;
        }
        cleartext.push(("file_uuid".into(), Value::Binary(random_bytes(16))));
        let mut size = HEADER_SIZE;
        let (header, header_bytes) = loop {
            match encode_header(flags, ARCHIVE, cleartext.clone(), size) {
                Ok(h) => break h,
                Err(e) if size > 1024 * 1024 => return Err(e),
                Err(_) => size *= 2,
            }
        };
        let descriptor = map(vec![
            ("archive_uuid", options.archive_uuid.to_string().into()),
            ("part", Value::from(i64::from(part))),
            ("first_seq", Value::from(first_seq)),
            ("type", options.kind.as_str().into()),
            ("properties", Value::Map(options.properties.clone())),
        ]);
        let object = seal_section(
            file_key.as_deref(),
            &header,
            TAG_OBJECT,
            0,
            encode(Encoding::Msgpack, &descriptor)?,
        )?;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)?;
        let created = (|| -> Result<Self> {
            write_all_at(&file, &header_bytes, 0)?;
            write_all_at(
                &file,
                &frame_bytes(TAG_OBJECT, object.len() as u64),
                header.length as u64,
            )?;
            write_all_at(&file, &object, (header.length + FRAME) as u64)?;
            let mut part = Self::new(
                path,
                file.try_clone()?,
                header,
                file_key,
                true,
                &descriptor,
                options.checkpoint_every,
            )?;
            part.data_end = (FRAME + object.len()) as u64;
            part.write_footer()?;
            part.file.sync_all()?;
            Ok(part)
        })();
        if created.is_err() {
            let _ = std::fs::remove_file(path);
        }
        created
    }

    /// Opens a part.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be opened, is not an archive part, does not open with the keys, or is damaged beyond
    /// its last checkpoint.
    pub fn open(
        path: &Path,
        keys: &KeyChooser,
        writable: bool,
        checkpoint_every: usize,
    ) -> Result<Self> {
        let file = OpenOptions::new().read(true).write(writable).open(path)?;
        let header = read_file_header(&file)?;
        if !header.is_archive() || header.mime != ARCHIVE {
            return Err(Error::invalid(format!(
                "{} is not a Socialbox archive",
                path.display()
            )));
        }
        let file_key = if header.is_encrypted() {
            Some(unlock(&header, keys(&header).as_ref())?)
        } else {
            None
        };
        let sections_end = file.metadata()?.len().saturating_sub(header.length as u64);
        let object = read_frame(&file, &header, 0, sections_end)?;
        if object.tag != TAG_OBJECT {
            return Err(Error::invalid(format!(
                "{} has no archive description",
                path.display()
            )));
        }
        let stored = read_payload(&file, &header, &object, 64 * 1024)?;
        let descriptor = decode(
            Encoding::Msgpack,
            &open_section(file_key.as_deref(), &header, TAG_OBJECT, 0, stored)?,
        )?;
        let same = |k: &str| {
            map_get(&descriptor, k).map(ToString::to_string)
                == header.property(k).map(ToString::to_string)
        };
        if !same("archive_uuid") || !same("part") || !same("first_seq") {
            return Err(Error::integrity(format!(
                "{}: the header does not match the archive's sealed description",
                path.display()
            )));
        }
        let mut part = Self::new(
            path,
            file,
            header,
            file_key,
            writable,
            &descriptor,
            checkpoint_every,
        )?;
        part.load(object.end(), sections_end)?;
        Ok(part)
    }

    fn load(&mut self, object_end: u64, sections_end: u64) -> Result<()> {
        if let Some(footer) = self.read_footer(object_end, sections_end)? {
            self.data_end = footer.data_end;
            self.footer_present = true;
            let scan_from = if footer.checkpoint >= 0 {
                self.load_checkpoints(footer.checkpoint as u64)?
            } else {
                object_end
            };
            self.next_seq = self.next_seq.max(footer.next_seq);
            self.records = footer.records;
            self.scan_sections(scan_from, self.data_end, false)?;
            return Ok(());
        }
        let (mut position, mut newest, mut tail) = (object_end, None, sections_end);
        while position < sections_end {
            let frame = match read_frame(&self.file, &self.header, position, sections_end) {
                Ok(f) => f,
                Err(e) if e.is_read_failure() => return Err(e),
                Err(_) => {
                    tail = position;
                    break;
                }
            };
            if frame.tag == TAG_CHECKPOINT {
                newest = Some(frame.offset);
            } else if frame.tag == TAG_FOOTER {
                tail = position;
                break;
            }
            position = frame.end();
        }
        self.data_end = tail;
        let mut indexed = object_end;
        if let Some(n) = newest {
            match self.load_checkpoints(n) {
                Ok(end) => indexed = end,
                Err(e) if e.is_read_failure() => return Err(e),
                Err(_) => {
                    self.index.clear();
                    self.since_checkpoint.clear();
                    self.last_checkpoint = -1;
                    self.next_seq = self.first_seq;
                }
            }
        }
        self.data_end = self.scan_sections(indexed, tail, true)?;
        self.records = self.index.iter().map(|b| b.count).sum();
        if self.writable && self.damage.is_none() {
            self.file
                .set_len(self.header.length as u64 + self.data_end)?;
            self.write_footer()?;
            self.file.sync_all()?;
        }
        Ok(())
    }

    fn add_block(&mut self, mut block: Block) -> Block {
        let prefix = self.index.last().map_or(i64::MIN, |b| b.prefix_max_time);
        block.prefix_max_time = prefix.max(block.max_time);
        self.index.push(block.clone());
        block
    }

    fn load_checkpoints(&mut self, newest: u64) -> Result<u64> {
        let mut chain = Vec::new();
        let mut position = newest as i64;
        let mut seen = HashSet::new();
        while position >= 0 {
            if !seen.insert(position) {
                return Err(Error::integrity(format!(
                    "{}: the checkpoints loop",
                    self.path.display()
                )));
            }
            let frame = read_frame(&self.file, &self.header, position as u64, self.data_end)?;
            if frame.tag != TAG_CHECKPOINT {
                return Err(Error::integrity(format!(
                    "{}: a checkpoint is missing",
                    self.path.display()
                )));
            }
            let stored = read_payload(&self.file, &self.header, &frame, MAX_SECTION)?;
            let checkpoint = decode(
                Encoding::Msgpack,
                &open_section(
                    self.key(),
                    &self.header,
                    TAG_CHECKPOINT,
                    frame.offset,
                    stored,
                )?,
            )?;
            let previous = number(map_get(&checkpoint, "previous"))?;
            if previous >= position {
                return Err(Error::integrity(format!(
                    "{}: the checkpoints are out of order",
                    self.path.display()
                )));
            }
            chain.push(checkpoint);
            position = previous;
        }
        let mut end = 0;
        for checkpoint in chain.iter().rev() {
            if let Some(Value::Array(blocks)) = map_get(checkpoint, "blocks") {
                for block in blocks {
                    let block = self.add_block(Block::decode(block)?);
                    self.next_seq = self.next_seq.max(block.max_seq + 1);
                }
            }
            end = number(map_get(checkpoint, "end"))? as u64;
            self.next_seq = self.next_seq.max(number(map_get(checkpoint, "next_seq"))?);
        }
        self.last_checkpoint = newest as i64;
        Ok(end)
    }

    fn scan_sections(&mut self, from: u64, to: u64, recovering: bool) -> Result<u64> {
        let mut position = from;
        while position < to {
            let frame = match read_frame(&self.file, &self.header, position, to) {
                Ok(f) => f,
                Err(e) if e.is_read_failure() => return Err(e),
                Err(_) if recovering => return Ok(position),
                Err(e) => {
                    return Err(Error::integrity(format!(
                        "{}: a section is cut short ({e})",
                        self.path.display()
                    )));
                }
            };
            if frame.tag == TAG_BLOCK {
                let block = match self.decode_block(&frame) {
                    Ok(b) => b,
                    Err(e) if e.is_read_failure() => return Err(e),
                    Err(_) if recovering && frame.end() == to => return Ok(position),
                    Err(e) => {
                        self.damage = Some(format!(
                            "{}: the block at {} is damaged ({e})",
                            self.path.display(),
                            frame.offset
                        ));
                        return Ok(position);
                    }
                };
                let entry = self.add_block(Block::of(&frame, &block));
                self.next_seq = self.next_seq.max(entry.max_seq + 1);
                self.since_checkpoint.push(entry);
            }
            position = frame.end();
        }
        Ok(position)
    }

    /// Appends a record; returns its sequence number.
    ///
    /// # Errors
    ///
    /// Fails when the part is open only for reading or damaged, or writing a full block fails.
    pub fn append(&mut self, mut record: ArchiveRecord) -> Result<i64> {
        self.require_writable()?;
        let seq = self.next_seq;
        record.seq = seq;
        self.pending_bytes += record.object.len()
            + record.key.len() * 2
            + record.kind.len()
            + 48
            + record.blobs.len() * 64;
        self.pending.push(record);
        self.next_seq = seq + 1;
        self.records += 1;
        if self.pending_bytes >= self.block_size {
            self.write_block()?;
        }
        Ok(seq)
    }

    /// Stores a blob; returns where.
    ///
    /// # Errors
    ///
    /// Fails when the part is open only for reading or damaged, or reading the source or writing fails.
    pub fn append_blob(&mut self, source: BlobSource) -> Result<BlobReference> {
        self.require_writable()?;
        self.remove_footer()?;
        let (name, content_type, size) = (
            source.name.clone(),
            source.content_type.clone(),
            source.size,
        );
        let mut at = self.header.length as u64 + self.data_end;
        let file = &self.file;
        let mut put = |bytes: &[u8]| -> Result<()> {
            write_all_at(file, bytes, at)?;
            at += bytes.len() as u64;
            Ok(())
        };
        let frame = write_blob(&mut put, &self.header, self.key(), self.data_end, source)?;
        self.data_end = frame.end();
        Ok(BlobReference {
            name,
            content_type,
            size,
            part: self.part,
            offset: frame.offset,
        })
    }

    /// Copies a blob out, checking it.
    ///
    /// # Errors
    ///
    /// Fails when the blob is in another part, or cannot be read or does not check.
    pub fn copy_blob(&self, blob: &BlobReference, out: &mut dyn Write) -> Result<()> {
        if blob.part != self.part {
            return Err(Error::invalid(format!("The blob is in part {}", blob.part)));
        }
        let end = self
            .file
            .metadata()?
            .len()
            .saturating_sub(self.header.length as u64);
        let frame = read_frame(&self.file, &self.header, blob.offset, end)?;
        if frame.tag != TAG_BLOB {
            return Err(Error::integrity(format!("No blob at {}", blob.offset)));
        }
        let info = read_blob_info(&self.file, &self.header, self.key(), frame)?;
        if info.name != blob.name || info.size != blob.size {
            return Err(Error::integrity(format!(
                "The blob at {} is not {}",
                blob.offset, blob.name
            )));
        }
        copy_blob(&self.file, &self.header, self.key(), &info, out)
    }

    /// Writes pending records, a checkpoint when due, and the footer.
    ///
    /// # Errors
    ///
    /// Fails when writing fails.
    pub fn flush(&mut self) -> Result<()> {
        if !self.writable || self.damage.is_some() {
            return Ok(());
        }
        self.write_block()?;
        if self.since_checkpoint.len() >= self.checkpoint_every {
            self.write_checkpoint()?;
        }
        if !self.footer_present {
            self.file.sync_data()?;
            self.write_footer()?;
            self.file.sync_data()?;
        }
        Ok(())
    }

    /// Whether records wait to be written.
    pub fn is_dirty(&self) -> bool {
        !self.pending.is_empty() || (self.writable && !self.footer_present)
    }

    fn write_block(&mut self) -> Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        self.remove_footer()?;
        let plain = encode(
            Encoding::Msgpack,
            &Value::Array(self.pending.iter().map(ArchiveRecord::encode).collect()),
        )?;
        let packed = if self.compress {
            deflate(&plain)?
        } else {
            plain
        };
        let offset = self.data_end;
        let payload = seal_section(self.key(), &self.header, TAG_BLOCK, offset, packed)?;
        write_all_at(
            &self.file,
            &frame_bytes(TAG_BLOCK, payload.len() as u64),
            self.header.length as u64 + offset,
        )?;
        write_all_at(
            &self.file,
            &payload,
            self.header.length as u64 + offset + FRAME as u64,
        )?;
        let frame = Frame {
            tag: TAG_BLOCK,
            offset,
            length: payload.len() as u64,
        };
        // only once written, so a full disk loses nothing
        let records = std::mem::take(&mut self.pending);
        let block = self.add_block(Block::of(&frame, &records));
        self.remember(offset, Arc::new(records));
        self.since_checkpoint.push(block);
        self.data_end = frame.end();
        self.pending_bytes = 0;
        Ok(())
    }

    fn write_checkpoint(&mut self) -> Result<()> {
        if self.since_checkpoint.is_empty() {
            return Ok(());
        }
        self.remove_footer()?;
        let offset = self.data_end;
        let checkpoint = map(vec![
            ("previous", Value::from(self.last_checkpoint)),
            ("end", Value::from(offset as i64)),
            ("next_seq", Value::from(self.next_seq)),
            (
                "blocks",
                Value::Array(self.since_checkpoint.iter().map(Block::encode).collect()),
            ),
        ]);
        let payload = seal_section(
            self.key(),
            &self.header,
            TAG_CHECKPOINT,
            offset,
            encode(Encoding::Msgpack, &checkpoint)?,
        )?;
        write_all_at(
            &self.file,
            &frame_bytes(TAG_CHECKPOINT, payload.len() as u64),
            self.header.length as u64 + offset,
        )?;
        write_all_at(
            &self.file,
            &payload,
            self.header.length as u64 + offset + FRAME as u64,
        )?;
        self.last_checkpoint = offset as i64;
        self.data_end = offset + FRAME as u64 + payload.len() as u64;
        self.since_checkpoint.clear();
        Ok(())
    }

    fn write_footer(&mut self) -> Result<()> {
        let mut payload = Vec::with_capacity(FOOTER_PAYLOAD);
        payload.extend_from_slice(&FOOTER_MAGIC.to_be_bytes());
        payload.extend_from_slice(&self.last_checkpoint.to_be_bytes());
        payload.extend_from_slice(&(self.data_end as i64).to_be_bytes());
        payload.extend_from_slice(&self.next_seq.to_be_bytes());
        payload.extend_from_slice(&self.records.to_be_bytes());
        let crc = crc32c(&payload);
        payload.extend_from_slice(&crc.to_be_bytes());
        let at = self.header.length as u64 + self.data_end;
        write_all_at(
            &self.file,
            &frame_bytes(TAG_FOOTER, FOOTER_PAYLOAD as u64),
            at,
        )?;
        write_all_at(&self.file, &payload, at + FRAME as u64)?;
        self.footer_present = true;
        Ok(())
    }

    fn remove_footer(&mut self) -> Result<()> {
        if self.footer_present {
            self.file
                .set_len(self.header.length as u64 + self.data_end)?;
            self.footer_present = false;
        }
        Ok(())
    }

    fn require_writable(&self) -> Result<()> {
        if !self.writable {
            return Err(Error::invalid(format!(
                "{} is open for reading",
                self.path.display()
            )));
        }
        match &self.damage {
            Some(d) => Err(Error::invalid(d.clone())),
            None => Ok(()),
        }
    }

    fn read_footer(&self, object_end: u64, sections_end: u64) -> Result<Option<Footer>> {
        let Some(at) = sections_end
            .checked_sub(FOOTER_SECTION)
            .filter(|a| *a >= object_end)
        else {
            return Ok(None);
        };
        let mut bytes = [0u8; FOOTER_SECTION as usize];
        read_exact_at(&self.file, &mut bytes, self.header.length as u64 + at)?;
        if bytes[0] != TAG_FOOTER
            || u64::from_be_bytes(bytes[1..9].try_into().unwrap()) != FOOTER_PAYLOAD as u64
        {
            return Ok(None);
        }
        let payload = &bytes[FRAME..];
        let field =
            |i: usize| i64::from_be_bytes(payload[4 + i * 8..12 + i * 8].try_into().unwrap());
        let magic = u32::from_be_bytes(payload[..4].try_into().unwrap());
        let crc = u32::from_be_bytes(payload[36..40].try_into().unwrap());
        let (checkpoint, data_end) = (field(0), field(1));
        if magic != FOOTER_MAGIC
            || crc != crc32c(&payload[..36])
            || data_end != at as i64
            || checkpoint >= data_end
        {
            return Ok(None);
        }
        Ok(Some(Footer {
            checkpoint,
            data_end: at,
            next_seq: field(2),
            records: field(3),
        }))
    }

    /// The newest record of a key.
    ///
    /// # Errors
    ///
    /// Fails when a block cannot be read or does not open.
    pub fn get(&self, key: &str) -> Result<Option<ArchiveRecord>> {
        if let Some(r) = self.pending.iter().rev().find(|r| r.key == key) {
            return Ok(Some(r.clone()));
        }
        for block in self.index.iter().rev().filter(|b| b.may_contain(key)) {
            if let Some(r) = self
                .read_block(block)?
                .iter()
                .filter(|r| r.key == key)
                .max_by_key(|r| r.seq)
            {
                return Ok(Some(r.clone()));
            }
        }
        Ok(None)
    }

    fn remember(&self, offset: u64, records: Arc<Vec<ArchiveRecord>>) {
        let mut cache = self.cache.locked();
        cache.retain(|(o, _)| *o != offset);
        cache.push_back((offset, records));
        while cache.len() > CACHE_BLOCKS {
            cache.pop_front();
        }
    }

    pub(super) fn read_block(&self, block: &Block) -> Result<Arc<Vec<ArchiveRecord>>> {
        if let Some((_, r)) = self.cache.locked().iter().find(|(o, _)| *o == block.offset) {
            return Ok(r.clone());
        }
        let records = Arc::new(self.decode_block(&Frame {
            tag: TAG_BLOCK,
            offset: block.offset,
            length: block.length,
        })?);
        self.remember(block.offset, records.clone());
        Ok(records)
    }

    fn decode_block(&self, frame: &Frame) -> Result<Vec<ArchiveRecord>> {
        let stored = read_payload(&self.file, &self.header, frame, MAX_SECTION)?;
        let packed = open_section(self.key(), &self.header, TAG_BLOCK, frame.offset, stored)?;
        let plain = if self.compress {
            inflate(&packed)?
        } else {
            packed
        };
        match decode(Encoding::Msgpack, &plain)? {
            Value::Array(list) => list.iter().map(ArchiveRecord::decode).collect(),
            _ => Err(malformed("block")),
        }
    }

    fn records<'a>(
        &'a self,
        blocks: impl Fn(&Block) -> bool + 'a,
        keep: impl Fn(&ArchiveRecord) -> bool + Copy + 'a,
    ) -> impl Iterator<Item = Result<ArchiveRecord>> + 'a {
        let stored = self
            .index
            .iter()
            .filter(move |b| blocks(b))
            .flat_map(move |b| match self.read_block(b) {
                Ok(records) => records
                    .iter()
                    .filter(|r| keep(r))
                    .cloned()
                    .map(Ok)
                    .collect::<Vec<_>>(),
                Err(e) => vec![Err(e)],
            });
        stored.chain(
            self.pending
                .iter()
                .filter(move |r| keep(r))
                .cloned()
                .map(Ok),
        )
    }

    /// Every record, in order.
    pub fn scan(&self) -> impl Iterator<Item = Result<ArchiveRecord>> + '_ {
        self.records(|_| true, |_| true)
    }

    /// Records with sequence numbers in a range.
    pub fn range(
        &self,
        from_seq: i64,
        to_seq: i64,
    ) -> impl Iterator<Item = Result<ArchiveRecord>> + '_ {
        self.records(
            move |b| b.max_seq >= from_seq && b.min_seq <= to_seq,
            move |r| r.seq >= from_seq && r.seq <= to_seq,
        )
    }

    /// Records with times in a range.
    pub fn between(&self, from: i64, to: i64) -> impl Iterator<Item = Result<ArchiveRecord>> + '_ {
        self.records(
            move |b| b.max_time >= from && b.min_time <= to,
            move |r| r.time >= from && r.time <= to,
        )
    }

    /// Locks the part with other keys (it stays encrypted with the same file key).
    ///
    /// # Errors
    ///
    /// Fails when the part is open only for reading or not encrypted, `locks` is empty, or writing the header fails.
    pub fn rewrap(&mut self, locks: &[FileKey]) -> Result<()> {
        self.require_writable()?;
        let Some(key) = self.file_key.clone().filter(|_| !locks.is_empty()) else {
            return Err(Error::invalid(
                "Only an encrypted part is rewrapped, and never into the clear",
            ));
        };
        let mut properties: Vec<(Value, Value)> = self
            .header
            .properties
            .iter()
            .filter(|(k, _)| k.as_str() != Some("protection"))
            .cloned()
            .collect();
        properties.push(("protection".into(), protect(&key, ARCHIVE, locks)?));
        let (header, bytes) =
            encode_header(self.header.flags, ARCHIVE, properties, self.header.length)?;
        write_all_at(&self.file, &bytes, 0)?;
        self.file.sync_all()?;
        self.header = header;
        Ok(())
    }

    /// The part's header.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The next sequence number.
    pub fn next_seq(&self) -> i64 {
        self.next_seq
    }

    /// The first sequence number.
    pub fn first_seq(&self) -> i64 {
        self.first_seq
    }

    /// How many records it holds.
    pub fn record_count(&self) -> i64 {
        self.records
    }

    /// The part's size on disk, in bytes.
    pub fn size(&self) -> u64 {
        self.header.length as u64
            + self.data_end
            + if self.footer_present {
                FOOTER_SECTION
            } else {
                0
            }
    }

    /// Where the part is stored.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The archive's UUID, shared by its parts.
    pub fn archive_uuid(&self) -> Uuid {
        self.archive_uuid
    }

    /// The part's number within its archive.
    pub fn part(&self) -> u32 {
        self.part
    }

    /// What the archive holds.
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// The properties sealed into the part.
    pub fn properties(&self) -> &[(Value, Value)] {
        &self.properties
    }

    /// Why the part is damaged (records past the damage are not read).
    pub fn damage(&self) -> Option<&str> {
        self.damage.as_deref()
    }

    /// Writes what is pending and the footer.
    ///
    /// # Errors
    ///
    /// Fails when writing fails.
    pub fn close(&mut self) -> Result<()> {
        if self.writable && self.damage.is_none() {
            self.write_block()?;
            self.write_checkpoint()?;
            if !self.footer_present {
                self.file.sync_data()?;
                self.write_footer()?;
            }
            self.file.sync_data()?;
            self.writable = false;
        }
        Ok(())
    }

    /// Whether a path is an archive part.
    #[must_use]
    pub fn is_archive(path: &Path) -> bool {
        File::open(path)
            .ok()
            .and_then(|f| read_file_header(&f).ok())
            .is_some_and(|h| h.is_archive())
    }
}

impl Drop for ArchiveFile {
    fn drop(&mut self) {
        let _ = self.close();
    }
}
