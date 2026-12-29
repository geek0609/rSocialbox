//! Blobs: large content stored beside an archive's records, in sealed chunks.

use super::{Frame, MAX_DESCRIPTOR, ReadAt, frame_bytes, malformed, map};
use crate::crypto::{SEAL_OVERHEAD, seal, unseal};
use crate::encoding::{Encoding, Value, decode, encode, map_get};
use crate::error::{Error, Result};
use crate::files::{CHUNK_SIZE, FRAME, Header, TAG_BLOB, chunk_aad};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

/// A blob to store: its name, content type, size and bytes.
pub struct BlobSource {
    /// The blob's name within its record.
    pub name: String,
    /// The MIME type of the content.
    pub content_type: Option<String>,
    /// The size, in bytes.
    pub size: u64,
    /// The bytes (exactly `size` of them).
    pub reader: Box<dyn Read + Send>,
}

impl std::fmt::Debug for BlobSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlobSource")
            .field("name", &self.name)
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

impl BlobSource {
    /// A blob of bytes.
    pub fn of_bytes(name: &str, content_type: Option<&str>, data: Vec<u8>) -> Self {
        Self {
            name: name.into(),
            content_type: content_type.map(str::to_owned),
            size: data.len() as u64,
            reader: Box::new(std::io::Cursor::new(data)),
        }
    }

    /// A blob of a file.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be opened.
    pub fn of_path(name: &str, content_type: Option<&str>, path: &Path) -> Result<Self> {
        let file = File::open(path)?;
        let size = file.metadata()?.len();
        Ok(Self {
            name: name.into(),
            content_type: content_type.map(str::to_owned),
            size,
            reader: Box::new(file),
        })
    }
}

/// Where a record's blob is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobReference {
    /// The blob's name within its record.
    pub name: String,
    /// The MIME type of the content.
    pub content_type: Option<String>,
    /// The size, in bytes.
    pub size: u64,
    /// The number of the part that holds the blob.
    pub part: u32,
    /// Offset of its section.
    pub offset: u64,
}

pub(super) fn chunk_count(size: u64) -> u64 {
    size.div_ceil(CHUNK_SIZE as u64).max(1)
}

pub(super) fn trailer_length() -> u64 {
    // {"sha256": <32 bytes>}: fixmap, fixstr of 6, bin8 of 32
    1 + 7 + 2 + 32
}

pub(super) struct BlobInfo {
    pub(super) name: String,
    pub(super) content_type: Option<String>,
    pub(super) size: u64,
    pub(super) frame: Frame,
    pub(super) data_offset: u64,
}

pub(super) fn write_blob(
    put: &mut dyn FnMut(&[u8]) -> Result<()>,
    header: &Header,
    key: Option<&[u8]>,
    offset: u64,
    mut source: BlobSource,
) -> Result<Frame> {
    let descriptor = map(vec![
        ("name", source.name.as_str().into()),
        ("type", source.content_type.as_deref().unwrap_or("").into()),
        ("size", Value::from(source.size as i64)),
    ]);
    let described = encode(Encoding::Msgpack, &descriptor)?;
    let sealed = match key {
        Some(k) => seal(
            k,
            &described,
            &chunk_aad(header, TAG_BLOB, offset as i64, -1, false),
        )?,
        None => described,
    };
    let chunks = chunk_count(source.size);
    let tag = if key.is_some() {
        SEAL_OVERHEAD as u64
    } else {
        0
    };
    let length =
        4 + sealed.len() as u64 + chunks * (4 + tag) + source.size + 4 + trailer_length() + tag;
    put(&frame_bytes(TAG_BLOB, length))?;
    put(&(sealed.len() as u32).to_be_bytes())?;
    put(&sealed)?;
    let mut digest = sha2::Sha256::default();
    let mut remaining = source.size;
    for i in 0..chunks {
        let want = remaining.min(CHUNK_SIZE as u64) as usize;
        let mut chunk = vec![0u8; want];
        source.reader.read_exact(&mut chunk).map_err(|_| {
            Error::invalid(format!(
                "The blob {} is shorter than its declared size",
                source.name
            ))
        })?;
        remaining -= want as u64;
        sha2::Digest::update(&mut digest, &chunk);
        let stored = match key {
            Some(k) => seal(
                k,
                &chunk,
                &chunk_aad(header, TAG_BLOB, offset as i64, i as i64, i == chunks - 1),
            )?,
            None => chunk,
        };
        put(&(stored.len() as u32).to_be_bytes())?;
        put(&stored)?;
    }
    if source.reader.read(&mut [0u8; 1])? > 0 {
        return Err(Error::invalid(format!(
            "The blob {} is longer than its declared size",
            source.name
        )));
    }
    let sum = sha2::Digest::finalize(digest).to_vec();
    let trailer = encode(
        Encoding::Msgpack,
        &map(vec![("sha256", Value::Binary(sum))]),
    )?;
    let stored = match key {
        Some(k) => seal(
            k,
            &trailer,
            &chunk_aad(header, TAG_BLOB, offset as i64, chunks as i64, true),
        )?,
        None => trailer,
    };
    put(&(stored.len() as u32).to_be_bytes())?;
    put(&stored)?;
    Ok(Frame {
        tag: TAG_BLOB,
        offset,
        length,
    })
}

pub(super) fn read_blob_info(
    file: &dyn ReadAt,
    header: &Header,
    key: Option<&[u8]>,
    frame: Frame,
) -> Result<BlobInfo> {
    let start = header.length as u64 + frame.offset + FRAME as u64;
    let mut length = [0u8; 4];
    file.read_at(&mut length, start)?;
    let length = u32::from_be_bytes(length) as usize;
    if length > MAX_DESCRIPTOR || 4 + length as u64 > frame.length {
        return Err(malformed("blob"));
    }
    let mut stored = vec![0u8; length];
    file.read_at(&mut stored, start + 4)?;
    let plain = match key {
        Some(k) => unseal(
            k,
            &stored,
            &chunk_aad(header, TAG_BLOB, frame.offset as i64, -1, false),
        )
        .map_err(|_| Error::integrity("A blob was changed, cut short or moved"))?,
        None => stored,
    };
    let descriptor = decode(Encoding::Msgpack, &plain)?;
    let name = map_get(&descriptor, "name")
        .and_then(Value::as_str)
        .ok_or_else(|| malformed("blob"))?
        .to_owned();
    let size = map_get(&descriptor, "size")
        .and_then(Value::as_i64)
        .filter(|s| *s >= 0)
        .ok_or_else(|| malformed("blob"))? as u64;
    let tag = if key.is_some() {
        SEAL_OVERHEAD as u64
    } else {
        0
    };
    if 4 + length as u64 + chunk_count(size) * (4 + tag) + size + 4 + trailer_length() + tag
        != frame.length
    {
        return Err(malformed("blob"));
    }
    let content_type = map_get(&descriptor, "type")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
        .map(str::to_owned);
    Ok(BlobInfo {
        name,
        content_type,
        size,
        frame,
        data_offset: frame.offset + FRAME as u64 + 4 + length as u64,
    })
}

pub(super) fn copy_blob(
    file: &dyn ReadAt,
    header: &Header,
    key: Option<&[u8]>,
    info: &BlobInfo,
    out: &mut dyn Write,
) -> Result<()> {
    let chunks = chunk_count(info.size);
    let mut position = header.length as u64 + info.data_offset;
    let next = |position: &mut u64| -> Result<Vec<u8>> {
        let mut length = [0u8; 4];
        file.read_at(&mut length, *position)?;
        let length = u32::from_be_bytes(length) as usize;
        if length > CHUNK_SIZE + SEAL_OVERHEAD + 64 {
            return Err(malformed("blob chunk"));
        }
        let mut bytes = vec![0u8; length];
        file.read_at(&mut bytes, *position + 4)?;
        *position += 4 + length as u64;
        Ok(bytes)
    };
    let open = |stored: Vec<u8>, chunk: u64, last: bool| -> Result<Vec<u8>> {
        match key {
            Some(k) => unseal(
                k,
                &stored,
                &chunk_aad(
                    header,
                    TAG_BLOB,
                    info.frame.offset as i64,
                    chunk as i64,
                    last,
                ),
            )
            .map_err(|_| Error::integrity("A blob was changed, cut short or moved")),
            None => Ok(stored),
        }
    };
    let mut digest = sha2::Sha256::default();
    for chunk in 0..chunks {
        let plain = open(next(&mut position)?, chunk, chunk == chunks - 1)?;
        let expected = info
            .size
            .saturating_sub(chunk * CHUNK_SIZE as u64)
            .min(CHUNK_SIZE as u64);
        if plain.len() as u64 != expected {
            return Err(Error::integrity("A blob chunk has the wrong size"));
        }
        sha2::Digest::update(&mut digest, &plain);
        out.write_all(&plain)?;
    }
    let trailer = decode(
        Encoding::Msgpack,
        &open(next(&mut position)?, chunks, true)?,
    )?;
    if map_get(&trailer, "sha256").and_then(Value::as_slice)
        != Some(&sha2::Digest::finalize(digest)[..])
    {
        return Err(Error::integrity(format!(
            "The blob {} does not match its hash",
            info.name
        )));
    }
    Ok(())
}

/// Writes a blob section of a single-object file at `offset` (from the end of the header); returns where it ends.
pub(crate) fn embed_blob(
    out: &mut dyn Write,
    header: &Header,
    key: Option<&[u8]>,
    offset: u64,
    source: BlobSource,
) -> Result<u64> {
    let mut put = |b: &[u8]| Ok(out.write_all(b)?);
    Ok(write_blob(&mut put, header, key, offset, source)?.end())
}

/// Copies the blob section at a place (offset and length) of a file to `out`; returns the blob's name.
pub(crate) fn copy_embedded_blob(
    file: &File,
    header: &Header,
    key: Option<&[u8]>,
    (offset, length): (u64, u64),
    out: &mut dyn Write,
) -> Result<String> {
    let frame = Frame {
        tag: TAG_BLOB,
        offset,
        length,
    };
    let info = read_blob_info(file, header, key, frame)?;
    copy_blob(file, header, key, &info, out)?;
    Ok(info.name)
}

/// Reads the blob section of a single-object file at `offset`: its name, content type and bytes.
pub(crate) fn read_embedded_blob(
    bytes: &[u8],
    header: &Header,
    key: Option<&[u8]>,
    offset: u64,
    length: u64,
) -> Result<(String, Option<String>, Vec<u8>)> {
    let info = read_blob_info(
        &bytes,
        header,
        key,
        Frame {
            tag: TAG_BLOB,
            offset,
            length,
        },
    )?;
    let mut data = Vec::with_capacity(info.size.min(64 * 1024 * 1024) as usize);
    copy_blob(&bytes, header, key, &info, &mut data)?;
    Ok((info.name, info.content_type, data))
}
