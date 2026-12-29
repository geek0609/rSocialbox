//! Socialbox archives (`.sba`).
//!
//! An archive is append-only parts of compressed, sealed record blocks with blobs, checkpoints (a block index) and a
//! footer, split into parts past a size.
//!
//! The API is synchronous: archives are local files.

mod blobs;
mod file;
mod index;
mod record;
mod set;
pub use blobs::*;
pub use file::*;
pub use record::*;
pub use set::*;

use crate::crypto::{seal, unseal};
use crate::encoding::Value;
use crate::error::{Error, Result};
use crate::files::{FRAME, Header, chunk_aad, read_exact_at};
use std::fs::File;
use std::io::{Read, Write};

/// Bytes of a new part's (padded) header, so it can be rewritten in place.
pub const HEADER_SIZE: usize = 4096;
const FOOTER_MAGIC: u32 = 0x5342_5846;
const FOOTER_PAYLOAD: usize = 40;
const FOOTER_SECTION: u64 = (FRAME + FOOTER_PAYLOAD) as u64;
const MAX_SECTION: u64 = 512 * 1024 * 1024;
const CACHE_BLOCKS: usize = 16;
const MAX_DESCRIPTOR: usize = 64 * 1024;
const BLOOM_PROBES: i32 = 7;
const BLOOM_BITS_PER_KEY: usize = 10;

/// Default bytes of records per block.
pub const DEFAULT_BLOCK_SIZE: usize = 1024 * 1024;
/// Default size past which a new part starts.
pub const DEFAULT_PART_SIZE: u64 = 2 * 1024 * 1024 * 1024;
/// Default blocks between checkpoints.
pub const DEFAULT_CHECKPOINT_EVERY: usize = 64;

fn malformed(what: &str) -> Error {
    Error::invalid(format!("Malformed archive {what}"))
}

fn number(value: Option<&Value>) -> Result<i64> {
    value
        .and_then(Value::as_i64)
        .ok_or_else(|| malformed("index"))
}

fn map(entries: Vec<(&str, Value)>) -> Value {
    Value::Map(
        entries
            .into_iter()
            .map(|(k, v)| (Value::from(k), v))
            .collect(),
    )
}

fn frame_bytes(tag: u8, length: u64) -> [u8; FRAME] {
    let mut out = [0u8; FRAME];
    out[0] = tag;
    out[1..].copy_from_slice(&length.to_be_bytes());
    out
}

/// A section's place in a file (offsets count from the end of the header).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Frame {
    tag: u8,
    offset: u64,
    length: u64,
}

impl Frame {
    fn end(&self) -> u64 {
        self.offset + FRAME as u64 + self.length
    }
}

/// Positional reads, from a file or from bytes in memory.
pub(crate) trait ReadAt {
    fn read_at(&self, buf: &mut [u8], position: u64) -> Result<()>;
}

impl ReadAt for File {
    fn read_at(&self, buf: &mut [u8], position: u64) -> Result<()> {
        Ok(read_exact_at(self, buf, position)?)
    }
}

impl ReadAt for &[u8] {
    fn read_at(&self, buf: &mut [u8], position: u64) -> Result<()> {
        let start = usize::try_from(position).map_err(|_| malformed("section"))?;
        buf.copy_from_slice(
            self.get(start..start + buf.len())
                .ok_or_else(|| Error::invalid("Truncated Socialbox file"))?,
        );
        Ok(())
    }
}

fn read_frame(file: &File, header: &Header, offset: u64, end: u64) -> Result<Frame> {
    if offset + FRAME as u64 > end {
        return Err(Error::invalid("Truncated Socialbox file section"));
    }
    let mut bytes = [0u8; FRAME];
    read_exact_at(file, &mut bytes, header.length as u64 + offset)?;
    let length = u64::from_be_bytes(bytes[1..].try_into().unwrap());
    if length > i64::MAX as u64 || offset + FRAME as u64 + length > end {
        return Err(Error::invalid("Truncated Socialbox file section"));
    }
    Ok(Frame {
        tag: bytes[0],
        offset,
        length,
    })
}

fn read_payload(file: &File, header: &Header, frame: &Frame, max: u64) -> Result<Vec<u8>> {
    if frame.length > max {
        return Err(Error::invalid(
            "A Socialbox file section is larger than allowed",
        ));
    }
    let mut bytes = vec![0u8; frame.length as usize];
    read_exact_at(
        file,
        &mut bytes,
        header.length as u64 + frame.offset + FRAME as u64,
    )?;
    Ok(bytes)
}

fn open_section(
    key: Option<&[u8]>,
    header: &Header,
    tag: u8,
    offset: u64,
    stored: Vec<u8>,
) -> Result<Vec<u8>> {
    match key {
        Some(k) => unseal(
            k,
            &stored,
            &chunk_aad(header, tag, offset as i64, -1, false),
        )
        .map_err(|_| Error::integrity("A section of the archive was changed or moved")),
        None => Ok(stored),
    }
}

fn seal_section(
    key: Option<&[u8]>,
    header: &Header,
    tag: u8,
    offset: u64,
    plain: Vec<u8>,
) -> Result<Vec<u8>> {
    match key {
        Some(k) => seal(k, &plain, &chunk_aad(header, tag, offset as i64, -1, false)),
        None => Ok(plain),
    }
}

fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn deflate(data: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = flate2::write::ZlibEncoder::new(
        Vec::with_capacity(data.len() / 2 + 64),
        flate2::Compression::fast(),
    );
    encoder.write_all(data)?;
    Ok(encoder.finish()?)
}

fn inflate(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() * 3);
    flate2::read::ZlibDecoder::new(data)
        .take(MAX_SECTION + 1)
        .read_to_end(&mut out)
        .map_err(|_| malformed("block"))?;
    if out.len() as u64 > MAX_SECTION {
        return Err(malformed("block"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KEY_LENGTH;
    use crate::crypto::random_bytes;
    use crate::files::CHUNK_SIZE;
    use crate::files::FileKey;
    use std::path::PathBuf;
    use std::sync::Arc;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rsocialbox-archive-{name}-{}",
            hex::encode(random_bytes(4))
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn crc32c_matches_the_standard_check_value() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    #[test]
    fn records_blobs_and_reopening() {
        let dir = scratch("roundtrip");
        let lock = FileKey::Secret {
            id: "archive:1".into(),
            key: random_bytes(KEY_LENGTH),
        };
        let chooser: KeyChooser = {
            let lock = lock.clone();
            Arc::new(move |_| Some(lock.clone()))
        };
        let options = ArchiveOptions {
            block_size: 4096,
            part_max_bytes: 1024 * 1024,
            ..ArchiveOptions::of("test", vec![lock.clone()])
        };
        {
            let mut set = ArchiveSet::open(&dir, "a", options.clone(), chooser.clone()).unwrap();
            for i in 0..300 {
                set.append(
                    ArchiveRecord::of(&format!("k{}", i % 100), "t", i, &format!("value {i}"))
                        .unwrap(),
                    vec![],
                )
                .unwrap();
            }
            let blob = vec![7u8; CHUNK_SIZE * 2 + 5];
            set.append(
                ArchiveRecord::of("file", "t", 1000, &"with a blob").unwrap(),
                vec![BlobSource::of_bytes("b.bin", None, blob)],
            )
            .unwrap();
            set.append(ArchiveRecord::deletion("k1", "t", 2000).unwrap(), vec![])
                .unwrap();
            set.close().unwrap();
        }
        let set = ArchiveSet::read(&dir, "a", chooser.clone()).unwrap();
        assert_eq!(set.record_count(), 302);
        assert_eq!(
            set.get("k5")
                .unwrap()
                .unwrap()
                .object::<String>()
                .unwrap()
                .unwrap(),
            "value 205"
        );
        assert!(set.get("k1").unwrap().unwrap().deleted);
        let file = set.get("file").unwrap().unwrap();
        assert_eq!(
            set.read_blob(&file.blobs[0]).unwrap().len(),
            CHUNK_SIZE * 2 + 5
        );
        assert_eq!(set.latest().unwrap().len(), 100);
        let page = set.before(i64::MAX, 3).unwrap();
        assert_eq!(
            page.iter().map(|r| r.key.as_str()).collect::<Vec<_>>(),
            ["file", "k99", "k98"]
        );
        drop(set);
        let wrong: KeyChooser = Arc::new(|_| {
            Some(FileKey::Secret {
                id: "archive:1".into(),
                key: vec![0; KEY_LENGTH],
            })
        });
        assert!(ArchiveSet::read(&dir, "a", wrong).is_err());
        let mut set = ArchiveSet::open(&dir, "a", options, chooser.clone()).unwrap();
        set.compact().unwrap();
        assert_eq!(set.record_count(), 100);
        set.close().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }
}
