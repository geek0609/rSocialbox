//! Chunked file sealing.
//!
//! Every chunk is sealed under the file key, and the last one, padded, holds the content's tail followed by the hash of
//! every other chunk, so a reader checks each chunk as it arrives.

use super::{HASH_LENGTH, MIN_BUCKET, SEAL_OVERHEAD, bucket_size, hash, pad, seal, unpad, unseal};
use crate::encoding::LpWriter;
use crate::error::{Error, Result};
use crate::objects::MediaType;
use crate::protocol::label;
use uuid::Uuid;

/// The chunk sizes a file may have, smallest first.
pub const CHUNK_SIZES: [i64; 3] = [256 * 1024, 1024 * 1024, 4 * 1024 * 1024];

/// What an uploader seals last: the last chunk's plaintext (the tail and the chunk index) and its hash, the
/// reference's `hash`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Digest {
    /// The last chunk's plaintext.
    pub last: Vec<u8>,
    /// Its hash, which settles the whole file.
    pub hash: [u8; HASH_LENGTH],
}

/// A new file key.
#[must_use]
pub fn generate_key() -> [u8; 32] {
    super::random32()
}

/// Chunks of a file (the last one holds fewer than `chunk_size` bytes of content, possibly none).
#[must_use]
pub fn chunk_count(size: i64, chunk_size: i64) -> i64 {
    size / chunk_size + 1
}

/// The length of the last chunk's plaintext: the tail and a hash per other chunk.
#[must_use]
pub fn last_length(size: i64, chunk_size: i64) -> i64 {
    size % chunk_size + (chunk_count(size, chunk_size) - 1) * HASH_LENGTH as i64
}

/// Whether the index of a file this size fits in its last chunk, which pads into at most twice `chunk_size`.
#[must_use]
pub fn index_fits(size: i64, chunk_size: i64) -> bool {
    size >= 0
        && chunk_size > 0
        && (chunk_count(size, chunk_size) - 1)
            .checked_mul(HASH_LENGTH as i64)
            .and_then(|index| index.checked_add(size % chunk_size + 4))
            .is_some_and(|length| length <= 2 * chunk_size)
}

/// Whether a chunk size is one of [`CHUNK_SIZES`].
#[must_use]
pub fn is_allowed_chunk_size(chunk_size: i64) -> bool {
    CHUNK_SIZES.contains(&chunk_size)
}

/// The chunk size an uploader picks: 256 KiB for voice, 1 MiB for other media and 4 MiB for anything else, raised to
/// the smallest one whose index fits.
///
/// # Errors
///
/// Fails when the file is too large for every chunk size.
pub fn choose_chunk_size(size: i64, media: Option<MediaType>) -> Result<i64> {
    let preferred = match media {
        None | Some(MediaType::Unknown) => 2,
        Some(MediaType::Voice) => 0,
        Some(_) => 1,
    };
    CHUNK_SIZES[preferred..]
        .iter()
        .copied()
        .find(|&c| index_fits(size, c))
        .ok_or_else(|| Error::crypto("the file is too large"))
}

/// The media type a content type suggests, for [`choose_chunk_size`]; `None` for anything that is not media.
#[must_use]
pub fn media_type(content_type: &str) -> Option<MediaType> {
    let kind = content_type.to_ascii_lowercase();
    if kind.starts_with("video/") {
        Some(MediaType::Video)
    } else if kind.starts_with("audio/") {
        Some(MediaType::Audio)
    } else if kind.starts_with("image/") {
        Some(MediaType::Image)
    } else {
        None
    }
}

/// The digest of content in memory.
///
/// # Errors
///
/// Fails when the file is too large for its chunk size.
pub fn digest(content: &[u8], chunk_size: i64) -> Result<Digest> {
    let size = content.len() as i64;
    if !index_fits(size, chunk_size) {
        return Err(Error::crypto("the file is too large for its chunk size"));
    }
    let chunk = chunk_size as usize;
    let whole = content.len() / chunk * chunk;
    let mut last = Vec::with_capacity(last_length(size, chunk_size) as usize);
    last.extend_from_slice(&content[whole..]);
    for part in content[..whole].chunks(chunk) {
        last.extend_from_slice(&hash(part));
    }
    Ok(Digest {
        hash: hash(&last),
        last,
    })
}

/// The digest of a file, read once chunk by chunk (blocking I/O).
///
/// # Errors
///
/// Fails when the file cannot be read, changes while it is read, or is too large for its chunk size.
pub fn digest_file(source: &std::path::Path, chunk_size: i64) -> Result<Digest> {
    use std::io::Read;
    let mut file = std::fs::File::open(source)?;
    let size = file.metadata()?.len() as i64;
    if !index_fits(size, chunk_size) {
        return Err(Error::crypto("the file is too large for its chunk size"));
    }
    let changed = || Error::invalid("the file changed while it was read");
    let tail = (size % chunk_size) as usize;
    let mut index =
        Vec::with_capacity((last_length(size, chunk_size) as usize).saturating_sub(tail));
    let mut chunk = vec![0; chunk_size as usize];
    for _ in 0..chunk_count(size, chunk_size) - 1 {
        file.read_exact(&mut chunk).map_err(|_| changed())?;
        index.extend_from_slice(&hash(&chunk));
    }
    let mut last = vec![0; tail];
    file.read_exact(&mut last).map_err(|_| changed())?;
    if file.read(&mut [0])? != 0 {
        return Err(changed());
    }
    last.extend_from_slice(&index);
    Ok(Digest {
        hash: hash(&last),
        last,
    })
}

/// Opens the last chunk and checks it is the one the reference's `hash` names, which checks the index too.
///
/// # Errors
///
/// Fails when the chunk does not open, or is not the one the reference names.
pub fn open_last(
    key: &[u8],
    file_uuid: &Uuid,
    size: i64,
    chunk_size: i64,
    expected: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>> {
    let last = open_chunk(
        key,
        file_uuid,
        chunk_count(size, chunk_size) - 1,
        true,
        chunk_size,
        sealed,
    )?;
    if last.len() as i64 != last_length(size, chunk_size) || hash(&last)[..] != *expected {
        return Err(Error::crypto("the file is not the one its reference names"));
    }
    Ok(last)
}

/// The content's tail, the start of the last chunk.
#[must_use]
pub fn tail(last: &[u8], size: i64, chunk_size: i64) -> &[u8] {
    &last[..(size % chunk_size) as usize]
}

/// Checks a chunk other than the last against the index the last chunk holds.
///
/// # Errors
///
/// Fails when the chunk is not the one the index names at its position.
pub fn require_chunk(
    last: &[u8],
    size: i64,
    chunk_size: i64,
    index: i64,
    plaintext: &[u8],
) -> Result<()> {
    let offset = (size % chunk_size + index * HASH_LENGTH as i64) as usize;
    if index < 0
        || index >= chunk_count(size, chunk_size) - 1
        || last.get(offset..offset + HASH_LENGTH) != Some(&hash(plaintext)[..])
    {
        return Err(Error::crypto(
            "a chunk is not the one the file's index names",
        ));
    }
    Ok(())
}

/// Sealed size of the last chunk.
#[must_use]
pub fn final_chunk_sealed_size(size: i64, chunk_size: i64) -> i64 {
    (bucket_size(last_length(size, chunk_size) as usize) + SEAL_OVERHEAD) as i64
}

/// Sealed size of chunk `index`.
#[must_use]
pub fn sealed_chunk_size(
    index: i64,
    chunk_count: i64,
    chunk_size: i64,
    final_sealed_size: i64,
) -> i64 {
    if index == chunk_count - 1 {
        final_sealed_size
    } else {
        chunk_size + SEAL_OVERHEAD as i64
    }
}

/// Sealed size of a whole file.
#[must_use]
pub fn sealed_file_size(chunk_count: i64, chunk_size: i64, final_sealed_size: i64) -> i64 {
    (chunk_count - 1) * (chunk_size + SEAL_OVERHEAD as i64) + final_sealed_size
}

/// Whether a last chunk's sealed size is a padded bucket.
#[must_use]
pub fn is_well_formed_final_chunk(final_sealed_size: i64, chunk_size: i64) -> bool {
    let padded = final_sealed_size - SEAL_OVERHEAD as i64;
    padded >= MIN_BUCKET as i64 && padded <= 2 * chunk_size && (padded as u64).is_power_of_two()
}

fn aad(file_uuid: &Uuid, index: i64, last: bool) -> Vec<u8> {
    LpWriter::label(label::FILE_CHUNK)
        .uuid(Some(file_uuid))
        .int(index)
        .bool(last)
        .finish()
}

/// Seals a chunk.
///
/// # Errors
///
/// Fails when a chunk that is not the last is not exactly `chunk_size` bytes, the last chunk is not shorter, or the key
/// is not 32 bytes.
pub fn seal_chunk(
    key: &[u8],
    file_uuid: &Uuid,
    index: i64,
    last: bool,
    chunk_size: i64,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let fits = if last {
        bucket_size(plaintext.len()) as i64 <= 2 * chunk_size
    } else {
        plaintext.len() as i64 == chunk_size
    };
    if !fits {
        return Err(Error::crypto(
            "a chunk holds chunk_size bytes, and the last one pads into at most twice that",
        ));
    }
    if last {
        seal(key, &pad(plaintext), &aad(file_uuid, index, last))
    } else {
        seal(key, plaintext, &aad(file_uuid, index, last))
    }
}

/// Opens a chunk.
///
/// # Errors
///
/// Fails when the chunk does not open with the key for this file, index and position, or opens to the wrong size.
pub fn open_chunk(
    key: &[u8],
    file_uuid: &Uuid,
    index: i64,
    last: bool,
    chunk_size: i64,
    sealed: &[u8],
) -> Result<Vec<u8>> {
    let plaintext = unseal(key, sealed, &aad(file_uuid, index, last))?;
    if !last {
        if plaintext.len() as i64 != chunk_size {
            return Err(Error::crypto("malformed chunk"));
        }
        return Ok(plaintext);
    }
    if plaintext.len() as i64 > 2 * chunk_size {
        return Err(Error::crypto("malformed last chunk"));
    }
    unpad(&plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHUNK: i64 = 64 * 1024;

    fn random(len: usize) -> Vec<u8> {
        crate::crypto::random_bytes(len)
    }

    /// Seals content the way an uploader does, the last chunk holding the tail and the chunk index.
    fn seal_all(key: &[u8], file: &Uuid, content: &[u8]) -> Vec<Vec<u8>> {
        let count = chunk_count(content.len() as i64, CHUNK);
        let last = digest(content, CHUNK).unwrap().last;
        (0..count)
            .map(|i| {
                let chunk = if i == count - 1 {
                    last.clone()
                } else {
                    content[(i * CHUNK) as usize..((i + 1) * CHUNK) as usize].to_vec()
                };
                seal_chunk(key, file, i, i == count - 1, CHUNK, &chunk).unwrap()
            })
            .collect()
    }

    #[test]
    fn round_trip() {
        for size in [
            0,
            1,
            CHUNK - 5,
            CHUNK - 4,
            CHUNK - 1,
            CHUNK,
            CHUNK + 1,
            3 * CHUNK + 777,
        ] {
            let content = random(size as usize);
            let (key, file) = (generate_key(), Uuid::now_v7());
            let chunks = seal_all(&key, &file, &content);
            let count = chunk_count(size, CHUNK);
            let final_size = final_chunk_sealed_size(size, CHUNK);
            assert_eq!(chunks.len() as i64, count);
            assert!(is_well_formed_final_chunk(final_size, CHUNK), "size {size}");
            // the last chunk comes first and its index checks the others
            let hash = digest(&content, CHUNK).unwrap().hash;
            let last = open_last(&key, &file, size, CHUNK, &hash, chunks.last().unwrap()).unwrap();
            let (mut opened, mut total) = (vec![], 0);
            for (i, sealed) in chunks.iter().enumerate() {
                let i = i as i64;
                assert_eq!(
                    sealed.len() as i64,
                    sealed_chunk_size(i, count, CHUNK, final_size)
                );
                total += sealed.len() as i64;
                if i < count - 1 {
                    let chunk = open_chunk(&key, &file, i, false, CHUNK, sealed).unwrap();
                    require_chunk(&last, size, CHUNK, i, &chunk).unwrap();
                    opened.extend(chunk);
                }
            }
            opened.extend_from_slice(tail(&last, size, CHUNK));
            assert_eq!(total, sealed_file_size(count, CHUNK, final_size));
            assert_eq!(opened, content);
        }
    }

    #[test]
    fn index_checks_every_chunk() {
        let content = random(3 * CHUNK as usize + 10);
        let size = content.len() as i64;
        let (key, file) = (generate_key(), Uuid::now_v7());
        let chunks = seal_all(&key, &file, &content);
        let expected = digest(&content, CHUNK).unwrap();
        let path = std::env::temp_dir().join(format!("rsocialbox-digest-{}", Uuid::now_v7()));
        std::fs::write(&path, &content).unwrap();
        let from_file = digest_file(&path, CHUNK);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(from_file.unwrap(), expected);
        // a last chunk that opens under the key is still refused when the reference names another
        let sealed_last = chunks.last().unwrap();
        assert!(open_last(&key, &file, size, CHUNK, &hash(&[1]), sealed_last).is_err());
        assert!(open_last(&key, &file, size + 1, CHUNK, &expected.hash, sealed_last).is_err());
        let last = open_last(&key, &file, size, CHUNK, &expected.hash, sealed_last).unwrap();
        let first = &content[..CHUNK as usize];
        let mut second = content[CHUNK as usize..2 * CHUNK as usize].to_vec();
        require_chunk(&last, size, CHUNK, 0, first).unwrap();
        // a chunk at another position, a changed chunk, and the last position are refused
        assert!(require_chunk(&last, size, CHUNK, 1, first).is_err());
        second[5] ^= 1;
        assert!(require_chunk(&last, size, CHUNK, 1, &second).is_err());
        assert!(require_chunk(&last, size, CHUNK, 3, first).is_err());
    }

    #[test]
    fn chunk_sizes() {
        let [small, middle, large] = CHUNK_SIZES;
        assert_eq!(
            choose_chunk_size(1000, Some(MediaType::Voice)).unwrap(),
            small
        );
        assert_eq!(
            choose_chunk_size(1000, Some(MediaType::Video)).unwrap(),
            middle
        );
        assert_eq!(choose_chunk_size(1000, None).unwrap(), large);
        assert_eq!(
            choose_chunk_size(1000, Some(MediaType::Unknown)).unwrap(),
            large
        );
        // a chunk size whose index no longer fits in the last chunk is raised
        let most = (2 * small - 4) / HASH_LENGTH as i64 * small;
        assert!(index_fits(most, small));
        assert!(!index_fits(most + small, small));
        assert_eq!(
            choose_chunk_size(most + small, Some(MediaType::Voice)).unwrap(),
            middle
        );
        assert!(is_well_formed_final_chunk(
            final_chunk_sealed_size(most, small),
            small
        ));
        assert!(choose_chunk_size(i64::MAX / 2, None).is_err());
        assert!(is_allowed_chunk_size(small));
        assert!(!is_allowed_chunk_size(CHUNK));
        assert!(!is_allowed_chunk_size(2 * large));
        assert_eq!(media_type("Audio/Ogg"), Some(MediaType::Audio));
        assert_eq!(media_type("application/pdf"), None);
    }

    #[test]
    fn chunks_are_bound() {
        let (key, file) = (generate_key(), Uuid::now_v7());
        let chunks = seal_all(&key, &file, &random(2 * CHUNK as usize + 10));
        assert!(open_chunk(&key, &Uuid::now_v7(), 0, false, CHUNK, &chunks[0]).is_err());
        assert!(open_chunk(&key, &file, 1, false, CHUNK, &chunks[0]).is_err());
        // truncation by presenting chunk 1 as the last one fails
        assert!(open_chunk(&key, &file, 1, true, CHUNK, &chunks[1]).is_err());
        assert!(open_chunk(&generate_key(), &file, 0, false, CHUNK, &chunks[0]).is_err());
        let mut flipped = chunks[2].clone();
        *flipped.last_mut().unwrap() ^= 1;
        assert!(open_chunk(&key, &file, 2, true, CHUNK, &flipped).is_err());
    }

    #[test]
    fn shapes() {
        let (key, file) = (generate_key(), Uuid::now_v7());
        assert!(seal_chunk(&key, &file, 0, false, CHUNK, &vec![0; CHUNK as usize - 1]).is_err());
        assert!(seal_chunk(&key, &file, 0, true, CHUNK, &vec![0; 2 * CHUNK as usize]).is_err());
        assert!(is_well_formed_final_chunk(256 + 28, CHUNK));
        assert!(is_well_formed_final_chunk(2 * CHUNK + 28, CHUNK));
        assert!(!is_well_formed_final_chunk(4 * CHUNK + 28, CHUNK));
        assert!(!is_well_formed_final_chunk(300 + 28, CHUNK));
        assert!(!is_well_formed_final_chunk(128 + 28, CHUNK));
    }
}
