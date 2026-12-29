//! The sealed `SBOX` file format: headers, sections, locks and blobs.

use super::archive::BlobSource;
use super::write_through;
use crate::crypto::{KEY_LENGTH, password_hash, random_bytes, seal, unseal};
use crate::encoding::{
    Encoding, LpWriter, Value, decode, decode_typed, encode, encode_typed, map_get,
};
use crate::error::{Error, Result, VerificationReason};
use crate::protocol::label;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::path::Path;

/// The eight bytes every Socialbox file starts with.
pub const MAGIC: [u8; 8] = *b"SBOX\r\n\x1a\n";

const VERSION: u16 = 1;
pub(crate) const FLAG_ENCRYPTED: u16 = 1;
pub(crate) const FLAG_ARCHIVE: u16 = 2;
const TAG_END: u8 = 0;
pub(crate) const TAG_OBJECT: u8 = 1;
pub(crate) const TAG_BLOB: u8 = 2;
pub(crate) const TAG_CHECKPOINT: u8 = 3;
pub(crate) const TAG_FOOTER: u8 = 4;
pub(crate) const TAG_BLOCK: u8 = 5;

/// Plaintext bytes per sealed chunk of a blob.
pub const CHUNK_SIZE: usize = 64 * 1024;

pub(crate) const FRAME: usize = 9;
const CIPHER: &str = "chacha20-poly1305";
const KDF: &str = "argon2id";

/// The one cost of Argon2id a reader takes.
const KDF_COST: [(&str, i64); 2] = [("iterations", 3), ("memory", 65_536)];
const MAX_MIME: usize = 256;
const MAX_PROPERTIES: usize = 1024 * 1024;
const MAX_OBJECT: usize = 64 * 1024 * 1024;

/// What opens an encrypted file.
#[derive(Clone)]
pub enum FileKey {
    /// A password, stretched with Argon2id.
    Password(String),
    /// A 32-byte secret with an id.
    Secret {
        /// Names the secret, so a reader knows which one to use.
        id: String,
        /// The 32-byte secret.
        key: Vec<u8>,
    },
}

impl std::fmt::Debug for FileKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Password(_) => f.write_str("FileKey::Password(..)"),
            Self::Secret { id, .. } => f
                .debug_struct("FileKey::Secret")
                .field("id", id)
                .finish_non_exhaustive(),
        }
    }
}

fn key_aad(mime: &str, id: &str) -> Vec<u8> {
    LpWriter::label(label::FILE_KEY).str(mime).str(id).finish()
}

fn section_aad(header: &Header, tag: u8, offset: i64) -> Vec<u8> {
    chunk_aad(header, tag, offset, -1, false)
}

/// What seals a section (or one chunk of it) to its place in a file.
pub(crate) fn chunk_aad(header: &Header, tag: u8, offset: i64, chunk: i64, last: bool) -> Vec<u8> {
    LpWriter::label(label::FILE_SECTION)
        .str(&header.mime)
        .int(header.flags as i64)
        .lp(&header.file_uuid)
        .int(tag as i64)
        .int(offset)
        .int(chunk)
        .bool(last)
        .finish()
}

/// The cleartext header of a Socialbox file.
#[derive(Debug, Clone)]
pub struct Header {
    pub(crate) flags: u16,
    pub(crate) mime: String,
    pub(crate) properties: Vec<(Value, Value)>,
    pub(crate) file_uuid: Vec<u8>,
    pub(crate) length: usize,
}

impl Header {
    /// The MIME type of the object.
    #[must_use]
    pub fn mime(&self) -> &str {
        &self.mime
    }

    /// Whether the file is encrypted.
    #[must_use]
    pub fn is_encrypted(&self) -> bool {
        self.flags & FLAG_ENCRYPTED != 0
    }

    /// Whether the file is (a part of) an archive.
    #[must_use]
    pub fn is_archive(&self) -> bool {
        self.flags & FLAG_ARCHIVE != 0
    }

    /// A property written in the clear, readable without the key.
    #[must_use]
    pub fn property(&self, name: &str) -> Option<&Value> {
        property(self, name)
    }

    /// The ids of the secrets (not passwords) that unlock the file.
    #[must_use]
    pub fn secret_ids(&self) -> Vec<String> {
        let wraps = self
            .property("protection")
            .and_then(|p| map_get(p, "wraps"));
        let Some(Value::Array(wraps)) = wraps else {
            return vec![];
        };
        wraps
            .iter()
            .filter(|w| map_get(w, "type").and_then(Value::as_str) == Some("secret"))
            .filter_map(|w| map_get(w, "id").and_then(Value::as_str).map(str::to_owned))
            .collect()
    }
}

/// Encodes a header, padded to `size` bytes when `size` is not 0 (archives rewrite theirs in place).
pub(crate) fn encode_header(
    flags: u16,
    mime: &str,
    properties: Vec<(Value, Value)>,
    size: usize,
) -> Result<(Header, Vec<u8>)> {
    let mut all: Vec<(Value, Value)> = properties
        .into_iter()
        .filter(|(k, _)| k.as_str() != Some("pad"))
        .collect();
    let file_uuid = all
        .iter()
        .find(|(k, _)| k.as_str() == Some("file_uuid"))
        .and_then(|(_, v)| v.as_slice())
        .filter(|u| u.len() == 16)
        .ok_or_else(|| Error::invalid("a header names its file_uuid"))?
        .to_vec();
    let fixed = MAGIC.len() + 2 + 2 + 2 + mime.len() + 4;
    let mut encoded = encode(Encoding::Msgpack, &Value::Map(all.clone()))?;
    if size > 0 {
        let room = size as i64 - fixed as i64 - encoded.len() as i64;
        if room < 8 {
            return Err(Error::invalid(format!(
                "the header does not fit in {size} bytes"
            )));
        }
        let padding = (room - 1 - 5) as usize;
        all.push(("pad".into(), Value::Binary(vec![0; padding])));
        encoded = encode(Encoding::Msgpack, &Value::Map(all.clone()))?;
        let over = fixed as i64 + encoded.len() as i64 - size as i64;
        if over != 0 {
            all.last_mut().unwrap().1 = Value::Binary(vec![0; (padding as i64 - over) as usize]);
            encoded = encode(Encoding::Msgpack, &Value::Map(all.clone()))?;
        }
        if fixed + encoded.len() != size {
            return Err(Error::invalid("the header could not be padded"));
        }
        all.pop();
    }
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(&VERSION.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&(mime.len() as u16).to_be_bytes());
    out.extend_from_slice(mime.as_bytes());
    out.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
    out.extend_from_slice(&encoded);
    Ok((
        Header {
            flags,
            mime: mime.to_owned(),
            properties: all,
            file_uuid,
            length: out.len(),
        },
        out,
    ))
}

/// Reads a header from the start of a file.
pub(crate) fn read_file_header(file: &std::fs::File) -> Result<Header> {
    let mut fixed = [0u8; 14];
    read_exact_at(file, &mut fixed, 0)?;
    let mime_length = u16::from_be_bytes([fixed[12], fixed[13]]) as usize;
    let mut length = [0u8; 4];
    read_exact_at(file, &mut length, (14 + mime_length) as u64)?;
    let total =
        14 + mime_length + 4 + u32::from_be_bytes(length).min(MAX_PROPERTIES as u32 + 1) as usize;
    let mut bytes = vec![0u8; total];
    read_exact_at(file, &mut bytes, 0)?;
    read_header(&bytes)
}

/// Reads exactly `buf.len()` bytes at an offset.
pub(crate) fn read_exact_at(
    file: &std::fs::File,
    buf: &mut [u8],
    offset: u64,
) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::FileExt::read_exact_at(file, buf, offset)
    }
    #[cfg(windows)]
    {
        let (mut done, mut buf) = (0u64, buf);
        while !buf.is_empty() {
            match std::os::windows::fs::FileExt::seek_read(file, buf, offset + done)? {
                0 => return Err(std::io::ErrorKind::UnexpectedEof.into()),
                n => {
                    buf = &mut buf[n..];
                    done += n as u64;
                }
            }
        }
        Ok(())
    }
}

/// Writes all of `buf` at an offset.
pub(crate) fn write_all_at(file: &std::fs::File, buf: &[u8], offset: u64) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::FileExt::write_all_at(file, buf, offset)
    }
    #[cfg(windows)]
    {
        let (mut done, mut buf) = (0u64, buf);
        while !buf.is_empty() {
            let n = std::os::windows::fs::FileExt::seek_write(file, buf, offset + done)?;
            buf = &buf[n..];
            done += n as u64;
        }
        Ok(())
    }
}

pub(super) fn malformed() -> Error {
    Error::invalid("malformed Socialbox file")
}

pub(crate) fn read_header(bytes: &[u8]) -> Result<Header> {
    let mut at = 0usize;
    let mut take = |n: usize| -> Result<&[u8]> {
        let slice = bytes
            .get(at..at + n)
            .ok_or_else(|| Error::invalid("truncated Socialbox file"))?;
        at += n;
        Ok(slice)
    };
    if take(8)? != MAGIC {
        return Err(Error::invalid("not a Socialbox file"));
    }
    let u16_at = |b: &[u8]| u16::from_be_bytes([b[0], b[1]]);
    if u16_at(take(2)?) != VERSION {
        return Err(Error::invalid("unsupported Socialbox file version"));
    }
    let flags = u16_at(take(2)?);
    if flags & !(FLAG_ENCRYPTED | FLAG_ARCHIVE) != 0 {
        return Err(Error::invalid("unknown Socialbox file flags"));
    }
    let mime_length = u16_at(take(2)?) as usize;
    if mime_length > MAX_MIME {
        return Err(malformed());
    }
    let mime = String::from_utf8(take(mime_length)?.to_vec()).map_err(|_| malformed())?;
    let properties_length = u32::from_be_bytes(take(4)?.try_into().unwrap()) as usize;
    if properties_length > MAX_PROPERTIES {
        return Err(malformed());
    }
    let properties = match decode(Encoding::Msgpack, take(properties_length)?)? {
        Value::Map(m) => m
            .into_iter()
            .filter(|(k, _)| k.as_str() != Some("pad"))
            .collect::<Vec<_>>(),
        _ => return Err(malformed()),
    };
    let file_uuid = properties
        .iter()
        .find(|(k, _)| k.as_str() == Some("file_uuid"))
        .and_then(|(_, v)| v.as_slice())
        .filter(|u| u.len() == 16)
        .ok_or_else(|| Error::invalid("the Socialbox file has no file_uuid"))?
        .to_vec();
    Ok(Header {
        flags,
        mime,
        properties,
        file_uuid,
        length: at,
    })
}

pub(super) fn property<'a>(header: &'a Header, name: &str) -> Option<&'a Value> {
    header
        .properties
        .iter()
        .find(|(k, _)| k.as_str() == Some(name))
        .map(|(_, v)| v)
}

pub(crate) fn unlock(header: &Header, key: Option<&FileKey>) -> Result<Vec<u8>> {
    let protection = property(header, "protection")
        .ok_or_else(|| Error::crypto("the file uses unsupported protection"))?;
    let wraps = match (
        map_get(protection, "cipher").and_then(Value::as_str),
        map_get(protection, "wraps"),
    ) {
        (Some(CIPHER), Some(Value::Array(w))) => w,
        _ => return Err(Error::crypto("the file uses unsupported protection")),
    };
    let key =
        key.ok_or_else(|| Error::crypto("the file is encrypted; a password or key is needed"))?;
    for wrap in wraps {
        let Some(wrapped) = map_get(wrap, "key").and_then(Value::as_slice) else {
            continue;
        };
        let kind = map_get(wrap, "type").and_then(Value::as_str);
        let opened = match key {
            FileKey::Password(password)
                if kind == Some("password")
                    && map_get(wrap, "kdf").and_then(Value::as_str) == Some(KDF) =>
            {
                let salt = map_get(wrap, "salt").and_then(Value::as_slice);
                let costs = KDF_COST
                    .iter()
                    .all(|(name, cost)| map_get(wrap, name).and_then(Value::as_i64) == Some(*cost));
                match salt {
                    Some(salt) if costs => password_hash(password, salt)
                        .and_then(|kek| unseal(&kek, wrapped, &key_aad(&header.mime, "password"))),
                    _ => continue,
                }
            }
            FileKey::Secret { id, key }
                if kind == Some("secret")
                    && map_get(wrap, "id").and_then(Value::as_str) == Some(id) =>
            {
                unseal(key, wrapped, &key_aad(&header.mime, id))
            }
            _ => continue,
        };
        if let Ok(file_key) = opened {
            return Ok(file_key);
        }
    }
    Err(Error::crypto("wrong password or key, or a corrupted file"))
}

pub(crate) fn protect(file_key: &[u8], mime: &str, locks: &[FileKey]) -> Result<Value> {
    let mut wraps = Vec::with_capacity(locks.len());
    for lock in locks {
        let entries: Vec<(&str, Value)> = match lock {
            FileKey::Password(password) => {
                let salt = random_bytes(16);
                let kek = password_hash(password, &salt)?;
                let [iterations, memory] = KDF_COST;
                vec![
                    ("type", "password".into()),
                    ("kdf", KDF.into()),
                    (iterations.0, iterations.1.into()),
                    (memory.0, memory.1.into()),
                    ("salt", Value::Binary(salt)),
                    (
                        "key",
                        Value::Binary(seal(&kek, file_key, &key_aad(mime, "password"))?),
                    ),
                ]
            }
            FileKey::Secret { id, key } => {
                vec![
                    ("type", "secret".into()),
                    ("id", id.as_str().into()),
                    (
                        "key",
                        Value::Binary(seal(key, file_key, &key_aad(mime, id))?),
                    ),
                ]
            }
        };
        wraps.push(Value::Map(
            entries
                .into_iter()
                .map(|(k, v)| (Value::from(k), v))
                .collect(),
        ));
    }
    Ok(Value::Map(vec![
        ("cipher".into(), CIPHER.into()),
        ("wraps".into(), Value::Array(wraps)),
    ]))
}

/// Writes a single-object file, encrypted when locks are given.
fn write_object_file(
    out: &mut dyn std::io::Write,
    mime: &str,
    properties: &[(String, Value)],
    object: &[u8],
    blobs: impl IntoIterator<Item = BlobSource>,
    locks: &[FileKey],
) -> Result<()> {
    let mut properties: Vec<(Value, Value)> = properties
        .iter()
        .filter(|(k, _)| k != "protection" && k != "file_uuid" && k != "pad")
        .map(|(k, v)| (k.as_str().into(), v.clone()))
        .collect();
    let file_key = (!locks.is_empty()).then(|| random_bytes(KEY_LENGTH));
    if let Some(key) = &file_key {
        properties.push(("protection".into(), protect(key, mime, locks)?));
    }
    properties.push(("file_uuid".into(), Value::Binary(random_bytes(16))));
    let flags = if file_key.is_some() {
        FLAG_ENCRYPTED
    } else {
        0
    };
    let (header, encoded) = encode_header(flags, mime, properties, 0)?;
    out.write_all(&encoded)?;
    let section = |out: &mut dyn std::io::Write, tag: u8, offset: u64, plain: &[u8]| {
        let sealed = match &file_key {
            Some(k) => seal(k, plain, &section_aad(&header, tag, offset as i64))?,
            None => plain.to_vec(),
        };
        out.write_all(&[tag])?;
        out.write_all(&(sealed.len() as u64).to_be_bytes())?;
        out.write_all(&sealed)?;
        Ok::<_, Error>(offset + (FRAME + sealed.len()) as u64)
    };
    let mut offset = section(out, TAG_OBJECT, 0, object)?;
    let mut names = std::collections::HashSet::new();
    let mut sections = 1;
    for blob in blobs {
        if !names.insert(blob.name.clone()) {
            return Err(Error::invalid(format!("Two blobs are named {}", blob.name)));
        }
        offset = super::archive::embed_blob(out, &header, file_key.as_deref(), offset, blob)?;
        sections += 1;
    }
    let closing = crate::encoding::map([("sections", Value::from(sections))]);
    let closing = encode(Encoding::Msgpack, &closing)?;
    section(out, TAG_END, offset, &closing).map(drop)
}

/// Writes a file that holds one blob, however large, and no object.
pub(crate) fn write_blob_file(
    path: &Path,
    mime: &str,
    blob: BlobSource,
    locks: &[FileKey],
) -> Result<()> {
    write_through(path, |file| {
        let mut out = std::io::BufWriter::new(file);
        write_object_file(&mut out, mime, &[], &[], [blob], locks)?;
        std::io::Write::flush(&mut out)?;
        Ok(())
    })
}

/// Writes the blob of a file [`write_blob_file`] wrote to `target`.
pub(crate) fn open_blob_file(
    path: &Path,
    mime: &str,
    name: &str,
    key: &FileKey,
    target: &Path,
) -> Result<()> {
    let file = std::fs::File::open(path)?;
    let header = read_file_header(&file)?;
    let file_key = unlock(&header, Some(key))?;
    let mut head = [0u8; FRAME];
    let mut offset = 0;
    for tag in [TAG_OBJECT, TAG_BLOB] {
        read_exact_at(&file, &mut head, header.length as u64 + offset)?;
        let mut length = [0u8; 8];
        length.copy_from_slice(&head[1..]);
        let length = u64::from_be_bytes(length);
        if header.mime != mime || head[0] != tag || length > i64::MAX as u64 / 2 {
            return Err(malformed());
        }
        if tag == TAG_BLOB {
            let place = (offset, length);
            let mut out = std::io::BufWriter::new(std::fs::File::create(target)?);
            let read = super::archive::copy_embedded_blob(
                &file,
                &header,
                Some(&file_key),
                place,
                &mut out,
            )?;
            std::io::Write::flush(&mut out)?;
            if read != name {
                return Err(malformed());
            }
        }
        offset += FRAME as u64 + length;
    }
    Ok(())
}

/// A single-object Socialbox file.
#[derive(Debug, Clone, PartialEq)]
pub struct SocialboxFile {
    /// The MIME type of the object.
    pub mime: String,
    /// Properties (without `protection` and `file_uuid`).
    pub properties: Vec<(String, Value)>,
    /// The msgpack-encoded object.
    pub object: Vec<u8>,
    /// Named blobs stored after the object.
    pub blobs: Vec<FileBlob>,
}

/// A blob of a single-object file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileBlob {
    /// Name (unique in the file).
    pub name: String,
    /// The MIME type of the content.
    pub content_type: Option<String>,
    /// The blob's bytes.
    pub data: Vec<u8>,
}

impl SocialboxFile {
    /// A file holding an object.
    ///
    /// # Errors
    ///
    /// Fails when the object does not encode.
    pub fn of<T: Serialize>(
        mime: &str,
        properties: Vec<(String, Value)>,
        object: &T,
    ) -> Result<Self> {
        Ok(Self {
            mime: mime.to_owned(),
            properties,
            object: encode_typed(Encoding::Msgpack, object)?,
            blobs: vec![],
        })
    }

    /// The object.
    ///
    /// # Errors
    ///
    /// Fails when the stored object does not have the shape of `T`.
    pub fn object<T: DeserializeOwned>(&self) -> Result<T> {
        decode_typed(Encoding::Msgpack, &self.object)
    }

    /// A property, sealed or in the clear.
    #[must_use]
    pub fn property(&self, name: &str) -> Option<&Value> {
        self.properties
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v)
    }

    /// Fails unless the file is of a mime type.
    ///
    /// # Errors
    ///
    /// Fails when the file is of another MIME type.
    pub fn require(self, mime: &str) -> Result<Self> {
        if self.mime != mime {
            return Err(Error::invalid(format!(
                "expected a {mime} file, got {}",
                self.mime
            )));
        }
        Ok(self)
    }

    /// Encodes the file, encrypted when locks are given.
    ///
    /// # Errors
    ///
    /// Fails when the file does not encode, or a lock cannot seal its key (such as an empty password).
    pub fn to_bytes(&self, locks: &[FileKey]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let blobs = self
            .blobs
            .iter()
            .map(|b| BlobSource::of_bytes(&b.name, b.content_type.as_deref(), b.data.clone()));
        write_object_file(
            &mut out,
            &self.mime,
            &self.properties,
            &self.object,
            blobs,
            locks,
        )?;
        Ok(out)
    }

    /// Decodes a file.
    ///
    /// # Errors
    ///
    /// Fails when the bytes are not a single-object Socialbox file, do not open with `key`, or are damaged.
    pub fn from_bytes(bytes: &[u8], key: Option<&FileKey>) -> Result<Self> {
        let header = read_header(bytes)?;
        if header.flags & FLAG_ARCHIVE != 0 {
            return Err(Error::invalid("archives are not single-object files"));
        }
        let file_key = (header.flags & FLAG_ENCRYPTED != 0)
            .then(|| unlock(&header, key))
            .transpose()?;
        let body = &bytes[header.length..];
        let open = |tag: u8, offset: usize, stored: &[u8]| -> Result<Vec<u8>> {
            match &file_key {
                Some(k) => {
                    unseal(k, stored, &section_aad(&header, tag, offset as i64)).map_err(|_| {
                        Error::verification(VerificationReason::Integrity, "the file was changed")
                    })
                }
                None => Ok(stored.to_vec()),
            }
        };
        let (mut offset, mut sections, mut object, mut blobs) =
            (0usize, 0i64, None, Vec::<FileBlob>::new());
        loop {
            let head = body
                .get(offset..offset + FRAME)
                .ok_or_else(|| Error::invalid("truncated Socialbox file section"))?;
            let (&tag, length) = head
                .split_first()
                .and_then(|(tag, rest)| Some((tag, rest.first_chunk::<8>()?)))
                .ok_or_else(|| Error::invalid("truncated Socialbox file section"))?;
            let length = u64::from_be_bytes(*length);
            let start = offset + FRAME;
            let payload = usize::try_from(length)
                .ok()
                .and_then(|l| body.get(start..start.checked_add(l)?))
                .ok_or_else(|| Error::invalid("truncated Socialbox file section"))?;
            match tag {
                TAG_END => {
                    if payload.len() > 1024 {
                        return Err(malformed());
                    }
                    let closing = decode(Encoding::Msgpack, &open(TAG_END, offset, payload)?)?;
                    if map_get(&closing, "sections").and_then(Value::as_i64) != Some(sections) {
                        return Err(Error::verification(
                            VerificationReason::Integrity,
                            "sections of the file are missing",
                        ));
                    }
                    break;
                }
                TAG_OBJECT => {
                    if object.is_some() || offset != 0 || payload.len() > MAX_OBJECT {
                        return Err(Error::invalid("a Socialbox file holds one object, first"));
                    }
                    object = Some(open(TAG_OBJECT, offset, payload)?);
                }
                TAG_BLOB => {
                    let (name, content_type, data) = crate::files::archive::read_embedded_blob(
                        bytes,
                        &header,
                        file_key.as_deref(),
                        offset as u64,
                        length,
                    )?;
                    if blobs.iter().any(|b| b.name == name) {
                        return Err(Error::invalid(format!("Two blobs are named {name}")));
                    }
                    blobs.push(FileBlob {
                        name,
                        content_type,
                        data,
                    });
                }
                _ => {
                    return Err(Error::invalid(
                        "the file holds sections this client does not read",
                    ));
                }
            }
            sections += 1;
            offset = start + payload.len();
        }
        Ok(Self {
            mime: header.mime.clone(),
            properties: header
                .properties
                .into_iter()
                .filter_map(|(k, v)| {
                    k.as_str()
                        .filter(|k| *k != "protection" && *k != "file_uuid")
                        .map(|k| (k.to_owned(), v))
                })
                .collect(),
            object: object.ok_or_else(|| Error::invalid("the Socialbox file has no object"))?,
            blobs,
        })
    }
}
