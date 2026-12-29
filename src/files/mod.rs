//! The portable `SBOX` file format (single-object files) and the identity and session files written in it.

pub mod archive;
mod container;
mod keys;
pub mod portable;

pub use container::{CHUNK_SIZE, FileBlob, FileKey, Header, MAGIC, SocialboxFile};
pub use keys::{
    AUTHKEY, AuthKey, HostKeyFile, IdentityFile, SessionFile, decode_key_file,
    decode_key_file_with, encode_key_file, encode_key_file_with, key_file_is_locked, key_type,
};

use crate::error::{Error, Result};
pub(crate) use container::{
    FLAG_ARCHIVE, FLAG_ENCRYPTED, FRAME, TAG_BLOB, TAG_BLOCK, TAG_CHECKPOINT, TAG_FOOTER,
    TAG_OBJECT, chunk_aad, encode_header, open_blob_file, protect, read_exact_at, read_file_header,
    read_header, unlock, write_all_at, write_blob_file,
};
use std::path::Path;

/// Mime type of archive parts.
pub const ARCHIVE: &str = "socialbox/archive";

/// File extension of archive parts.
pub const ARCHIVE_EXTENSION: &str = ".sba";

/// Writes a file through a temporary sibling and a rename, owner-only where supported.
///
/// # Errors
///
/// Fails when the directory cannot be created, or writing or renaming the temporary file fails.
pub fn write_atomically(path: &Path, bytes: &[u8]) -> Result<()> {
    write_through(path, |file| Ok(std::io::Write::write_all(file, bytes)?))
}

fn write_through(path: &Path, write: impl FnOnce(&mut std::fs::File) -> Result<()>) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    // a temporary name of its own, so writers of the same file at once don't take each other's
    static WRITES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut name = path
        .file_name()
        .ok_or_else(|| Error::invalid("not a file path"))?
        .to_os_string();
    name.push(format!(
        ".{}.{}.tmp",
        std::process::id(),
        WRITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let temporary = path.with_file_name(name);
    {
        let mut options = std::fs::OpenOptions::new();
        options.create(true).truncate(true).write(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&temporary)?;
        write(&mut file)?;
        file.sync_all()?;
    }
    std::fs::rename(&temporary, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {

    #[test]
    fn writers_of_the_same_file_at_once_all_succeed() {
        let directory =
            std::env::temp_dir().join(format!("rsocialbox-atomic-{}", uuid::Uuid::new_v4()));
        let path = directory.join("state.sbx");
        let writers: Vec<_> = (0..8u8)
            .map(|i| {
                let path = path.clone();
                std::thread::spawn(move || {
                    (0..20).try_for_each(|_| super::write_atomically(&path, &[i; 64]))
                })
            })
            .collect();
        for w in writers {
            w.join().unwrap().unwrap();
        }
        assert_eq!(std::fs::read(&path).unwrap().len(), 64);
        assert_eq!(
            std::fs::read_dir(&directory).unwrap().count(),
            1,
            "no temporary files left"
        );
        std::fs::remove_dir_all(directory).unwrap();
    }
}
