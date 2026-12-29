//! Chunks kept on this device, still sealed, so a file read before isn't fetched again.

use crate::error::Result;
use crate::locks::Lock;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;
use uuid::Uuid;

type Key = (Uuid, i64);

#[derive(Debug, Default)]
struct Index {
    /// Each chunk's sealed size and its place in `order`.
    chunks: HashMap<Key, (u64, u64)>,
    /// By when they were last used, oldest first.
    order: BTreeMap<u64, Key>,
    clock: u64,
    total: u64,
    limit: u64,
}

impl Index {
    fn used(&mut self, key: Key, size: u64) {
        self.forget(&key);
        self.clock += 1;
        self.chunks.insert(key, (size, self.clock));
        self.order.insert(self.clock, key);
        self.total += size;
    }

    fn forget(&mut self, key: &Key) {
        if let Some((size, at)) = self.chunks.remove(key) {
            self.order.remove(&at);
            self.total -= size;
        }
    }

    /// The least recently used chunks beyond the limit, no longer listed.
    fn beyond(&mut self) -> Vec<Key> {
        let mut gone = vec![];
        while self.total > self.limit {
            let Some((_, key)) = self.order.first_key_value().map(|(a, k)| (*a, *k)) else {
                break;
            };
            self.forget(&key);
            gone.push(key);
        }
        gone
    }
}

/// A folder of sealed chunks, exactly as servers sent them, up to a number of bytes; the least recently used go first.
///
/// Give one to [`Builder::chunk_store`](crate::client::Builder::chunk_store) and downloads and streams read from it
/// before they ask a server, and keep what they fetch. A chunk opens only with its file's key, and is checked against
/// the file's index again each time, so a damaged one is fetched anew.
#[derive(Debug)]
pub struct ChunkStore {
    folder: PathBuf,
    index: Mutex<Index>,
}

impl ChunkStore {
    /// Opens a folder (made when it isn't there) that keeps up to `limit` bytes. Blocks while it reads the folder.
    ///
    /// # Errors
    ///
    /// Fails when the folder cannot be made or read.
    pub fn open(folder: impl Into<PathBuf>, limit: u64) -> Result<Self> {
        let folder = folder.into();
        std::fs::create_dir_all(&folder)?;
        let mut found: Vec<(SystemTime, Key, u64)> = vec![];
        for file in std::fs::read_dir(&folder)? {
            let path = file?.path();
            let Some(uuid) = name_of(&path).and_then(|n| Uuid::parse_str(n).ok()) else {
                continue;
            };
            for chunk in std::fs::read_dir(&path)? {
                let chunk = chunk?;
                let about = chunk.metadata()?;
                match name_of(&chunk.path()).and_then(|n| n.parse().ok()) {
                    Some(index) => found.push((
                        about.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                        (uuid, index),
                        about.len(),
                    )),
                    // what was being written when the app ended
                    None => drop(std::fs::remove_file(chunk.path())),
                }
            }
        }
        found.sort_unstable_by_key(|(when, ..)| *when);
        let mut index = Index {
            limit,
            ..Index::default()
        };
        for (_, key, size) in found {
            index.used(key, size);
        }
        let store = Self {
            folder,
            index: Mutex::new(index),
        };
        store.set_limit(limit);
        Ok(store)
    }

    fn path(&self, (file, index): &Key) -> PathBuf {
        self.folder.join(file.to_string()).join(index.to_string())
    }

    /// How many bytes are kept.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.index.locked().total
    }

    /// Changes how many bytes may be kept, removing what no longer fits.
    pub fn set_limit(&self, limit: u64) {
        let gone = {
            let mut index = self.index.locked();
            index.limit = limit;
            index.beyond()
        };
        self.remove(&gone);
    }

    /// Removes everything kept.
    pub fn clear(&self) {
        let gone: Vec<Key> = {
            let mut index = self.index.locked();
            let limit = index.limit;
            let old = std::mem::take(&mut *index);
            index.limit = limit;
            old.chunks.into_keys().collect()
        };
        self.remove(&gone);
    }

    fn remove(&self, gone: &[Key]) {
        for key in gone {
            let path = self.path(key);
            let _ = std::fs::remove_file(&path);
            // only an empty folder goes
            let _ = path.parent().map(std::fs::remove_dir);
        }
    }

    pub(super) fn get(&self, file: Uuid, index: i64) -> Option<Vec<u8>> {
        let key = (file, index);
        if !self.index.locked().chunks.contains_key(&key) {
            return None;
        }
        let path = self.path(&key);
        match std::fs::read(&path) {
            Ok(sealed) => {
                self.index.locked().used(key, sealed.len() as u64);
                // the order outlives the app as the files' times
                if let Ok(file) = std::fs::File::options().append(true).open(&path) {
                    let _ = file.set_modified(SystemTime::now());
                }
                Some(sealed)
            }
            Err(_) => {
                self.index.locked().forget(&key);
                None
            }
        }
    }

    /// Keeps a chunk. A full disk or an unwritable folder only means it is fetched again next time.
    pub(super) fn put(&self, file: Uuid, index: i64, sealed: &[u8]) {
        let key = (file, index);
        if sealed.len() as u64 > self.index.locked().limit {
            return;
        }
        let path = self.path(&key);
        let written = path.parent().is_some_and(|folder| {
            let partial = folder.join(format!("{index}.{}", crate::crypto::uuid_v7()));
            let kept = std::fs::create_dir_all(folder)
                .and_then(|()| std::fs::write(&partial, sealed))
                .and_then(|()| std::fs::rename(&partial, &path));
            if kept.is_err() {
                let _ = std::fs::remove_file(&partial);
            }
            kept.is_ok()
        });
        if written {
            let gone = {
                let mut index = self.index.locked();
                index.used(key, sealed.len() as u64);
                index.beyond()
            };
            self.remove(&gone);
        }
    }

    /// Forgets a chunk that turned out to be damaged.
    pub(super) fn forget(&self, file: Uuid, index: i64) {
        let key = (file, index);
        self.index.locked().forget(&key);
        self.remove(&[key]);
    }
}

fn name_of(path: &Path) -> Option<&str> {
    path.file_name()?.to_str()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_up_to_its_limit_and_survives_a_restart() {
        let folder = std::env::temp_dir().join(format!("chunks-{}", crate::crypto::uuid_v7()));
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        {
            let store = ChunkStore::open(&folder, 30).unwrap();
            store.put(a, 0, &[1; 10]);
            store.put(a, 1, &[2; 10]);
            store.put(b, 0, &[3; 10]);
            // used again, so the other one is the oldest
            assert_eq!(store.get(a, 0), Some(vec![1; 10]));
            store.put(b, 1, &[4; 10]);
            assert_eq!((store.size(), store.get(a, 1)), (30, None));
            store.put(b, 2, &[0; 31]);
            assert_eq!(store.get(b, 2), None, "larger than all there is room for");
        }
        // left behind by an app that ended while writing
        std::fs::write(folder.join(a.to_string()).join("5.partial"), b"x").unwrap();
        let store = ChunkStore::open(&folder, 30).unwrap();
        assert_eq!((store.size(), store.get(b, 1)), (30, Some(vec![4; 10])));
        assert!(!folder.join(a.to_string()).join("5.partial").exists());
        store.forget(b, 1);
        assert_eq!((store.size(), store.get(b, 1)), (20, None));
        store.set_limit(10);
        assert_eq!(store.size(), 10);
        store.clear();
        assert_eq!(store.size(), 0);
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
