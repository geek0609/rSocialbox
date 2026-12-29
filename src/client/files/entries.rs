//! The file manager's entries and folders, kept in the account's sync store.

use super::folders::{Folder, FolderTree};
use super::{ENTRIES, FOLDERS, Files, entry_name};
use crate::encoding::{Encoding, Value, decode, decode_typed, encode_typed, from_value, map_get};
use crate::error::{Error, Result};
use crate::objects::{FileEntry, FileReference, PeerAddress};
use crate::protocol::now_ms;
use uuid::Uuid;

/// The file a handoff record was answered with.
fn handed(record: &Value) -> Option<FileReference> {
    map_get(record, "file").and_then(|f| from_value(f.clone()).ok())
}

impl<'a> Files<'a> {
    /// Writes a drive entry.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written.
    pub async fn put_entry(&self, entry: &FileEntry) -> Result<()> {
        self.client.contacts().keep_salt().await?;
        self.client
            .sync()
            .put(
                ENTRIES,
                &entry_name(&entry.reference),
                encode_typed(Encoding::Msgpack, entry)?,
            )
            .await
    }

    /// Applies a change to the newest copy of an entry, so another device's change meanwhile is kept.
    async fn change_entry(
        &self,
        entry: &FileEntry,
        change: impl Fn(FileEntry) -> FileEntry,
    ) -> Result<FileEntry> {
        self.change_if_held(entry, change)
            .await?
            .ok_or_else(|| Error::invalid("the entry was deleted"))
    }

    /// [`Self::change_entry`], `None` when another device deleted the entry.
    async fn change_if_held(
        &self,
        entry: &FileEntry,
        change: impl Fn(FileEntry) -> FileEntry,
    ) -> Result<Option<FileEntry>> {
        self.client
            .sync()
            .update(ENTRIES, &entry_name(&entry.reference), |current| {
                let current: FileEntry = decode_typed(Encoding::Msgpack, current?).ok()?;
                encode_typed(Encoding::Msgpack, &change(current)).ok()
            })
            .await?
            .map(|written| decode_typed(Encoding::Msgpack, &written))
            .transpose()
    }

    /// Notes in a file's entry whom its keepers no longer grant it to, or that they may again.
    pub(super) async fn refuse(
        &self,
        file_uuid: &Uuid,
        peers: &[PeerAddress],
        refused: bool,
    ) -> Result<()> {
        // the entries are at home, and another server holds none of the account's own files
        let home = self.client.address().map(PeerAddress::domain);
        if home != Some(self.client.domain()) {
            return Ok(());
        }
        let Some(entry) = self.get_entry(self.client.domain(), file_uuid).await? else {
            return Ok(());
        };
        if peers.iter().all(|p| entry.refused.contains(p) == refused) {
            return Ok(());
        }
        self.change_if_held(&entry, |mut c| {
            c.refuse(peers, refused);
            c
        })
        .await
        .map(drop)
    }

    /// A drive entry.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn get_entry(&self, host: &str, file_uuid: &Uuid) -> Result<Option<FileEntry>> {
        self.client
            .sync()
            .get(ENTRIES, &format!("{host}/{file_uuid}"))
            .await?
            .map(|v| decode_typed(Encoding::Msgpack, &v))
            .transpose()
    }

    /// Every drive entry, without the temporary files one device leaves for another.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn list_entries(&self) -> Result<Vec<FileEntry>> {
        let mut entries: Vec<FileEntry> = self
            .client
            .sync()
            .get_all(ENTRIES)
            .await?
            .values()
            .map(|v| decode_typed(Encoding::Msgpack, v))
            .collect::<Result<_>>()?;
        let waiting = self.handed_files().await?;
        entries.retain(|e| !waiting.iter().any(|w| w.file_uuid == e.reference.file_uuid));
        Ok(entries)
    }

    /// The temporary files one device of the account leaves for another.
    pub(super) async fn handed_files(&self) -> Result<Vec<FileReference>> {
        let mut waiting = Vec::new();
        for collection in [
            crate::client::chats::HANDOFF,
            crate::client::history::HANDOFF,
        ] {
            for value in self.client.sync().get_all(collection).await?.values() {
                waiting.extend(
                    decode(Encoding::Msgpack, value)
                        .ok()
                        .and_then(|v| handed(&v)),
                );
            }
        }
        Ok(waiting)
    }

    /// Removes a handoff record nobody came for, with the file that answered it.
    pub(crate) async fn drop_handoff(
        &self,
        collection: &str,
        name: &str,
        value: &[u8],
    ) -> Result<()> {
        if let Some(file) = decode(Encoding::Msgpack, value)
            .ok()
            .and_then(|v| handed(&v))
            && let Some(entry) = self.get_entry(file.host(), &file.file_uuid).await?
        {
            self.delete_entry(&entry).await?;
        }
        self.client.sync().delete(collection, name).await?;
        Ok(())
    }

    /// Writes the answer to a handoff request, whose file is `entry`, unless `is_answered` says the record standing now
    /// has one or the request was withdrawn; the file is then removed again. Returns whether the answer stands.
    pub(crate) async fn answer_handoff(
        &self,
        collection: &str,
        name: &str,
        answer: Vec<u8>,
        entry: &FileEntry,
        is_answered: impl Fn(&[u8]) -> bool,
    ) -> Result<bool> {
        let written = self
            .client
            .sync()
            .update(collection, name, |current| {
                if current.is_none_or(&is_answered) {
                    current.map(<[u8]>::to_vec)
                } else {
                    Some(answer.clone())
                }
            })
            .await?;
        let stands = written.as_ref() == Some(&answer);
        if !stands {
            // the entry's removal deletes the stored file too
            self.delete_entry(entry).await?;
        }
        Ok(stands)
    }

    /// Entries of a folder (none: the root), outside the trash.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn list_entries_in(&self, folder_uuid: Option<Uuid>) -> Result<Vec<FileEntry>> {
        Ok(self
            .list_entries()
            .await?
            .into_iter()
            .filter(|e| !e.is_trashed() && e.folder_uuid == folder_uuid)
            .collect())
    }

    /// The trash, most recently trashed first.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn list_trash(&self) -> Result<Vec<FileEntry>> {
        let mut trash: Vec<FileEntry> = self
            .list_entries()
            .await?
            .into_iter()
            .filter(FileEntry::is_trashed)
            .collect();
        trash.sort_by_key(|e| std::cmp::Reverse(e.trashed));
        Ok(trash)
    }

    /// Moves an entry into or out of the trash.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written.
    pub async fn set_trashed(&self, entry: &FileEntry, trashed: bool) -> Result<FileEntry> {
        let now = now_ms();
        self.change_entry(entry, |c| FileEntry {
            trashed: trashed.then_some(now),
            modified: now,
            ..c
        })
        .await
    }

    /// Stars or unstars an entry.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written.
    pub async fn set_starred(&self, entry: &FileEntry, starred: bool) -> Result<FileEntry> {
        let now = now_ms();
        self.change_entry(entry, |c| FileEntry {
            starred,
            modified: now,
            ..c
        })
        .await
    }

    /// Deletes everything in the trash; returns how many.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or as the sync store
    /// does.
    pub async fn empty_trash(&self) -> Result<usize> {
        let mut deleted = 0;
        let mut hosted = Vec::new();
        for entry in self.list_trash().await? {
            // the entry goes first and only while still trashed, so a file another device restored meanwhile is kept
            let mut removed = false;
            self.client
                .sync()
                .update(ENTRIES, &entry_name(&entry.reference), |current| {
                    let held = current?;
                    removed = decode_typed::<FileEntry>(Encoding::Msgpack, held)
                        .is_ok_and(|e| e.is_trashed());
                    (!removed).then(|| held.to_vec())
                })
                .await?;
            if removed {
                deleted += 1;
                if entry.reference.host() == self.client.domain() {
                    hosted.push(entry.reference.file_uuid);
                }
            }
        }
        // a file whose delete fails here has no entry left, and `reconcile` finds it
        for part in hosted.chunks(100) {
            self.delete(part).await?;
        }
        Ok(deleted)
    }

    /// Renames or moves an entry.
    ///
    /// # Errors
    ///
    /// Fails when the name is not valid or the folder does not exist, or as the sync store does.
    pub async fn move_entry(
        &self,
        entry: &FileEntry,
        name: &str,
        folder_uuid: Option<Uuid>,
    ) -> Result<FileEntry> {
        let now = now_ms();
        self.change_entry(entry, |c| FileEntry {
            reference: FileReference {
                name: name.into(),
                ..c.reference.clone()
            },
            folder_uuid,
            modified: now,
            ..c
        })
        .await
    }

    /// Deletes an entry (and the stored file, when this server holds it).
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or as the sync store
    /// does.
    pub async fn delete_entry(&self, entry: &FileEntry) -> Result<()> {
        if entry.reference.host() == self.client.domain() {
            self.delete(&[entry.reference.file_uuid]).await?;
        }
        self.client
            .sync()
            .delete(ENTRIES, &entry_name(&entry.reference))
            .await
            .map(|_| ())
    }

    /// Creates a folder.
    ///
    /// # Errors
    ///
    /// Fails when the name is empty or too long, the parent does not exist, or as the sync store does.
    pub async fn create_folder(&self, name: &str, parent_uuid: Option<Uuid>) -> Result<Folder> {
        let now = now_ms();
        let folder = Folder {
            folder_uuid: crate::crypto::uuid_v7(),
            name: name.into(),
            parent_uuid,
            created: now,
            modified: now,
        };
        if !folder.is_well_formed()
            || (parent_uuid.is_some()
                && !self
                    .folder_tree()
                    .await?
                    .can_move(folder.folder_uuid, parent_uuid))
        {
            return Err(Error::invalid("not a valid folder"));
        }
        self.client
            .sync()
            .put(
                FOLDERS,
                &folder.folder_uuid.to_string(),
                encode_typed(Encoding::Msgpack, &folder)?,
            )
            .await?;
        Ok(folder)
    }

    /// Renames or moves a folder.
    ///
    /// # Errors
    ///
    /// Fails when the name is not valid, the move would make a cycle, or as the sync store does.
    pub async fn update_folder(
        &self,
        folder: &Folder,
        name: &str,
        parent_uuid: Option<Uuid>,
    ) -> Result<Folder> {
        if !self
            .folder_tree()
            .await?
            .can_move(folder.folder_uuid, parent_uuid)
        {
            return Err(Error::invalid(format!(
                "a folder cannot move inside itself or deeper than {} levels",
                FolderTree::MAX_DEPTH
            )));
        }
        if !folder.with(name, parent_uuid).is_well_formed() {
            return Err(Error::invalid("not a valid folder"));
        }
        // Applied to the newest copy, so a change another device made meanwhile is not undone
        let written = self
            .client
            .sync()
            .update(FOLDERS, &folder.folder_uuid.to_string(), |current| {
                let current: Folder = decode_typed(Encoding::Msgpack, current?).ok()?;
                encode_typed(Encoding::Msgpack, &current.with(name, parent_uuid)).ok()
            })
            .await?
            .ok_or_else(|| Error::invalid("the folder was deleted"))?;
        decode_typed(Encoding::Msgpack, &written)
    }

    /// Every well-formed folder.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn list_folders(&self) -> Result<Vec<Folder>> {
        let mut folders = vec![];
        for value in self.client.sync().get_all(FOLDERS).await?.values() {
            let folder: Folder = decode_typed(Encoding::Msgpack, value)?;
            if folder.is_well_formed() {
                folders.push(folder);
            }
        }
        Ok(folders)
    }

    /// The folder tree.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn folder_tree(&self) -> Result<FolderTree> {
        Ok(FolderTree::new(self.list_folders().await?))
    }

    /// Deletes a folder and its subfolders; their files go to the trash at the root.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written.
    pub async fn delete_folder(&self, folder: &Folder) -> Result<()> {
        let mut removed = vec![folder.folder_uuid];
        removed.extend(self.folder_tree().await?.descendants(folder.folder_uuid));
        let now = now_ms();
        for folder_uuid in removed.into_iter().rev() {
            for entry in self.list_entries_in(Some(folder_uuid)).await? {
                // one write, so an interrupted delete never leaves it at the root untrashed
                self.change_if_held(&entry, |c| FileEntry {
                    folder_uuid: None,
                    trashed: Some(now),
                    modified: now,
                    ..c
                })
                .await?;
            }
            self.client
                .sync()
                .delete(FOLDERS, &folder_uuid.to_string())
                .await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::to_value;

    #[test]
    fn a_handoff_names_the_file_it_was_answered_with() {
        let file = FileReference {
            location: "alice@coffee.com".into(),
            file_uuid: Uuid::new_v4(),
            key: crate::encoding::Bytes(vec![1; 32]),
            name: String::new(),
            content_type: String::new(),
            size: 0,
            chunk_size: 0,
            hash: crate::encoding::Bytes(vec![1; 32]),
        };
        let record = |file: Value| Value::Map(vec![("file".into(), file)]);
        let answered = record(to_value(&file).unwrap());
        assert_eq!(handed(&answered).unwrap().file_uuid, file.file_uuid);
        assert!(handed(&record(Value::Nil)).is_none());
        assert!(handed(&Value::Map(vec![])).is_none());
    }
}
