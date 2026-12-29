//! Folders, drafts, routing preferences, contact rules and muted threads.

use super::mail_folder;
use super::{
    CONTACT, ContactRule, DRAFTS, FOLDERS, Inbox, InboxPreferences, MUTES, MailDraft, MutedThread,
    PREFERENCES, ROUTING, msgpack, mute_name,
};
use crate::client::files::{Folder, FolderTree};
use crate::crypto::uuid_v7;
use crate::encoding::{Encoding, decode_typed};
use crate::error::{Error, Result};
use crate::objects::{InboxCategory, PeerAddress, SharedCategory};
use crate::protocol::now_ms;
use std::collections::{BTreeMap, HashMap};
use uuid::Uuid;

impl Inbox<'_> {
    /// Standard and own folders.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn list_folders(&self) -> Result<Vec<Folder>> {
        let mut folders = mail_folder::standard_folders();
        for value in self.client.sync().get_all(FOLDERS).await?.values() {
            let folder: Folder = decode_typed(Encoding::Msgpack, value)?;
            if folder.is_well_formed() && !mail_folder::is_standard(&folder.folder_uuid) {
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

    /// Creates a folder.
    ///
    /// # Errors
    ///
    /// Fails when the name is empty or too long, the parent does not exist, or as the sync store does.
    pub async fn create_folder(&self, name: &str, parent_uuid: Option<Uuid>) -> Result<Folder> {
        let now = now_ms();
        let folder = Folder {
            folder_uuid: uuid_v7(),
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
            .put(FOLDERS, &folder.folder_uuid.to_string(), msgpack(&folder)?)
            .await?;
        Ok(folder)
    }

    /// Renames or moves an own folder.
    ///
    /// # Errors
    ///
    /// Fails when the folder is a standard one, the name is not valid, the move would make a cycle, or as the sync
    /// store does.
    pub async fn update_folder(
        &self,
        folder: &Folder,
        name: &str,
        parent_uuid: Option<Uuid>,
    ) -> Result<Folder> {
        if mail_folder::is_standard(&folder.folder_uuid) {
            return Err(Error::invalid("standard folders cannot be changed"));
        }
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
        // Applied to the newest copy, so a change another device made meanwhile is not undone
        let written = self
            .client
            .sync()
            .update(FOLDERS, &folder.folder_uuid.to_string(), |current| {
                let current: Folder = decode_typed(Encoding::Msgpack, current?).ok()?;
                msgpack(&current.with(name, parent_uuid)).ok()
            })
            .await?
            .ok_or_else(|| Error::invalid("the folder was deleted"))?;
        decode_typed(Encoding::Msgpack, &written)
    }

    /// Deletes an own folder and its subfolders; their entries go to Archive.
    ///
    /// # Errors
    ///
    /// Fails when the folder is a standard one, or as the sync store does.
    pub async fn delete_folder(&self, folder: &Folder) -> Result<()> {
        if mail_folder::is_standard(&folder.folder_uuid) {
            return Err(Error::invalid("standard folders cannot be deleted"));
        }
        let mut removed = vec![folder.folder_uuid];
        removed.extend(self.folder_tree().await?.descendants(folder.folder_uuid));
        for folder_uuid in removed.into_iter().rev() {
            for entry in self.list_entries_in(&folder_uuid).await? {
                self.move_to(&entry, Some(mail_folder::archive())).await?;
            }
            self.client
                .sync()
                .delete(FOLDERS, &folder_uuid.to_string())
                .await?;
        }
        Ok(())
    }

    /// Saves a draft; returns its id.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written.
    pub async fn save_draft(&self, draft_uuid: Option<&str>, draft: &MailDraft) -> Result<String> {
        let id = draft_uuid.map_or_else(|| uuid_v7().to_string(), str::to_owned);
        self.client.sync().put(DRAFTS, &id, msgpack(draft)?).await?;
        Ok(id)
    }

    /// Every draft, by id.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn list_drafts(&self) -> Result<BTreeMap<String, MailDraft>> {
        self.client
            .sync()
            .get_all(DRAFTS)
            .await?
            .iter()
            .map(|(k, v)| Ok((k.clone(), decode_typed(Encoding::Msgpack, v)?)))
            .collect()
    }

    /// Deletes a draft.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written.
    pub async fn delete_draft(&self, draft_uuid: &str) -> Result<bool> {
        self.client.sync().delete(DRAFTS, draft_uuid).await
    }

    /// Routing preferences.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn get_preferences(&self) -> Result<InboxPreferences> {
        self.client
            .sync()
            .get(PREFERENCES, ROUTING)
            .await?
            .map_or(Ok(InboxPreferences::default()), |v| {
                decode_typed(Encoding::Msgpack, &v)
            })
    }

    /// Routes a category.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written.
    pub async fn set_route(
        &self,
        category: InboxCategory,
        folder_uuid: Option<Uuid>,
    ) -> Result<()> {
        self.change_preferences(|p| p.with_route(category, folder_uuid))
            .await
    }

    /// Routes shared things of a kind.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written.
    pub async fn set_shared_route(
        &self,
        category: SharedCategory,
        folder_uuid: Option<Uuid>,
    ) -> Result<()> {
        self.change_preferences(|p| p.with_shared_route(category, folder_uuid))
            .await
    }

    /// Applies a change to the newest routing preferences, so concurrent route changes of other devices are kept.
    async fn change_preferences(
        &self,
        change: impl Fn(InboxPreferences) -> InboxPreferences,
    ) -> Result<()> {
        self.client
            .sync()
            .update(PREFERENCES, ROUTING, |current| {
                let current = current
                    .and_then(|v| decode_typed(Encoding::Msgpack, v).ok())
                    .unwrap_or_default();
                let next = change(current);
                if next.routing.is_empty() {
                    None
                } else {
                    msgpack(&next).ok()
                }
            })
            .await
            .map(|_| ())
    }

    /// Sender rules.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn list_contact_rules(&self) -> Result<HashMap<PeerAddress, ContactRule>> {
        let mut rules = HashMap::new();
        for (name, value) in self.client.sync().get_all(PREFERENCES).await? {
            if name.starts_with(CONTACT) {
                let rule: ContactRule = decode_typed(Encoding::Msgpack, &value)?;
                rules.insert(rule.address.clone(), rule);
            }
        }
        Ok(rules)
    }

    /// Sets (or, when empty, removes) a sender rule.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written.
    pub async fn set_contact_rule(&self, rule: &ContactRule) -> Result<()> {
        let name = format!("{CONTACT}{}", rule.address);
        if rule.is_empty() {
            return self
                .client
                .sync()
                .delete(PREFERENCES, &name)
                .await
                .map(|_| ());
        }
        self.client
            .sync()
            .put(PREFERENCES, &name, msgpack(rule)?)
            .await
    }

    /// Muted threads.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn list_muted_threads(&self) -> Result<Vec<MutedThread>> {
        self.client
            .sync()
            .get_all(MUTES)
            .await?
            .values()
            .map(|v| decode_typed(Encoding::Msgpack, v))
            .collect()
    }

    /// Mutes or unmutes a notification thread.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written.
    pub async fn set_thread_muted(
        &self,
        thread_uuid: &Uuid,
        sender: &PeerAddress,
        muted: bool,
    ) -> Result<()> {
        if muted {
            let record = MutedThread {
                thread_uuid: *thread_uuid,
                sender: sender.clone(),
                muted: now_ms(),
            };
            return self
                .client
                .sync()
                .put(MUTES, &mute_name(sender, thread_uuid), msgpack(&record)?)
                .await;
        }
        self.client
            .sync()
            .delete(MUTES, &mute_name(sender, thread_uuid))
            .await
            .map(|_| ())
    }

    /// Whether a sender's thread is muted.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn is_thread_muted(&self, thread_uuid: &Uuid, sender: &PeerAddress) -> Result<bool> {
        Ok(self
            .client
            .sync()
            .get(MUTES, &mute_name(sender, thread_uuid))
            .await?
            .is_some())
    }
}
