//! Contact groups: names for several accounts at once, kept in the sync store.

use super::{Contacts, GROUPS, msgpack, unpack};
use crate::error::{Error, Result};
use crate::objects::PeerAddress;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A named group of accounts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactGroup {
    /// Group id.
    pub group_uuid: Uuid,
    /// The name, at most [`MAX_NAME`](Self::MAX_NAME) characters.
    pub name: String,
    /// The accounts in it, contacts or not.
    #[serde(default)]
    pub members: Vec<PeerAddress>,
}

impl ContactGroup {
    /// The longest name.
    pub const MAX_NAME: usize = 64;
    /// The most members.
    pub const MAX_MEMBERS: usize = 1_000;

    /// Whether the name and the members are allowed.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        crate::objects::is_label(&self.name, Self::MAX_NAME)
            && self.members.len() <= Self::MAX_MEMBERS
            && !self.members.iter().any(PeerAddress::is_host)
    }
}

impl Contacts<'_> {
    /// The groups, by name.
    ///
    /// # Errors
    ///
    /// Fails when the sync store cannot be read.
    pub async fn list_groups(&self) -> Result<Vec<ContactGroup>> {
        let stored = self.client.sync().get_all(GROUPS).await?;
        let mut groups: Vec<ContactGroup> = stored
            .values()
            .map(|v| unpack(v))
            .collect::<Result<Vec<_>>>()?;
        groups.retain(ContactGroup::is_well_formed);
        groups.sort_by_key(|g| g.name.to_lowercase());
        Ok(groups)
    }

    /// Creates or replaces a group.
    ///
    /// # Errors
    ///
    /// Fails when the group is not well formed or the sync store cannot be written.
    pub async fn save_group(&self, group: &ContactGroup) -> Result<()> {
        if !group.is_well_formed() {
            return Err(Error::invalid(format!(
                "a group needs a name of at most {} characters and no hosts",
                ContactGroup::MAX_NAME
            )));
        }
        let name = group.group_uuid.to_string();
        self.client.sync().put(GROUPS, &name, msgpack(group)?).await
    }

    /// Deletes a group; its members stay contacts.
    ///
    /// # Errors
    ///
    /// Fails when the sync store cannot be written.
    pub async fn delete_group(&self, group_uuid: &Uuid) -> Result<bool> {
        self.client
            .sync()
            .delete(GROUPS, &group_uuid.to_string())
            .await
    }

    pub(super) async fn rename_in_groups(
        &self,
        old: &PeerAddress,
        now: &PeerAddress,
    ) -> Result<()> {
        for name in self.client.sync().get_all(GROUPS).await?.keys() {
            let rename = |current: Option<&[u8]>| {
                let current = current?;
                let renamed = unpack::<ContactGroup>(current)
                    .ok()
                    .filter(|g| g.members.contains(old))
                    .and_then(|mut group| {
                        group.members.retain(|m| m != now);
                        for member in &mut group.members {
                            if member == old {
                                *member = now.clone();
                            }
                        }
                        msgpack(&group).ok()
                    });
                Some(renamed.unwrap_or_else(|| current.to_vec()))
            };
            self.client.sync().update(GROUPS, name, rename).await?;
        }
        Ok(())
    }
}
