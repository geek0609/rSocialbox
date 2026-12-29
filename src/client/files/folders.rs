//! Folders of the file manager and their tree.

use crate::protocol::now_ms;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use uuid::Uuid;

/// A folder of the drive.
#[serde_with::skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Folder {
    /// The folder's UUID.
    pub folder_uuid: Uuid,
    /// The folder's name.
    pub name: String,
    /// Parent (none: the root).
    pub parent_uuid: Option<Uuid>,
    /// When it was created, in milliseconds since the Unix epoch.
    pub created: i64,
    /// When it was last renamed or moved, in milliseconds since the Unix epoch.
    pub modified: i64,
}

impl Folder {
    /// A copy renamed and moved under `parent_uuid`, stamped now.
    #[must_use]
    pub fn with(&self, name: &str, parent_uuid: Option<Uuid>) -> Self {
        Self {
            name: name.into(),
            parent_uuid,
            modified: now_ms(),
            ..self.clone()
        }
    }

    /// Whether it is well formed.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        crate::objects::is_label(&self.name, 256) && Some(self.folder_uuid) != self.parent_uuid
    }
}

/// The drive's folders as a tree that tolerates cycles and missing parents (their folders sit at the root).
#[derive(Debug, Clone)]
pub struct FolderTree {
    pub(super) folders: HashMap<Uuid, Folder>,
}

impl FolderTree {
    /// The deepest nesting of folders.
    pub const MAX_DEPTH: usize = 32;

    /// A tree of folders.
    pub fn new(folders: impl IntoIterator<Item = Folder>) -> Self {
        Self {
            folders: folders.into_iter().map(|f| (f.folder_uuid, f)).collect(),
        }
    }

    /// A folder by UUID, `None` for the root or an unknown folder.
    #[must_use]
    pub fn get(&self, folder_uuid: Option<Uuid>) -> Option<&Folder> {
        folder_uuid.and_then(|u| self.folders.get(&u))
    }

    /// A folder's effective parent.
    #[must_use]
    pub fn parent_of(&self, folder: &Folder) -> Option<Uuid> {
        let parent = folder.parent_uuid?;
        let ancestors = self.ancestors(parent);
        (self.folders.contains_key(&parent)
            && ancestors.len() < Self::MAX_DEPTH
            && !ancestors.contains(&folder.folder_uuid))
        .then_some(parent)
    }

    /// Children of a folder (none: the root), by name.
    #[must_use]
    pub fn children(&self, parent_uuid: Option<Uuid>) -> Vec<&Folder> {
        let mut children: Vec<&Folder> = self
            .folders
            .values()
            .filter(|f| self.parent_of(f) == parent_uuid)
            .collect();
        children.sort_by_key(|f| f.name.to_lowercase());
        children
    }

    /// A folder's path from the root, its names joined with `/`.
    #[must_use]
    pub fn path(&self, folder_uuid: Option<Uuid>) -> String {
        let mut names = VecDeque::new();
        let mut seen = HashSet::new();
        let mut folder = self.get(folder_uuid);
        while let Some(f) =
            folder.filter(|f| seen.insert(f.folder_uuid) && names.len() < Self::MAX_DEPTH)
        {
            names.push_front(f.name.clone());
            folder = self.get(self.parent_of(f));
        }
        Vec::from(names).join("/")
    }

    /// Whether a folder may move under a parent.
    #[must_use]
    pub fn can_move(&self, folder_uuid: Uuid, parent_uuid: Option<Uuid>) -> bool {
        let Some(parent) = parent_uuid else {
            return true;
        };
        if !self.folders.contains_key(&parent)
            || parent == folder_uuid
            || self.descendants(folder_uuid).contains(&parent)
        {
            return false;
        }
        self.ancestors(parent).len() + 1 + self.height(folder_uuid) <= Self::MAX_DEPTH
    }

    /// Every folder under one, breadth first.
    #[must_use]
    pub fn descendants(&self, folder_uuid: Uuid) -> Vec<Uuid> {
        let mut found: Vec<Uuid> = vec![];
        let mut queue = VecDeque::from([folder_uuid]);
        while let Some(current) = queue.pop_front() {
            for child in self.children(Some(current)) {
                if !found.contains(&child.folder_uuid) {
                    found.push(child.folder_uuid);
                    queue.push_back(child.folder_uuid);
                }
            }
        }
        found
    }

    fn ancestors(&self, folder_uuid: Uuid) -> Vec<Uuid> {
        let mut ancestors = vec![];
        let mut seen = HashSet::new();
        let mut folder = self.folders.get(&folder_uuid);
        while let Some(f) = folder {
            let Some(parent) = f.parent_uuid else { break };
            if !seen.insert(f.folder_uuid) || ancestors.len() > Self::MAX_DEPTH {
                break;
            }
            ancestors.push(parent);
            folder = self.folders.get(&parent);
        }
        ancestors
    }

    fn height(&self, folder_uuid: Uuid) -> usize {
        let mut height = 1;
        for child in self.children(Some(folder_uuid)) {
            height = height.max(1 + self.height(child.folder_uuid));
            if height > Self::MAX_DEPTH {
                break;
            }
        }
        height
    }
}
