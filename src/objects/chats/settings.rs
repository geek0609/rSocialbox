//! A chat's settings.

use crate::encoding::LpWriter;
use crate::objects::{Picture, SpaceJoin, SpacePosting, SpaceProperty, spaces::space_properties};
use crate::protocol::constant as limits;
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;

/// A group chat's settings.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatSettings {
    /// What people read of the chat: its title and other properties.
    #[serde(default)]
    pub properties: Vec<SpaceProperty>,
    /// Who may write.
    pub posting: SpacePosting,
    /// How it is joined.
    pub join: SpaceJoin,
    /// Whether messages may carry files and media.
    #[serde(default)]
    pub files: bool,
    /// Whether members react.
    #[serde(default)]
    pub reactions: bool,
    /// Seconds between messages of members (0 off).
    #[serde(default)]
    pub slow_mode: i32,
    /// New members read history.
    #[serde(default)]
    pub history: bool,
    /// Listed in the directory.
    #[serde(default)]
    pub listed: bool,
    /// Accounts of other domains write.
    #[serde(default)]
    pub remote: bool,
    /// Cleanup period in milliseconds.
    #[serde(default)]
    pub cleanup: i64,
    /// The group's display picture, `None` if none.
    pub picture: Option<Picture>,
    /// Seconds a newcomer of a public chat waits before it may post links, files, items or forwards (0 off).
    #[serde(default)]
    pub newcomer_wait: i32,
}

space_properties!(ChatSettings);

impl ChatSettings {
    /// Settings with the default cleanup and no picture.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        title: &str,
        description: Option<&str>,
        posting: SpacePosting,
        join: SpaceJoin,
        files: bool,
        reactions: bool,
        slow_mode: i32,
        history: bool,
        listed: bool,
        remote: bool,
    ) -> Self {
        Self {
            properties: SpaceProperty::of(title, description),
            posting,
            join,
            files,
            reactions,
            slow_mode,
            history,
            listed,
            remote,
            cleanup: limits::SPACE_DEFAULT_CLEANUP_MS,
            picture: None,
            newcomer_wait: 0,
        }
    }

    /// A public group's settings.
    #[must_use]
    pub fn group(title: &str, description: Option<&str>) -> Self {
        Self::new(
            title,
            description,
            SpacePosting::Members,
            SpaceJoin::Open,
            true,
            true,
            0,
            true,
            true,
            true,
        )
    }

    /// A channel's settings (administrators write).
    #[must_use]
    pub fn channel(title: &str, description: Option<&str>) -> Self {
        Self::new(
            title,
            description,
            SpacePosting::Admins,
            SpaceJoin::Open,
            true,
            true,
            0,
            true,
            true,
            true,
        )
    }

    /// A private group's settings.
    #[must_use]
    pub fn private_group(title: &str, description: Option<&str>) -> Self {
        Self::new(
            title,
            description,
            SpacePosting::Members,
            SpaceJoin::Invite,
            true,
            true,
            0,
            true,
            false,
            true,
        )
    }

    /// Whether the settings are valid.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        SpaceProperty::are_valid(&self.properties)
            && (0..=86_400).contains(&self.slow_mode)
            && (0..=MAX_NEWCOMER_WAIT).contains(&self.newcomer_wait)
            && self.cleanup >= 0
            && self.picture.as_ref().is_none_or(|p| p.is_well_formed())
    }

    /// Writes the signed layout.
    #[must_use]
    pub fn write_to(&self, w: LpWriter) -> LpWriter {
        let w = SpaceProperty::write(w, &self.properties)
            .str(self.posting.name())
            .str(self.join.name())
            .bool(self.files)
            .bool(self.reactions)
            .int(self.slow_mode as i64)
            .bool(self.history)
            .bool(self.listed)
            .bool(self.remote)
            .int(self.cleanup);
        Picture::write_optional(w, self.picture.as_ref()).int(self.newcomer_wait as i64)
    }
}

/// The longest newcomer wait of a public chat or board, in seconds (a week).
pub const MAX_NEWCOMER_WAIT: i32 = 604_800;
