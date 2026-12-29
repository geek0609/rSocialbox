//! File objects (`files` function set).

use crate::crypto::HASH_LENGTH;
use crate::encoding::{Bytes, LpWriter};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A reference to a stored file: where it is and the key that opens it.
///
/// The location is the account that owns the file or the space whose container holds it; the file is hosted on the
/// location's domain, and the location with the file's UUID is its hotlink.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileReference {
    /// The owning account or the holding space, in lower case.
    pub location: String,
    /// The file.
    pub file_uuid: Uuid,
    /// The file key (32 bytes).
    pub key: Bytes,
    /// The file name.
    pub name: String,
    /// The MIME type of the content.
    pub content_type: String,
    /// The size of the plaintext, in bytes.
    pub size: i64,
    /// Chunk size (a power of two).
    pub chunk_size: i64,
    /// Hash of the whole file, so nobody can pass off another one under the reference.
    pub hash: Bytes,
}

/// Longest file name or content type.
pub const MAX_FILE_NAME: usize = 255;

impl FileReference {
    /// The domain of the server hosting the file, the location's domain.
    #[must_use]
    pub fn host(&self) -> &str {
        self.location
            .rsplit_once('@')
            .map_or("", |(_, domain)| domain)
    }

    /// The location as an address.
    #[must_use]
    pub fn address(&self) -> Option<super::Address> {
        super::Address::parse(&self.location).ok()
    }

    /// The file's hotlink, `<location>/<file uuid>`, which names it without its key.
    ///
    /// # Errors
    ///
    /// Fails when the location is not a valid address.
    pub fn hotlink(&self) -> crate::error::Result<super::Hotlink> {
        Ok(super::Hotlink::file(
            super::Address::parse(&self.location)?,
            self.file_uuid,
        ))
    }

    /// Whether the file is located at an address (an account, or a space's container).
    pub fn is_at(&self, address: &impl ToString) -> bool {
        self.location == address.to_string()
    }

    /// Whether the reference is well formed.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.location.len() <= super::MAX_ADDRESS_LENGTH
            && self.location == self.location.to_lowercase()
            && self.address().is_some()
            && self.key.len() == 32
            && super::is_label(&self.name, MAX_FILE_NAME)
            && super::utf16_len(&self.content_type) <= MAX_FILE_NAME
            && self.size >= 0
            && self.chunk_size > 0
            && crate::crypto::files::is_allowed_chunk_size(self.chunk_size)
            && crate::crypto::files::index_fits(self.size, self.chunk_size)
            && self.hash.len() == HASH_LENGTH
    }

    /// Writes the reference into signed bytes.
    #[must_use]
    pub fn write_to(&self, w: LpWriter) -> LpWriter {
        w.str(&self.location)
            .uuid(Some(&self.file_uuid))
            .lp(&self.key)
            .str(&self.name)
            .str(&self.content_type)
            .int(self.size)
            .int(self.chunk_size)
            .lp(&self.hash)
    }
}

impl FileReference {
    /// Whether two references name the same file the same way.
    #[must_use]
    pub fn same(a: Option<&FileReference>, b: Option<&FileReference>) -> bool {
        a == b
    }
}

/// A stored file's status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum FileStatus {
    Uploading,
    Complete,
    Deleted,
    #[serde(other)]
    Unknown,
}

/// A transfer's direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum TransferMode {
    Download,
    Upload,
    #[serde(other)]
    Unknown,
}

/// A bulk-data transfer ticket.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transfer {
    /// 32 random bytes that requests prove and never carry.
    pub ticket: Bytes,
    /// What the ticket allows.
    pub mode: TransferMode,
    /// When it expires, in milliseconds since the Unix epoch.
    pub expires: i64,
}

impl std::fmt::Debug for Transfer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transfer")
            .field("mode", &self.mode)
            .field("expires", &self.expires)
            .finish_non_exhaustive()
    }
}

/// What the server knows of a stored file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileInfo {
    /// The file.
    pub file_uuid: Uuid,
    /// The account that uploaded it, `None` in the container of a private space, whose members the server does not know.
    #[serde(default)]
    pub owner: Option<super::PeerAddress>,
    /// Container (the owner's files, a board, a chat, ...).
    #[serde(default)]
    pub container: Option<String>,
    /// The plaintext size of every chunk but the last.
    pub chunk_size: i64,
    /// The number of chunks.
    pub chunk_count: i64,
    /// Sealed size of the last chunk.
    #[serde(default)]
    pub final_size: i64,
    /// The sealed size of the whole file.
    #[serde(default)]
    pub sealed_size: i64,
    /// The state.
    pub status: FileStatus,
    /// When it was created, in milliseconds since the Unix epoch.
    #[serde(default)]
    pub created: i64,
    /// When the upload completed (ms), 0 if not yet.
    #[serde(default)]
    pub completed: i64,
    /// From `filesGetInfo` on a file of a public space's container, the items that reference it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub items: Option<Vec<Uuid>>,
}

/// An upload in progress.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileUpload {
    /// The file.
    pub file: FileInfo,
    /// The upload transfer; chunks are written with `PUT /data`.
    pub transfer: Transfer,
    /// Chunks still missing (a first page).
    #[serde(default)]
    pub missing: Vec<i64>,
    /// How many are missing.
    #[serde(default)]
    pub missing_count: i64,
}

/// A download.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDownload {
    /// The file.
    pub file: FileInfo,
    /// The download transfer; chunks are read with `GET /data`.
    pub transfer: Transfer,
}

/// A grant of download rights to another account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileGrant {
    /// The peer, local or of another domain.
    pub grantee: super::PeerAddress,
    /// When it was created, in milliseconds since the Unix epoch.
    pub created: i64,
    /// When it expires, in milliseconds since the Unix epoch; 0 if it never does.
    #[serde(default)]
    pub expires: i64,
}

/// A change of a stored file (items of `filesList`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileChange {
    /// The file.
    pub file_uuid: Uuid,
    /// Its new state.
    pub status: FileStatus,
}

/// A file in the account's drive (the `core.files` collection).
#[serde_with::skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    /// The file.
    pub reference: FileReference,
    /// Folder (none: the root).
    pub folder_uuid: Option<Uuid>,
    /// How to render it as media, `None` for a plain file.
    pub media: Option<MediaInfo>,
    /// When it was trashed.
    pub trashed: Option<i64>,
    /// Whether the user starred it.
    #[serde(default)]
    pub starred: bool,
    /// When it was created, in milliseconds since the Unix epoch.
    pub created: i64,
    /// When it was last renamed, moved, trashed or restored (ms).
    pub modified: i64,
    /// Whom the keepers no longer grant the file to.
    #[serde(default)]
    pub refused: Vec<super::PeerAddress>,
}

impl FileEntry {
    /// A new entry.
    #[must_use]
    pub fn of(reference: FileReference, folder_uuid: Option<Uuid>, now: i64) -> Self {
        Self {
            reference,
            folder_uuid,
            media: None,
            trashed: None,
            starred: false,
            created: now,
            modified: now,
            refused: Vec::new(),
        }
    }

    /// Notes that accounts are refused the file, or no longer are.
    pub fn refuse(&mut self, peers: &[super::PeerAddress], refused: bool) {
        self.refused.retain(|p| !peers.contains(p));
        if refused {
            self.refused.extend_from_slice(peers);
        }
    }

    /// Whether it is in the trash.
    #[must_use]
    pub fn is_trashed(&self) -> bool {
        self.trashed.is_some()
    }
}

/// Media kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum MediaType {
    Image,
    Video,
    Audio,
    /// A recorded voice note, shown as a bubble whose waveform the receiving client draws from the audio.
    Voice,
    #[serde(other)]
    Unknown,
}

/// Details of a picture, video or sound.
#[serde_with::skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaInfo {
    /// What kind of media it is.
    #[serde(rename = "type")]
    pub kind: MediaType,
    /// The width, in pixels.
    pub width: Option<i64>,
    /// The height, in pixels.
    pub height: Option<i64>,
    /// The duration of a video or recording, `None` if none.
    pub duration_ms: Option<i64>,
    /// A smaller rendering (a thumbnail, a poster frame), hosted where the file is; `None` if none.
    pub preview: Option<FileReference>,
    /// A tiny placeholder image.
    pub placeholder: Option<Bytes>,
}

fn jpeg(picture: &image::RgbImage, quality: u8) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, quality)
        .encode_image(picture)
        .ok()?;
    Some(out)
}

impl MediaInfo {
    /// The details of a picture a sender shares: its size and a placeholder of at most 2 KiB to show until it is
    /// fetched. None for anything that isn't a picture the `image` crate or jxl-rs reads.
    ///
    /// # Limitations
    ///
    /// Only pictures are described: no video or sound durations.
    #[must_use]
    pub fn describe(data: &[u8], content_type: &str) -> Option<Self> {
        Self::of_picture(data, content_type).map(|(info, _)| info)
    }

    /// [`Self::describe`], with a smaller rendering (a JPEG of at most 1280 pixels a side) to upload beside a large
    /// picture and name as its [`preview`](Self::preview), so readers see it without fetching the whole. None in place
    /// of one that would save little: for small pictures, animated ones and those with transparent parts.
    #[must_use]
    pub fn describe_with_preview(
        data: &[u8],
        content_type: &str,
    ) -> Option<(Self, Option<Vec<u8>>)> {
        let (info, picture) = Self::of_picture(data, content_type)?;
        let small = data.len() < 256 * 1024 || content_type == "image/gif";
        let clear =
            || picture.color().has_alpha() && picture.to_rgba8().pixels().any(|p| p[3] < u8::MAX);
        if small || clear() {
            return Some((info, None));
        }
        let shown = if picture.width().max(picture.height()) > 1_280 {
            picture.thumbnail(1_280, 1_280)
        } else {
            picture
        };
        let preview = jpeg(&shown.to_rgb8(), 82).filter(|p| p.len() * 2 < data.len());
        Some((info, preview))
    }

    fn of_picture(data: &[u8], content_type: &str) -> Option<(Self, image::DynamicImage)> {
        use image::ImageDecoder as _;
        if !matches!(
            content_type,
            "image/png" | "image/jpeg" | "image/gif" | "image/webp" | "image/bmp" | "image/jxl"
        ) {
            return None;
        }
        jxl_image_rs_integration::register_image_decoding_hook();
        let mut decoder = image::ImageReader::new(std::io::Cursor::new(data))
            .with_guessed_format()
            .ok()?
            .into_decoder()
            .ok()?;
        // a phone held upright writes its pictures lying down, with a note of how to turn them
        let orientation = decoder.orientation().ok();
        let mut picture = image::DynamicImage::from_decoder(decoder).ok()?;
        if let Some(orientation) = orientation {
            picture.apply_orientation(orientation);
        }
        let side = |d: u32| (1..=65_535).contains(&d).then_some(i64::from(d));
        // the smallest blur that still says what the picture is: a tiny JPEG, made smaller until it fits
        let placeholder = [32, 24, 16, 8].into_iter().find_map(|size| {
            jpeg(&picture.thumbnail(size, size).to_rgb8(), 50).filter(|p| p.len() <= 2_048)
        });
        let info = Self {
            kind: MediaType::Image,
            width: side(picture.width()),
            height: side(picture.height()),
            duration_ms: None,
            preview: None,
            placeholder: placeholder.map(Into::into),
        };
        Some((info, picture))
    }

    /// Whether the details are well formed.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        let dimension = |d: Option<i64>| d.is_none_or(|d| d > 0 && d <= 65_535);
        let visual = matches!(
            self.kind,
            MediaType::Image | MediaType::Video | MediaType::Unknown
        );
        (visual || (self.width.is_none() && self.height.is_none()))
            && dimension(self.width)
            && dimension(self.height)
            && self.duration_ms.is_none_or(|d| (0..=1 << 40).contains(&d))
            && self.placeholder.as_ref().is_none_or(|p| p.len() <= 2_048)
            && self
                .preview
                .as_ref()
                .is_none_or(|p| (0..=4 * 1024 * 1024).contains(&p.size))
    }
}

/// Kinds of shared items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum ShareableType {
    File,
    Contact,
    Link,
    #[serde(other)]
    Unknown,
}

/// A hotlink offered as a card: an account, a board, a group chat, an item or a file. It carries no keys; what clients
/// show comes from resolving it, and `title` is the sharer's placeholder until then.
#[serde_with::skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedLink {
    /// What is shared.
    pub hotlink: super::Hotlink,
    /// The sharer's name for it.
    pub title: Option<String>,
}

impl SharedLink {
    /// Whether the link is well formed.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        super::is_optional_label(self.title.as_deref(), 500)
    }
}

/// An item shared in mail, posts and chats.
#[serde_with::skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shareable {
    /// What kind of item is shared.
    #[serde(rename = "type")]
    pub kind: ShareableType,
    /// For `file`: the file.
    pub file: Option<FileReference>,
    /// For `file`: how to render it as media, `None` for a plain file.
    pub media: Option<MediaInfo>,
    /// For `contact`: the account.
    pub contact: Option<super::ContactCard>,
    /// For `link`: the hotlink.
    pub link: Option<SharedLink>,
}

impl Shareable {
    /// A file.
    #[must_use]
    pub fn file(file: FileReference) -> Self {
        Self {
            kind: ShareableType::File,
            file: Some(file),
            media: None,
            contact: None,
            link: None,
        }
    }

    /// A picture, video or sound.
    #[must_use]
    pub fn media(file: FileReference, media: MediaInfo) -> Self {
        Self {
            media: Some(media),
            ..Self::file(file)
        }
    }

    /// What kind of media it is, which tells a client how to render or stream it; `None` for anything that is not a
    /// file shared as media.
    #[must_use]
    pub fn media_type(&self) -> Option<MediaType> {
        if self.kind == ShareableType::File {
            self.media.as_ref().map(|m| m.kind)
        } else {
            None
        }
    }

    /// A contact.
    #[must_use]
    pub fn contact(contact: super::ContactCard) -> Self {
        Self {
            kind: ShareableType::Contact,
            file: None,
            media: None,
            contact: Some(contact),
            link: None,
        }
    }

    /// A hotlink, shown as a card.
    #[must_use]
    pub fn link(hotlink: super::Hotlink, title: Option<String>) -> Self {
        Self {
            kind: ShareableType::Link,
            file: None,
            media: None,
            contact: None,
            link: Some(SharedLink { hotlink, title }),
        }
    }

    /// The files it needs (the file and its preview).
    #[must_use]
    pub fn references(&self) -> Vec<&FileReference> {
        self.file
            .iter()
            .chain(self.media.as_ref().and_then(|m| m.preview.as_ref()))
            .collect()
    }

    /// The files every item needs.
    pub fn all_references(items: &[Shareable]) -> Vec<&FileReference> {
        items.iter().flat_map(Shareable::references).collect()
    }

    /// Whether the item is well formed.
    pub fn is_well_formed(&self) -> bool {
        match self.kind {
            ShareableType::File => {
                self.file.is_some()
                    && self.contact.is_none()
                    && self.link.is_none()
                    && self.media.as_ref().is_none_or(MediaInfo::is_well_formed)
            }
            ShareableType::Contact => {
                self.contact.as_ref().is_some_and(|c| c.is_well_formed())
                    && self.file.is_none()
                    && self.media.is_none()
                    && self.link.is_none()
            }
            ShareableType::Link => {
                self.link.as_ref().is_some_and(SharedLink::is_well_formed)
                    && self.file.is_none()
                    && self.media.is_none()
                    && self.contact.is_none()
            }
            ShareableType::Unknown => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_of_private_spaces_name_no_owner() {
        let info = serde_json::json!({
            "file_uuid": Uuid::nil(), "container": "board", "chunk_size": 1024, "chunk_count": 1, "status": "uploading",
        });
        let info: FileInfo = serde_json::from_value(info).unwrap();
        assert_eq!(info.owner, None);
    }

    #[test]
    fn a_grant_takes_a_refusal_back() {
        let [bob, carol] = ["bob@coffee.com", "carol@coffee.com"]
            .map(|a| crate::objects::PeerAddress::parse(a).unwrap());
        let reference = FileReference {
            location: "alice@coffee.com".into(),
            file_uuid: Uuid::nil(),
            key: Bytes(vec![]),
            name: "a".into(),
            content_type: "text/plain".into(),
            size: 0,
            chunk_size: 0,
            hash: Bytes(vec![]),
        };
        let mut entry = FileEntry::of(reference, None, 1);
        entry.refuse(&[bob.clone(), carol.clone()], true);
        entry.refuse(std::slice::from_ref(&bob), true);
        assert_eq!(entry.refused.len(), 2);
        entry.refuse(&[carol], false);
        assert_eq!(entry.refused, [bob]);
    }

    fn info(kind: MediaType, width: Option<i64>, height: Option<i64>) -> MediaInfo {
        MediaInfo {
            kind,
            width,
            height,
            duration_ms: Some(4_000),
            preview: None,
            placeholder: None,
        }
    }

    #[test]
    fn only_visual_media_has_dimensions() {
        assert!(info(MediaType::Voice, None, None).is_well_formed());
        assert!(info(MediaType::Video, Some(1920), Some(1080)).is_well_formed());
        // a newer type may carry dimensions
        assert!(info(MediaType::Unknown, Some(10), Some(10)).is_well_formed());
        assert!(!info(MediaType::Voice, Some(10), None).is_well_formed());
        assert!(!info(MediaType::Audio, None, Some(10)).is_well_formed());
    }

    #[test]
    fn describes_pictures_with_a_small_placeholder() {
        let mut png = Vec::new();
        let picture = image::RgbImage::from_fn(640, 480, |x, y| {
            image::Rgb([(x % 256) as u8, (y % 256) as u8, ((x * y) % 256) as u8])
        });
        image::DynamicImage::ImageRgb8(picture)
            .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();
        let info = MediaInfo::describe(&png, "image/png").unwrap();
        assert_eq!(
            (info.kind, info.width, info.height),
            (MediaType::Image, Some(640), Some(480))
        );
        assert!(
            info.placeholder
                .as_ref()
                .is_some_and(|p| !p.is_empty() && p.len() <= 2_048)
        );
        assert!(info.is_well_formed());
        // not a picture, or not what it says it is
        assert!(MediaInfo::describe(&png, "application/pdf").is_none());
        assert!(MediaInfo::describe(b"not a picture", "image/png").is_none());
    }

    #[test]
    fn a_large_picture_gets_a_smaller_one_to_show_first() {
        // noise, as a photo doesn't compress away either
        let mut seed = 1u32;
        let photo = image::RgbImage::from_fn(1_600, 800, |_, _| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            image::Rgb([(seed >> 24) as u8, (seed >> 16) as u8, 128])
        });
        let mut png = std::io::Cursor::new(vec![]);
        photo.write_to(&mut png, image::ImageFormat::Png).unwrap();
        let (info, preview) = MediaInfo::describe_with_preview(png.get_ref(), "image/png").unwrap();
        assert_eq!((info.width, info.height), (Some(1_600), Some(800)));
        let preview = image::load_from_memory(&preview.unwrap()).unwrap();
        assert_eq!((preview.width(), preview.height()), (1_280, 640));
    }
}
