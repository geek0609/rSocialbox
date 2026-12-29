//! Display picture checks: a square JPEG XL file of bounded size, dimensions and animation.

use crate::objects::Picture;
use crate::protocol::constant;

/// Why a picture is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub enum PictureProblem {
    Hash,
    Size,
    Format,
    IncorrectSize,
    Dimensions,
    Frames,
    Duration,
    Pixels,
    Preview,
    Undecodable,
}

impl PictureProblem {
    /// The problem's name on the wire.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Size => "size",
            Self::Hash => "hash",
            Self::Format => "format",
            Self::IncorrectSize => "incorrect_size",
            Self::Dimensions => "dimensions",
            Self::Frames => "frames",
            Self::Duration => "duration",
            Self::Pixels => "pixels",
            Self::Preview => "preview",
            Self::Undecodable => "undecodable",
        }
    }
}

/// What a JPEG XL codestream header says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JxlInfo {
    /// The width, in pixels.
    pub width: u64,
    /// The height, in pixels.
    pub height: u64,
    /// Whether it carries a preview frame.
    pub preview: bool,
    /// Whether it is animated.
    pub animated: bool,
}

/// Most header bytes read.
pub const MAX_HEADER_BYTES: usize = 64;
const RATIO_NUMERATOR: [u64; 8] = [0, 1, 12, 4, 3, 16, 5, 2];
const RATIO_DENOMINATOR: [u64; 8] = [0, 1, 10, 3, 2, 9, 4, 1];

struct BitReader<'a> {
    data: &'a [u8],
    end: usize,
    position: usize,
}

impl BitReader<'_> {
    fn bits(&mut self, count: u32) -> Option<u64> {
        let mut value = 0u64;
        for i in 0..count {
            let index = self.position >> 3;
            if index >= self.end {
                return None;
            }
            value |= (((self.data[index] >> (self.position & 7)) & 1) as u64) << i;
            self.position += 1;
        }
        Some(value)
    }

    fn bool(&mut self) -> Option<bool> {
        Some(self.bits(1)? == 1)
    }

    fn dimension(&mut self) -> Option<u64> {
        let bits = [9, 13, 18, 30][self.bits(2)? as usize];
        Some(1 + self.bits(bits)?)
    }

    fn size(&mut self) -> Option<(u64, u64)> {
        let div8 = self.bool()?;
        let height = if div8 {
            8 * (1 + self.bits(5)?)
        } else {
            self.dimension()?
        };
        let ratio = self.bits(3)? as usize;
        let width = if ratio == 0 {
            if div8 {
                8 * (1 + self.bits(5)?)
            } else {
                self.dimension()?
            }
        } else {
            height * RATIO_NUMERATOR[ratio] / RATIO_DENOMINATOR[ratio]
        };
        Some((width, height))
    }
}

/// Parses a bare JPEG XL codestream header (`FF 0A`).
#[must_use]
pub fn parse_jxl_header(data: &[u8]) -> Option<JxlInfo> {
    if data.len() < 3 || data[0] != 0xFF || data[1] != 0x0A {
        return None;
    }
    let mut r = BitReader {
        data,
        end: data.len().min(MAX_HEADER_BYTES),
        position: 16,
    };
    let (width, height) = r.size()?;
    let plain = JxlInfo {
        width,
        height,
        preview: false,
        animated: false,
    };
    // all_default, then extra fields
    if r.bool()? || !r.bool()? {
        return Some(plain);
    }
    r.bits(3)?; // orientation - 1
    if r.bool()? {
        r.size()?; // intrinsic size
    }
    if r.bool()? {
        // the preview header is not parsed: a picture with a preview is refused whatever follows
        return Some(JxlInfo {
            preview: true,
            ..plain
        });
    }
    Some(JxlInfo {
        animated: r.bool()?,
        ..plain
    })
}

/// Checks a board's or chat's picture: a private space's has a key, a public one's has none. Returns the refusal
/// message.
#[must_use]
pub fn check_space_picture(picture: Option<&Picture>, private_space: bool) -> Option<String> {
    let picture = picture?;
    (!picture.is_well_formed() || picture.key.is_some() != private_space)
        .then(|| "The picture is malformed".to_owned())
}

/// Checks a picture's bytes.
#[must_use]
pub fn check_image(plaintext: &[u8], max_dimension: i64) -> Option<PictureProblem> {
    let Some(header) = parse_jxl_header(plaintext) else {
        return Some(PictureProblem::Format);
    };
    if header.width != header.height {
        return Some(PictureProblem::IncorrectSize);
    }
    if (header.width as i64) < constant::PICTURE_MIN_DIMENSION
        || header.width as i64 > max_dimension
    {
        return Some(PictureProblem::Dimensions);
    }
    header.preview.then_some(PictureProblem::Preview)
}

/// Checks a picture's bytes against the limits of every server.
#[must_use]
pub fn check_picture(plaintext: &[u8]) -> Option<PictureProblem> {
    check_image(plaintext, constant::MAX_PICTURE_DIMENSION)
}

/// Whether a picture may be an alias's, which is small and never sealed.
#[must_use]
pub fn is_alias_picture(picture: &Picture) -> bool {
    picture.is_well_formed()
        && picture.key.is_none()
        && picture.size <= constant::MAX_ALIAS_PICTURE_SIZE
}

/// Checks the bytes of an alias's picture, which is a still.
#[must_use]
pub fn check_alias_image(image: &[u8]) -> Option<PictureProblem> {
    if image.len() < 3 || image.len() as i64 > constant::MAX_ALIAS_PICTURE_SIZE {
        return Some(PictureProblem::Size);
    }
    check_image(image, constant::MAX_ALIAS_PICTURE_DIMENSION).or_else(|| {
        parse_jxl_header(image)
            .is_some_and(|h| h.animated)
            .then_some(PictureProblem::Frames)
    })
}

/// Checks a decoded animation's frames against limits.
#[must_use]
pub fn check_animation(
    frames: i64,
    duration: i64,
    width: i64,
    height: i64,
    max_frames: i64,
    max_duration: i64,
    max_pixels: i64,
) -> Option<PictureProblem> {
    if frames < 1 || duration < 0 || width < 1 || height < 1 {
        return Some(PictureProblem::Undecodable);
    }
    if frames > 1 && frames > max_frames {
        return Some(PictureProblem::Frames);
    }
    if duration > max_duration {
        return Some(PictureProblem::Duration);
    }
    (frames > max_pixels / (width * height)).then_some(PictureProblem::Pixels)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(fields: &[(u32, u32)]) -> Vec<u8> {
        let (mut bits, mut at) = (0u64, 0);
        for (value, count) in fields {
            bits |= u64::from(*value) << at;
            at += count;
        }
        [&[0xFF, 0x0A], &bits.to_le_bytes()[..]].concat()
    }

    #[test]
    fn alias_pictures_are_small_stills() {
        // div8, height, ratio 1 (square), then all_default or: extra fields, orientation, no intrinsic size, no preview
        let still = |eighths: u32| header(&[(1, 1), (eighths - 1, 5), (1, 3), (1, 1)]);
        let extra = |animated| {
            let fields = [(0, 1), (1, 1), (0, 3), (0, 1), (0, 1), (animated, 1)];
            header(&[&[(1, 1), (7, 5), (1, 3)], &fields[..]].concat())
        };
        assert_eq!(check_alias_image(&still(32)), None);
        assert_eq!(check_alias_image(&extra(0)), None);
        assert_eq!(check_alias_image(&extra(1)), Some(PictureProblem::Frames));
        // 512 pixels: not div8, 9 bits hold height - 1
        let wide = header(&[(0, 1), (0, 2), (511, 9), (1, 3), (1, 1)]);
        assert_eq!(check_image(&wide, 1024), None);
        assert_eq!(check_alias_image(&wide), Some(PictureProblem::Dimensions));
        let mut large = still(32);
        large.resize(32 * 1024 + 1, 0);
        assert_eq!(check_alias_image(&large), Some(PictureProblem::Size));
    }

    #[test]
    fn reads_a_small_square_header() {
        // div8, height 8*(1+7)=64, ratio 1 (square), all_default
        let mut bits: u32 = 0;
        let mut at = 0;
        for (value, count) in [(1u32, 1u32), (7, 5), (1, 3), (1, 1)] {
            bits |= value << at;
            at += count;
        }
        let data = [0xFF, 0x0A, bits as u8, (bits >> 8) as u8];
        let info = parse_jxl_header(&data).unwrap();
        assert_eq!((info.width, info.height, info.preview), (64, 64, false));
        assert_eq!(check_image(&data, 1024), None);
        assert_eq!(
            check_image(b"not a picture", 1024),
            Some(PictureProblem::Format)
        );
    }
}
