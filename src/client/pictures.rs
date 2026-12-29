//! Display pictures: setting the account's, and downloading and checking anyone's (kept in a small cache).

use crate::client::spaces::PrivateSpaces;
use crate::encoding::{Bytes, Value};
use crate::error::{Error, Result, StandardError};
use crate::locks::Lock;
use crate::objects::{Alias, Peer, PeerAddress, Picture, ServerInfo, SpaceAddress, SpaceType};
use crate::protocol::{constant, method};
use crate::verify::pictures::{
    PictureProblem, check_alias_image, check_image, check_picture, is_alias_picture,
};
use crate::{SocialboxClient, params};
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::Mutex;

const CACHE_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Default)]
pub(crate) struct PicturesState {
    /// Images by hash, the order they were used in, and their size.
    #[allow(clippy::type_complexity)]
    cache: Mutex<(HashMap<Vec<u8>, Vec<u8>>, VecDeque<Vec<u8>>, usize)>,
}

pub(crate) fn refusal(problem: PictureProblem) -> Error {
    let data = Value::Map(vec![("reason".into(), problem.name().into())]);
    match Error::protocol(
        StandardError::PictureInvalid,
        format!("not a valid display picture ({})", problem.name()),
    ) {
        Error::Protocol {
            error,
            code,
            message,
            authenticated,
            ..
        } => Error::Protocol {
            error,
            code,
            message,
            data: Some(data),
            authenticated,
        },
        other => other,
    }
}

/// The smallest side of a picture (`picture_min_dimension`).
const MIN_SIDE: u32 = 64;
/// The side a picture is made at when the server allows it: plenty for an avatar, and small enough that a lossless
/// encoding fits the default `max_picture_size`.
const PREFERRED_SIDE: u32 = 512;

/// Encodes an image losslessly as a bare JPEG XL codestream, without alpha when every pixel is opaque.
fn encode_jxl(image: &image::DynamicImage) -> Result<Vec<u8>> {
    use zune_core::{bit_depth::BitDepth, colorspace::ColorSpace, options::EncoderOptions};
    let rgba = image.to_rgba8();
    let (width, height) = (rgba.width() as usize, rgba.height() as usize);
    let (pixels, colorspace) = if rgba.pixels().all(|p| p[3] == u8::MAX) {
        (
            image::DynamicImage::ImageRgba8(rgba).to_rgb8().into_raw(),
            ColorSpace::RGB,
        )
    } else {
        (rgba.into_raw(), ColorSpace::RGBA)
    };
    let mut out = Vec::new();
    zune_jpegxl::JxlSimpleEncoder::new(
        &pixels,
        EncoderOptions::new(width, height, colorspace, BitDepth::Eight),
    )
    .encode(&mut out)
    .map_err(|e| Error::invalid(format!("can't encode the picture: {e:?}")))?;
    Ok(out)
}

/// [`Pictures::prepare`] for a server's largest side and size.
///
/// # Limitations
///
/// An animated GIF or WebP keeps only its first frame.
fn prepare_within(image: &[u8], max_dimension: i64, max_size: i64) -> Result<Vec<u8>> {
    jxl_image_rs_integration::register_image_decoding_hook();
    let decoded = image::load_from_memory(image)
        .map_err(|e| Error::invalid(format!("can't read the picture: {e}")))?;
    let side = decoded.width().min(decoded.height());
    let square = decoded.crop_imm(
        (decoded.width() - side) / 2,
        (decoded.height() - side) / 2,
        side,
        side,
    );
    let largest = max_dimension.clamp(MIN_SIDE as i64, PREFERRED_SIDE as i64) as u32;
    let mut target = side.clamp(MIN_SIDE, largest);
    loop {
        let encoded = encode_jxl(&square.resize_exact(
            target,
            target,
            image::imageops::FilterType::Lanczos3,
        ))?;
        if encoded.len() as i64 <= max_size {
            return match check_image(&encoded, max_dimension) {
                None => Ok(encoded),
                Some(problem) => Err(refusal(problem)),
            };
        }
        if target == MIN_SIDE {
            return Err(refusal(PictureProblem::Size));
        }
        target = (target * 3 / 4).max(MIN_SIDE);
    }
}

/// The pictures methods of a client.
#[derive(Debug, Clone, Copy)]
pub struct Pictures<'a> {
    pub(crate) client: &'a SocialboxClient,
}

impl Pictures<'_> {
    /// Sets the account's picture from any common image, prepared with [`Pictures::prepare`].
    ///
    /// # Errors
    ///
    /// Fails when the image cannot be read or prepared, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn set(&self, image: &Path) -> Result<Picture> {
        self.client
            .set_picture(&Self::prepare(&tokio::fs::read(image).await?)?)
            .await
    }

    /// Removes the account's picture.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn delete(&self) -> Result<bool> {
        self.client.delete_picture().await
    }

    /// A peer's picture.
    ///
    /// # Errors
    ///
    /// Fails when the peer's picture cannot be fetched or does not check.
    pub async fn of_peer(&self, peer: &Peer) -> Result<Option<Vec<u8>>> {
        match &peer.picture {
            Some(p) => self.download(p, peer.address.domain()).await.map(Some),
            None => Ok(None),
        }
    }

    /// A server's picture.
    ///
    /// # Errors
    ///
    /// Fails when the server's picture cannot be fetched or does not check.
    pub async fn of_server(&self, server: &ServerInfo) -> Result<Option<Vec<u8>>> {
        match &server.picture {
            Some(p) => self.download(p, &server.domain).await.map(Some),
            None => Ok(None),
        }
    }

    /// The picture of a board or group chat, as its settings name it. A private space's is fetched over the space's
    /// anonymous connection.
    ///
    /// # Errors
    ///
    /// Fails when the picture cannot be fetched, opened or checked.
    pub async fn of_space(&self, space: &SpaceAddress, picture: &Picture) -> Result<Vec<u8>> {
        if !space.is_private() {
            return self.download(picture, space.domain()).await;
        }
        if let Some(hit) = self.cached(picture)? {
            return Ok(hit);
        }
        let host = match space.kind() {
            SpaceType::Board => {
                self.client
                    .boards()
                    .private_session(space)
                    .await?
                    .client()
                    .await?
            }
            SpaceType::Chat => {
                self.client
                    .chats()
                    .private_session(space)
                    .await?
                    .client()
                    .await?
            }
        };
        self.fetch(picture, &host).await
    }

    /// The picture of an alias, `None` when it shows none or the server no longer has it. It comes from the server of the
    /// bot that wrote the content and from nowhere else, over an anonymous session, because a picture made for one reader
    /// would tell who read what and when. For the same reason, show those of mail only when the bot is a contact or the
    /// user asks.
    ///
    /// `author` is the verified author of the content, never an address the alias names.
    ///
    /// # Errors
    ///
    /// Fails when the picture cannot be fetched or breaks a rule.
    pub async fn of_alias(&self, alias: &Alias, author: &PeerAddress) -> Result<Option<Vec<u8>>> {
        let Some(picture) = alias.picture.as_ref().filter(|_| Alias::may_use(author)) else {
            return Ok(None);
        };
        if !is_alias_picture(picture) {
            return Err(refusal(PictureProblem::Size));
        }
        let image = match self.cached(picture)? {
            Some(hit) => hit,
            None => {
                let host = self.client.anonymous_of(author.domain()).await?;
                match self.fetch(picture, &host).await {
                    Err(e) if e.is(StandardError::NotFound) => return Ok(None),
                    fetched => fetched?,
                }
            }
        };
        match check_alias_image(&image) {
            Some(problem) => Err(refusal(problem)),
            None => Ok(Some(image)),
        }
    }

    /// Fetches a picture from its subject's domain and checks it.
    ///
    /// # Errors
    ///
    /// Fails when the picture cannot be fetched, is not what its subject names, or is not a valid picture.
    pub async fn download(&self, picture: &Picture, domain: &str) -> Result<Vec<u8>> {
        if let Some(hit) = self.cached(picture)? {
            return Ok(hit);
        }
        self.fetch(picture, &self.client.for_domain(domain).await?)
            .await
    }

    /// An image kept by its hash, which names it for good.
    fn cached(&self, picture: &Picture) -> Result<Option<Vec<u8>>> {
        if !picture.is_well_formed() {
            return Err(refusal(PictureProblem::Hash));
        }
        let mut cache = self.client.inner.pictures.cache.locked();
        let hit = cache.0.get(&picture.hash.0).cloned();
        if hit.is_some() {
            cache.1.retain(|k| *k != picture.hash.0);
            cache.1.push_back(picture.hash.0.clone());
        }
        Ok(hit)
    }

    async fn fetch(&self, picture: &Picture, host: &SocialboxClient) -> Result<Vec<u8>> {
        let served: Bytes = host
            .call(
                method::PICTURES_GET,
                params! {"picture_uuid" => picture.picture_uuid},
            )
            .await?;
        let image = if picture.key.is_some() {
            picture
                .open(&served)
                .map_err(|_| refusal(PictureProblem::Hash))?
        } else {
            served.0
        };
        if !picture.matches(&image) {
            return Err(refusal(PictureProblem::Hash));
        }
        if let Some(problem) = check_picture(&image) {
            return Err(refusal(problem));
        }
        let mut cache = self.client.inner.pictures.cache.locked();
        let (map, order, size) = &mut *cache;
        if map.insert(picture.hash.0.clone(), image.clone()).is_none() {
            *size += image.len();
            order.push_back(picture.hash.0.clone());
        }
        while *size > CACHE_BYTES {
            let Some(oldest) = order.pop_front() else {
                break;
            };
            *size -= map.remove(&oldest).map_or(0, |v| v.len());
        }
        Ok(image)
    }

    /// Turns a PNG, JPEG, GIF, WebP, BMP or JPEG XL image into a picture a server takes: a centred square crop, scaled
    /// to fit the server's limits, as a bare JPEG XL codestream. A picture that already meets them is returned as it
    /// is.
    ///
    /// # Errors
    ///
    /// Fails when the image cannot be decoded, or does not fit within the limits at any size.
    pub fn prepare(image: &[u8]) -> Result<Vec<u8>> {
        if Self::require_valid(image).is_ok() {
            return Ok(image.to_vec());
        }
        prepare_within(
            image,
            constant::MAX_PICTURE_DIMENSION,
            constant::MAX_PICTURE_SIZE,
        )
    }

    /// [`Self::prepare`] within the tighter bounds of an alias's picture.
    ///
    /// # Errors
    ///
    /// Fails when the image cannot be decoded, or does not fit within the limits at any size.
    pub fn prepare_alias(image: &[u8]) -> Result<Vec<u8>> {
        if check_alias_image(image).is_none() {
            return Ok(image.to_vec());
        }
        prepare_within(
            image,
            constant::MAX_ALIAS_PICTURE_DIMENSION,
            constant::MAX_ALIAS_PICTURE_SIZE,
        )
    }

    /// Lets the `image` crate read JPEG XL from here on, for an app that decodes pictures with it.
    pub fn register_jxl_decoder() {
        jxl_image_rs_integration::register_image_decoding_hook();
    }

    /// A picture (or any JPEG XL image) as PNG, for toolkits that can't draw JPEG XL; decoded with jxl-rs.
    ///
    /// # Errors
    ///
    /// Fails when the bytes are not a picture that decodes.
    pub fn to_png(picture: &[u8]) -> Result<Vec<u8>> {
        jxl_image_rs_integration::register_image_decoding_hook();
        let image = image::load_from_memory(picture)
            .map_err(|e| Error::invalid(format!("can't read the picture: {e}")))?;
        let mut out = std::io::Cursor::new(Vec::new());
        image
            .write_to(&mut out, image::ImageFormat::Png)
            .map_err(|e| Error::invalid(e.to_string()))?;
        Ok(out.into_inner())
    }

    /// Fails unless the bytes make a valid picture.
    ///
    /// # Errors
    ///
    /// Fails when the bytes are not a valid picture: not JPEG XL, too large, or of disallowed dimensions or features.
    pub fn require_valid(image: &[u8]) -> Result<()> {
        if image.len() as i64 > constant::MAX_PICTURE_SIZE {
            return Err(refusal(PictureProblem::Size));
        }
        check_picture(image).map_or(Ok(()), |p| Err(refusal(p)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png(width: u32, height: u32) -> Vec<u8> {
        // noise, so the lossless encoding can't shrink it to nothing
        let image = image::RgbImage::from_fn(width, height, |x, y| {
            image::Rgb([(x * 7 + y * 13) as u8, (x ^ y) as u8, (x * y) as u8])
        });
        let mut out = std::io::Cursor::new(Vec::new());
        image.write_to(&mut out, image::ImageFormat::Png).unwrap();
        out.into_inner()
    }

    fn decoded(jxl: &[u8]) -> (u32, u32) {
        jxl_image_rs_integration::register_image_decoding_hook();
        let image = image::load_from_memory(jxl).expect("jxl-rs decodes what was encoded");
        (image.width(), image.height())
    }

    #[test]
    fn a_wide_png_becomes_a_square_codestream() {
        let picture = prepare_within(&png(300, 200), 1024, 256 * 1024).unwrap();
        assert_eq!(&picture[..2], &[0xFF, 0x0A]);
        assert_eq!(check_image(&picture, 1024), None);
        assert_eq!(decoded(&picture), (200, 200));
        assert_eq!(&Pictures::to_png(&picture).unwrap()[1..4], b"PNG");
    }

    #[test]
    fn a_large_picture_is_scaled_until_it_fits() {
        let picture = prepare_within(&png(2000, 1500), 1024, 64 * 1024).unwrap();
        let (width, height) = decoded(&picture);
        assert_eq!(width, height);
        assert!((MIN_SIDE..=PREFERRED_SIDE).contains(&width));
        assert!(picture.len() <= 64 * 1024);
    }

    #[test]
    fn an_alias_picture_is_made_small_enough() {
        let picture = Pictures::prepare_alias(&png(600, 400)).unwrap();
        assert_eq!(check_alias_image(&picture), None);
        assert_eq!(Pictures::prepare_alias(&picture).unwrap(), picture);
    }

    #[test]
    fn a_tiny_picture_is_scaled_up_and_garbage_is_refused() {
        assert_eq!(
            decoded(&prepare_within(&png(10, 30), 1024, 256 * 1024).unwrap()),
            (MIN_SIDE, MIN_SIDE)
        );
        assert!(prepare_within(b"not a picture", 1024, 256 * 1024).is_err());
    }
}
