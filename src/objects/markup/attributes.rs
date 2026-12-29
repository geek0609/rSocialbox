//! Which attributes an element may and must have.

use super::parse::{COLORED, is_space, is_text_char, reference, styles};
use super::text::PROGRESS_MAX;
use super::{
    MAX_ACTION, MAX_ALT, MAX_DATA, MAX_DATA_NAME, MAX_DATA_VALUE, MAX_DECIMALS, MAX_LANG,
    MAX_PROGRESS, MAX_SPAN, MAX_START, MAX_TIME, MAX_URL, MAX_ZOOM,
};
use crate::objects::boards::utf16_len;
use crate::objects::{AccentColor, Hotlink, MediaType, PeerAddress, Shareable, ShareableType};

/// The largest image side.
const MAX_DIMENSION: u64 = 65_535;

/// Reads a tag's attributes from `at` into `out` (the first of a repeated one counts): the index after the tag and
/// whether it was written `<x/>`. `None` when the text ends inside the tag.
pub(super) fn read_attributes(
    chars: &[char],
    at: usize,
    out: &mut Vec<(String, String)>,
) -> Option<(usize, bool)> {
    let n = chars.len();
    let mut j = at;
    while j < n {
        let c = chars[j];
        if c == '>' {
            return Some((j + 1, false));
        }
        if c == '/' && chars.get(j + 1) == Some(&'>') {
            return Some((j + 2, true));
        }
        if is_space(c) || c == '/' {
            j += 1;
            continue;
        }
        let start = j;
        while j < n && !is_space(chars[j]) && !matches!(chars[j], '=' | '>' | '/') {
            j += 1;
        }
        let name = chars[start..j].iter().collect::<String>().to_lowercase();
        while j < n && is_space(chars[j]) {
            j += 1;
        }
        let mut value = String::new();
        if chars.get(j) == Some(&'=') {
            j += 1;
            while j < n && is_space(chars[j]) {
                j += 1;
            }
            let quote = chars.get(j).copied().filter(|&q| q == '"' || q == '\'');
            if quote.is_some() {
                j += 1;
            }
            loop {
                let v = *chars.get(j)?;
                if quote.map_or(is_space(v) || v == '>', |q| v == q) {
                    j += usize::from(quote.is_some());
                    break;
                }
                if v == '&' {
                    j = reference(chars, j, &mut value);
                    continue;
                }
                if is_text_char(v) && !matches!(v, '\n' | '\r' | '\t') {
                    value.push(v);
                }
                j += 1;
            }
        }
        if !out.iter().any(|(key, _)| *key == name) {
            out.push((name, value));
        }
    }
    None
}

pub(super) fn has_required(name: &str, attributes: &[(String, String)]) -> bool {
    let get = |key: &str| {
        attributes
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    };
    match name {
        "a" => get("href").is_some(),
        "img" => get("src").is_some(),
        "button" => get("action").is_some(),
        "time" => get("value").is_some(),
        "location" => get("lat").is_some() && get("lon").is_some(),
        "progress" => get("value").is_some_and(|value| {
            // both are whole numbers once kept
            value.parse::<u64>().ok() <= get("max").unwrap_or(PROGRESS_MAX).parse::<u64>().ok()
        }),
        _ => true,
    }
}

/// The attributes an element keeps: the ones it has with a good value, and at most [`MAX_DATA`] `data-` ones.
pub(super) fn valid_attributes(
    name: &str,
    attributes: Vec<(String, String)>,
    items: &[Shareable],
    check_items: bool,
) -> Vec<(String, String)> {
    let mut data = 0;
    attributes
        .into_iter()
        .filter(|(key, value)| {
            if let Some(suffix) = key.strip_prefix("data-") {
                let valid = data < MAX_DATA
                    && !suffix.is_empty()
                    && suffix.len() <= MAX_DATA_NAME
                    && utf16_len(value) <= MAX_DATA_VALUE
                    && key
                        .bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-');
                data += usize::from(valid);
                return valid;
            }
            match key.as_str() {
                "href" => name == "a" && (is_web_url(value) || hotlink(value).is_some()),
                "bot" => name == "command" && is_bot(value),
                "src" => name == "img" && is_image(value, items, check_items),
                "alt" => name == "img" && utf16_len(value) <= MAX_ALT,
                "width" | "height" => name == "img" && is_number(value, 1, MAX_DIMENSION),
                "colspan" | "rowspan" => {
                    (name == "td" || name == "th") && is_number(value, 1, MAX_SPAN.into())
                }
                "start" => name == "ol" && is_number(value, 0, MAX_START.into()),
                "lang" => {
                    name == "pre"
                        && (1..=MAX_LANG).contains(&value.len())
                        && value
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || b"+#._-".contains(&c))
                }
                "action" => name == "button" && crate::objects::validate::text(value, MAX_ACTION),
                "color" => COLORED.contains(&name) && AccentColor::from_name(value).is_some(),
                "style" => styles(name).contains(&value.as_str()),
                "value" => {
                    (name == "time" && is_number(value, 0, MAX_TIME))
                        || (name == "progress" && is_number(value, 0, MAX_PROGRESS))
                }
                "max" => name == "progress" && is_number(value, 1, MAX_PROGRESS),
                "lat" => name == "location" && is_coordinate(value, 90),
                "lon" => name == "location" && is_coordinate(value, 180),
                "zoom" => name == "location" && is_number(value, 1, MAX_ZOOM),
                "label" => name == "location" && crate::objects::validate::text(value, MAX_ALT),
                "open" => name == "details" && (value.is_empty() || value == "open"),
                _ => false,
            }
        })
        .collect()
}

/// Whether a value is a web URL a link may open: `http` or `https`, a host without user information, and no
/// whitespace, control, format or quoting characters that could disguise where it goes.
pub(super) fn is_web_url(value: &str) -> bool {
    let Some(rest) = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
    else {
        return false;
    };
    if utf16_len(value) > MAX_URL
        || value.chars().any(|c| {
            c <= ' '
                || c.is_control()
                || c.is_whitespace()
                || is_format(c)
                || "<>\"'`\\".contains(c)
        })
    {
        return false;
    }
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    !authority.is_empty() && !authority.contains('@')
}

/// Whether a character is of the Unicode format category (Cf), the invisible controls that reorder or hide text.
fn is_format(c: char) -> bool {
    matches!(c as u32,
        0x00AD | 0x0600..=0x0605 | 0x061C | 0x06DD | 0x070F | 0x0890..=0x0891 | 0x08E2 | 0x180E | 0x200B..=0x200F | 0x202A..=0x202E
        | 0x2060..=0x2064 | 0x2066..=0x206F | 0xFEFF | 0xFFF9..=0xFFFB | 0x110BD | 0x110CD | 0x13430..=0x1343F | 0x1BCA0..=0x1BCA3
        | 0x1D173..=0x1D17A | 0xE0001 | 0xE0020..=0xE007F)
}

/// The hotlink a value is, exactly and without surrounding space.
pub(super) fn hotlink(value: &str) -> Option<Hotlink> {
    (value == value.trim())
        .then(|| Hotlink::parse(value).ok())
        .flatten()
}

pub(super) fn is_bot(value: &str) -> bool {
    PeerAddress::parse(value).is_ok_and(|address| address.is_bot())
}

/// Whether a value is a file hotlink, and when checked, of an image the items share.
fn is_image(value: &str, items: &[Shareable], check_items: bool) -> bool {
    let Some(link) = hotlink(value).filter(|link| link.file_uuid().is_some()) else {
        return false;
    };
    !check_items
        || items.iter().any(|item| {
            item.kind == ShareableType::File
                && item
                    .media
                    .as_ref()
                    .is_some_and(|media| media.kind == MediaType::Image)
                && item
                    .file
                    .as_ref()
                    .is_some_and(|file| file.hotlink().is_ok_and(|h| h == link))
        })
}

/// Whether a value is a whole number from `min` to `max`, digits only: at most 18 for a time and 10 for the rest.
pub(super) fn is_number(value: &str, min: u64, max: u64) -> bool {
    !value.is_empty()
        && value.len() <= if max == MAX_TIME { 18 } else { 10 }
        && value.bytes().all(|c| c.is_ascii_digit())
        && value.parse::<u64>().is_ok_and(|n| (min..=max).contains(&n))
}

/// Whether a value is degrees as a plain decimal (`-?[0-9]{1,3}(\.[0-9]{1,7})?`) within `limit` either way.
fn is_coordinate(value: &str, limit: u64) -> bool {
    let unsigned = value.strip_prefix('-').unwrap_or(value);
    let (whole, fraction) = unsigned
        .split_once('.')
        .map_or((unsigned, None), |(w, f)| (w, Some(f)));
    let digits =
        |s: &str, max: usize| (1..=max).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_digit());
    if !digits(whole, 3) || !fraction.is_none_or(|f| digits(f, MAX_DECIMALS)) {
        return false;
    }
    let whole: u64 = whole.parse().unwrap_or(u64::MAX);
    whole < limit || (whole == limit && fraction.is_none_or(|f| f.bytes().all(|c| c == b'0')))
}

/// Whether a value is a bot's address: `[a-z0-9._-]+@[a-z0-9-]+(\.[a-z0-9-]+)+`.
pub(super) fn is_bot_form(value: &str) -> bool {
    let Some((user, domain)) = value.split_once('@') else {
        return false;
    };
    let labels: Vec<&str> = domain.split('.').collect();
    !user.is_empty()
        && user
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c))
        && labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}
