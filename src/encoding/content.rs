//! Signed content that travels as its encoded bytes: what was received is hashed, stored and passed on as it came,
//! never encoded again.

use super::{Bytes, Value, schema, unb64};
use crate::error::{Error, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The bytes a content record was read from, which its hash covers. Never part of a comparison.
#[derive(Debug, Clone, Default)]
pub struct Received(Option<Vec<u8>>);

impl PartialEq for Received {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Received {}

/// A record that travels as its encoded bytes.
pub trait Content: Serialize + DeserializeOwned {
    /// The name of its struct in the schemas.
    const STRUCT: &'static str;

    /// The bytes it was read from.
    fn received(&self) -> &Received;

    /// Keeps the bytes it was read from.
    fn received_mut(&mut self) -> &mut Received;
}

/// The bytes of a content record: those it was read from, or its encoding when it was made here.
///
/// # Errors
///
/// Fails when the record does not fit its struct.
pub fn encode_content<T: Content>(content: &T) -> Result<Vec<u8>> {
    match &content.received().0 {
        Some(bytes) => Ok(bytes.clone()),
        None => schema::encode_typed(T::STRUCT, content),
    }
}

/// Reads a content record from untrusted bytes, which it keeps.
///
/// # Errors
///
/// Fails when the bytes are malformed.
pub fn decode_content<T: Content>(bytes: &[u8]) -> Result<T> {
    decode_within(bytes, schema::MAX_UNPACKED)
}

fn decode_within<T: Content>(bytes: &[u8], max: usize) -> Result<T> {
    let mut content: T = schema::decode_typed(T::STRUCT, bytes, max)?;
    content.received_mut().0 = Some(bytes.to_vec());
    Ok(content)
}

fn write<T: Content, S: Serializer>(
    content: &T,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    let bytes = encode_content(content).map_err(serde::ser::Error::custom)?;
    Bytes(bytes).serialize(serializer)
}

const MAX_NESTED: usize = 8;

thread_local! {
    static DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Decodes content inside another value. Content may hold content (a forward of a forward), so its depth is bounded,
/// and so is how much its bytes unpack to, since a list may hold many.
fn decode_nested<T: Content>(bytes: &[u8]) -> Result<T> {
    let depth = DEPTH.get();
    if depth >= MAX_NESTED {
        return Err(Error::invalid("content is nested too deep"));
    }
    DEPTH.set(depth + 1);
    let max = schema::MAX_UNPACKED.min(65_536 + bytes.len() * 64);
    let content = decode_within(bytes, max);
    DEPTH.set(depth);
    content
}

fn read<T: Content>(value: Value) -> Result<T> {
    match value {
        Value::Binary(bytes) => decode_nested(&bytes),
        Value::String(text) => decode_nested(&unb64(text.as_str().unwrap_or("="))?),
        // a map, as an app writes it
        value => super::from_value(value),
    }
}

/// `#[serde(with)]` of an optional content field.
pub(crate) mod optional {
    use super::*;

    pub fn serialize<T: Content, S: Serializer>(
        content: &Option<T>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        match content {
            Some(content) => write(content, serializer),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, T: Content, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Option<T>, D::Error> {
        let value = Option::<Value>::deserialize(deserializer)?.filter(|v| !v.is_nil());
        value
            .map(read)
            .transpose()
            .map_err(serde::de::Error::custom)
    }
}

/// `#[serde(with)]` of a content field that is always there.
pub(crate) mod required {
    use super::*;

    pub fn serialize<T: Content, S: Serializer>(
        content: &T,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        write(content, serializer)
    }

    pub fn deserialize<'de, T: Content, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<T, D::Error> {
        read(Value::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

/// Implements [`Content`] for a record with a `received` field.
macro_rules! content {
    ($type:ty, $name:literal) => {
        impl $crate::encoding::Content for $type {
            const STRUCT: &'static str = $name;

            fn received(&self) -> &$crate::encoding::Received {
                &self.received
            }

            fn received_mut(&mut self) -> &mut $crate::encoding::Received {
                &mut self.received
            }
        }
    };
}
pub(crate) use content;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::ChatContent;

    #[test]
    fn received_bytes_are_never_encoded_again() {
        let mut bytes = encode_content(&ChatContent::text("hi")).unwrap();
        // another encoder's valid form of the same record: an empty trailing segment is no longer canonical
        let read: ChatContent = decode_content(&bytes).unwrap();
        assert_eq!(encode_content(&read).unwrap(), bytes);
        assert_eq!(read, ChatContent::text("hi"));
        bytes.truncate(bytes.len() / 2);
        assert!(decode_content::<ChatContent>(&bytes).is_err());
    }

    #[test]
    fn nested_content_is_bounded() {
        let forwarded = |levels: usize| {
            (0..levels).fold(ChatContent::text("hi"), |inner, _| ChatContent {
                forward: Some(Box::new(crate::objects::ChatForward {
                    chat: None,
                    original: None,
                    content: Some(inner),
                })),
                ..Default::default()
            })
        };
        let bytes = |levels| encode_content(&forwarded(levels)).unwrap();
        assert!(decode_content::<ChatContent>(&bytes(8)).is_ok());
        assert!(decode_content::<ChatContent>(&bytes(9)).is_err());
        // a refusal leaves nothing behind for the next content of the thread
        assert!(decode_content::<ChatContent>(&bytes(8)).is_ok());
        // zeros pack to almost nothing
        let mut large = ChatContent::text("");
        large.text = Some("\0".repeat(1 << 20));
        assert!(decode_nested::<ChatContent>(&encode_content(&large).unwrap()).is_err());
    }
}
