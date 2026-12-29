//! Wire encodings: the length-prefixed signed-bytes layout, base64url, and the JSON / `MessagePack` value model.
//!
//! Every typed value goes through [`Value`] (a `MessagePack` value): `T -> Value -> bytes` and back. Binary values are
//! [`Bytes`], which become `MessagePack` `bin` and, in JSON, unpadded base64url strings.

pub(crate) mod content;
mod lp;
pub mod schema;

pub use content::{Content, Received, decode_content, encode_content};
pub use lp::{LpReader, LpWriter};

use crate::error::{Error, Result};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rmp::Marker;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A decoded value of either encoding.
pub type Value = rmpv::Value;

/// Deepest nesting a decoded document may have.
pub const MAX_DEPTH: usize = 32;
/// Most values one decoded document may hold.
pub const MAX_ELEMENTS: usize = 262_144;

/// The body encoding of a transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    /// JSON, used over HTTP.
    Json,
    /// `MessagePack`, used over TCP and WebSocket.
    Msgpack,
}

/// Encodes bytes as canonical unpadded base64url.
#[must_use]
pub fn b64(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Decodes canonical unpadded base64url, refusing padding and non-canonical forms.
///
/// # Errors
///
/// Fails on padding, characters outside base64url, or trailing bits that are not zero.
pub fn unb64(text: &str) -> Result<Vec<u8>> {
    if text.contains('=') {
        return Err(Error::encoding("base64url data must not be padded"));
    }
    let data = URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|e| Error::encoding(format!("invalid base64url: {e}")))?;
    if URL_SAFE_NO_PAD.encode(&data) != text {
        return Err(Error::encoding("base64url data is not canonical"));
    }
    Ok(data)
}

/// Binary data: `MessagePack` `bin`, base64url in JSON.
#[derive(Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Bytes(pub Vec<u8>);

impl std::fmt::Debug for Bytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Bytes({})", b64(&self.0))
    }
}

impl std::ops::Deref for Bytes {
    type Target = Vec<u8>;
    fn deref(&self) -> &Vec<u8> {
        &self.0
    }
}

impl AsRef<[u8]> for Bytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for Bytes {
    fn from(value: Vec<u8>) -> Self {
        Bytes(value)
    }
}

impl From<&[u8]> for Bytes {
    fn from(value: &[u8]) -> Self {
        Bytes(value.to_vec())
    }
}

impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        // Always bytes: values reach JSON only through `encode`, which writes binary as base64url.
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = Bytes;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("binary data or a base64url string")
            }
            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> std::result::Result<Bytes, E> {
                Ok(Bytes(v.to_vec()))
            }
            fn visit_byte_buf<E: serde::de::Error>(
                self,
                v: Vec<u8>,
            ) -> std::result::Result<Bytes, E> {
                Ok(Bytes(v))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<Bytes, E> {
                unb64(v).map(Bytes).map_err(E::custom)
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

/// Converts a typed value to a [`Value`].
///
/// # Errors
///
/// Fails when the value does not serialize, such as a map with keys that are not strings.
pub fn to_value<T: Serialize + ?Sized>(value: &T) -> Result<Value> {
    // Through MessagePack bytes: structs as maps, and human-readable so UUIDs and keys stay text.
    let mut out = Vec::new();
    let mut serializer = rmp_serde::Serializer::new(&mut out)
        .with_struct_map()
        .with_human_readable();
    value
        .serialize(&mut serializer)
        .map_err(|e| Error::encoding(format!("failed to encode value: {e}")))?;
    rmpv::decode::read_value(&mut out.as_slice())
        .map_err(|e| Error::encoding(format!("failed to encode value: {e}")))
}

/// Converts a [`Value`] to a typed value.
///
/// # Errors
///
/// Fails when the value does not have the shape of `T`.
pub fn from_value<T: DeserializeOwned>(value: Value) -> Result<T> {
    let mut bytes = Vec::new();
    rmpv::encode::write_value(&mut bytes, &value).map_err(|e| Error::encoding(e.to_string()))?;
    let mut deserializer = rmp_serde::Deserializer::new(bytes.as_slice()).with_human_readable();
    T::deserialize(&mut deserializer)
        .map_err(|e| Error::encoding(format!("failed to decode value: {e}")))
}

/// Encodes a value.
///
/// # Errors
///
/// Fails when the value cannot be written in the encoding.
pub fn encode(encoding: Encoding, value: &Value) -> Result<Vec<u8>> {
    match encoding {
        Encoding::Msgpack => {
            let mut out = Vec::new();
            rmpv::encode::write_value(&mut out, value)
                .map_err(|e| Error::encoding(e.to_string()))?;
            Ok(out)
        }
        Encoding::Json => {
            serde_json::to_vec(&to_json(value)?).map_err(|e| Error::encoding(e.to_string()))
        }
    }
}

/// Encodes a typed value.
///
/// # Errors
///
/// Fails as [`to_value`] or [`encode`] does.
pub fn encode_typed<T: Serialize + ?Sized>(encoding: Encoding, value: &T) -> Result<Vec<u8>> {
    encode(encoding, &to_value(value)?)
}

/// Decodes and validates a document against the protocol's value model.
///
/// # Errors
///
/// Fails on malformed input, trailing bytes, or a document deeper or larger than the protocol's value model allows.
pub fn decode(encoding: Encoding, data: &[u8]) -> Result<Value> {
    let value = match encoding {
        Encoding::Msgpack => {
            count_msgpack(data)?;
            let mut cursor = data;
            let value = rmpv::decode::read_value_with_max_depth(&mut cursor, MAX_DEPTH + 1)
                .map_err(|e| Error::encoding(format!("malformed MessagePack: {e}")))?;
            if !cursor.is_empty() {
                return Err(Error::encoding(
                    "trailing bytes after the MessagePack value",
                ));
            }
            value
        }
        Encoding::Json => {
            let mut deserializer = serde_json::Deserializer::from_slice(data);
            let value = Value::deserialize(&mut deserializer)
                .map_err(|e| Error::encoding(format!("malformed JSON: {e}")))?;
            deserializer
                .end()
                .map_err(|e| Error::encoding(format!("trailing JSON: {e}")))?;
            value
        }
    };
    let mut count = 0;
    validate(&value, 0, &mut count)?;
    Ok(value)
}

/// Refuses a `MessagePack` document of far too many values before memory is taken for them: one byte on the wire can
/// become a value of many. [`validate`] counts exactly, as map keys count here too.
fn count_msgpack(mut data: &[u8]) -> Result<()> {
    let malformed = || Error::encoding("malformed MessagePack: it ends early");
    let (mut left, mut count) = (1u64, 0usize);
    while left > 0 {
        left -= 1;
        count += 1;
        if count > 2 * MAX_ELEMENTS {
            return Err(Error::encoding("too many values"));
        }
        let (&marker, rest) = data.split_first().ok_or_else(malformed)?;
        data = rest;
        // a length on the wire, big-endian
        let mut length = |bytes: usize| -> Result<u64> {
            let (length, rest) = data.split_at_checked(bytes).ok_or_else(malformed)?;
            data = rest;
            Ok(length.iter().fold(0, |n, b| n << 8 | u64::from(*b)))
        };
        let (skipped, within) = match Marker::from_u8(marker) {
            Marker::FixPos(_)
            | Marker::FixNeg(_)
            | Marker::Null
            | Marker::True
            | Marker::False
            | Marker::Reserved => (0, 0),
            Marker::U8 | Marker::I8 => (1, 0),
            Marker::U16 | Marker::I16 => (2, 0),
            Marker::U32 | Marker::I32 | Marker::F32 => (4, 0),
            Marker::U64 | Marker::I64 | Marker::F64 => (8, 0),
            Marker::FixStr(n) => (n.into(), 0),
            Marker::Str8 | Marker::Bin8 => (length(1)?, 0),
            Marker::Str16 | Marker::Bin16 => (length(2)?, 0),
            Marker::Str32 | Marker::Bin32 => (length(4)?, 0),
            Marker::FixArray(n) => (0, n.into()),
            Marker::Array16 => (0, length(2)?),
            Marker::Array32 => (0, length(4)?),
            Marker::FixMap(n) => (0, 2 * u64::from(n)),
            Marker::Map16 => (0, 2 * length(2)?),
            Marker::Map32 => (0, 2 * length(4)?),
            Marker::FixExt1
            | Marker::FixExt2
            | Marker::FixExt4
            | Marker::FixExt8
            | Marker::FixExt16
            | Marker::Ext8
            | Marker::Ext16
            | Marker::Ext32 => return Err(Error::encoding("extension types are not allowed")),
        };
        left += within;
        data = usize::try_from(skipped)
            .ok()
            .and_then(|skipped| data.get(skipped..))
            .ok_or_else(malformed)?;
    }
    Ok(())
}

/// Decodes a typed value.
///
/// # Errors
///
/// Fails as [`decode`] or [`from_value`] does.
pub fn decode_typed<T: DeserializeOwned>(encoding: Encoding, data: &[u8]) -> Result<T> {
    from_value(decode(encoding, data)?)
}

fn validate(value: &Value, depth: usize, count: &mut usize) -> Result<()> {
    *count += 1;
    if *count > MAX_ELEMENTS {
        return Err(Error::encoding("too many values"));
    }
    match value {
        Value::Integer(i) if i.as_i64().is_none() => Err(Error::encoding("integer out of range")),
        Value::Ext(..) => Err(Error::encoding("extension types are not allowed")),
        Value::String(s) if s.as_str().is_none() => {
            Err(Error::encoding("strings must be valid UTF-8"))
        }
        Value::Array(items) => {
            if depth + 1 > MAX_DEPTH {
                return Err(Error::encoding("value nested too deeply"));
            }
            items
                .iter()
                .try_for_each(|item| validate(item, depth + 1, count))
        }
        Value::Map(entries) => {
            if depth + 1 > MAX_DEPTH {
                return Err(Error::encoding("value nested too deeply"));
            }
            let mut keys = std::collections::HashSet::with_capacity(entries.len());
            for (key, item) in entries {
                let key = key
                    .as_str()
                    .ok_or_else(|| Error::encoding("map keys must be strings"))?;
                if !keys.insert(key) {
                    return Err(Error::encoding("duplicate map key"));
                }
                validate(item, depth + 1, count)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn to_json(value: &Value) -> Result<serde_json::Value> {
    use serde_json::Value as J;
    Ok(match value {
        Value::Nil => J::Null,
        Value::Boolean(b) => J::Bool(*b),
        Value::Integer(i) => match i.as_i64() {
            Some(v) => J::from(v),
            None => return Err(Error::encoding("integer out of range")),
        },
        Value::F32(f) => J::from(*f as f64),
        Value::F64(f) => J::from(*f),
        Value::String(s) => J::String(
            s.as_str()
                .ok_or_else(|| Error::encoding("invalid UTF-8"))?
                .to_owned(),
        ),
        Value::Binary(b) => J::String(b64(b)),
        Value::Array(items) => J::Array(items.iter().map(to_json).collect::<Result<_>>()?),
        Value::Map(entries) => {
            let mut map = serde_json::Map::with_capacity(entries.len());
            for (k, v) in entries {
                let k = k
                    .as_str()
                    .ok_or_else(|| Error::encoding("map keys must be strings"))?;
                map.insert(k.to_owned(), to_json(v)?);
            }
            J::Object(map)
        }
        Value::Ext(..) => return Err(Error::encoding("extension types are not allowed")),
    })
}

/// Looks up a key of a map value.
#[must_use]
pub fn map_get<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value
        .as_map()?
        .iter()
        .find(|(k, _)| k.as_str() == Some(key))
        .map(|(_, v)| v)
}

/// Builds a map value from string keys, leaving out `Nil` values (null fields are left out).
pub fn map(entries: impl IntoIterator<Item = (&'static str, Value)>) -> Value {
    Value::Map(
        entries
            .into_iter()
            .filter(|(_, v)| !v.is_nil())
            .map(|(k, v)| (Value::from(k), v))
            .collect(),
    )
}

/// Serde helper for `Option<Bytes>`-like fields and other byte fields stored as `Vec<u8>`.
pub mod bytes_serde {
    use super::Bytes;
    use serde::{Deserialize, Deserializer, Serializer};

    /// Serializes a byte vector as binary.
    ///
    /// # Errors
    ///
    /// Fails when the serializer does.
    pub fn serialize<S: Serializer>(value: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(value)
    }

    /// Deserializes binary or base64url.
    ///
    /// # Errors
    ///
    /// Fails when the input is neither binary nor canonical base64url text.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        Bytes::deserialize(deserializer).map(|b| b.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct Sample {
        name: String,
        data: Bytes,
        #[serde(skip_serializing_if = "Option::is_none")]
        missing: Option<i64>,
        id: uuid::Uuid,
        kind: Kind,
    }

    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    #[serde(rename_all = "snake_case")]
    enum Kind {
        DisplayName,
    }

    #[test]
    fn values_are_counted_before_they_are_read() {
        let nested = Value::Map(vec![
            ("list".into(), Value::Array(vec![Value::Nil; 20])),
            ("text".into(), "a".repeat(300).into()),
            ("data".into(), Value::Binary(vec![7; 70_000])),
            (
                "numbers".into(),
                Value::Array(vec![1.into(), (-70_000).into(), 1.5.into()]),
            ),
        ]);
        let data = encode(Encoding::Msgpack, &nested).unwrap();
        count_msgpack(&data).unwrap();
        assert!(count_msgpack(&data[..data.len() - 1]).is_err());
        let mut many = vec![0xdd];
        many.extend((3 * MAX_ELEMENTS as u32).to_be_bytes());
        many.resize(many.len() + 3 * MAX_ELEMENTS, 0xc0);
        assert!(count_msgpack(&many).is_err());
    }

    #[test]
    fn roundtrips_both_encodings() {
        let sample = Sample {
            name: "alice".into(),
            data: Bytes(vec![0, 1, 254, 255]),
            missing: None,
            id: uuid::Uuid::from_bytes([1; 16]),
            kind: Kind::DisplayName,
        };
        let json = encode_typed(Encoding::Json, &sample).unwrap();
        assert_eq!(
            String::from_utf8(json.clone()).unwrap(),
            r#"{"name":"alice","data":"AAH-_w","id":"01010101-0101-0101-0101-010101010101","kind":"display_name"}"#
        );
        assert_eq!(
            decode_typed::<Sample>(Encoding::Json, &json).unwrap(),
            sample
        );
        let msgpack = encode_typed(Encoding::Msgpack, &sample).unwrap();
        assert_eq!(
            decode_typed::<Sample>(Encoding::Msgpack, &msgpack).unwrap(),
            sample
        );
    }

    #[test]
    fn refuses_outside_the_value_model() {
        assert!(decode(Encoding::Json, br#"{"a":1,"a":2}"#).is_err());
        assert!(decode(Encoding::Json, b"18446744073709551615").is_err());
        assert!(decode(Encoding::Json, b"{} x").is_err());
        assert!(decode(Encoding::Msgpack, &[0xc0, 0xc0]).is_err());
        assert!(decode(Encoding::Msgpack, &[0xd4, 0x01, 0x00]).is_err());
        let deep = "[".repeat(40) + &"]".repeat(40);
        assert!(decode(Encoding::Json, deep.as_bytes()).is_err());
        assert!(unb64("AA==").is_err());
        assert!(unb64("AB").is_err());
    }
}
