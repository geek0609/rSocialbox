//! Cap'n Proto: the schemas compiled at build time, the packed encoding, and the conversion of records to and from the
//! structs the schemas define.
//!
//! Envelope bodies, RPC parameters and results, and the sealed payloads whose bytes are hashed are all Cap'n Proto.

pub(crate) mod dynamic;
pub(crate) mod index;

/// Cap'n Proto's own RPC messages (`/capnp/rpc.capnp`), generated at build time.
#[allow(
    missing_docs,
    missing_debug_implementations,
    clippy::all,
    clippy::pedantic,
    unused,
    unsafe_op_in_unsafe_fn
)]
pub mod rpc_capnp {
    include!(concat!(env!("OUT_DIR"), "/rpc_capnp.rs"));
}

use crate::encoding::{Value, from_value, to_value};
use crate::error::{Error, Result, StandardError};
use capnp::message::{Builder, HeapAllocator, Reader, ReaderOptions};
use capnp::serialize::OwnedSegments;
use dynamic::{RawPointer, RawPointerReader};
pub use index::Method;
use index::{StructSchema, schemas};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// Deepest nesting a decoded message may have.
pub const MAX_NESTING: i32 = 32;
/// Most segments a decoded message may have.
pub const MAX_SEGMENTS: usize = 512;
/// The largest unpacked size any message may have.
pub const MAX_UNPACKED: usize = 64 * 1024 * 1024;
const TRAVERSAL_FACTOR: usize = 4;
/// The struct that groups the `page` and `limit` parameters.
const PAGE_QUERY: &str = "objects/methods.capnp:PageQuery";

/// The struct name of a record, `file.capnp:Name`.
pub(crate) fn struct_named(name: &str) -> Result<&'static StructSchema> {
    schemas()
        .by_name(name)
        .ok_or_else(|| Error::encoding(format!("the schemas have no struct {name}")))
}

/// Writes a message in the packed encoding.
#[must_use]
#[allow(clippy::missing_panics_doc, reason = "writing to memory cannot fail")]
pub fn pack(message: &Builder<HeapAllocator>) -> Vec<u8> {
    let mut out = Vec::new();
    capnp::serialize_packed::write_message(&mut out, message)
        .expect("writing to memory cannot fail");
    out
}

/// Reads a packed message from untrusted bytes, refusing more than `max_bytes` once unpacked.
///
/// # Errors
///
/// Fails when the bytes do not unpack, unpack to more than `max_bytes`, or hold a malformed segment table.
pub fn unpack(data: &[u8], max_bytes: usize) -> Result<Reader<OwnedSegments>> {
    let unpacked = unpack_bytes(data, max_bytes)?;
    check_segment_table(&unpacked)?;
    let words = unpacked.len() / 8;
    let options = ReaderOptions {
        traversal_limit_in_words: Some((words * TRAVERSAL_FACTOR).max(64)),
        nesting_limit: MAX_NESTING,
    };
    let mut slice = unpacked.as_slice();
    let message = capnp::serialize::read_message(&mut slice, options)
        .map_err(|e| Error::encoding(format!("malformed Cap'n Proto message: {e}")))?;
    if !slice.is_empty() {
        return Err(Error::encoding(
            "trailing bytes after the Cap'n Proto message",
        ));
    }
    Ok(message)
}

fn unpack_bytes(data: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    let too_large = || Error::encoding(format!("message larger than {max_bytes} bytes"));
    let mut out = Vec::with_capacity((data.len() * 2).clamp(64, max_bytes.max(64)) & !7);
    let mut i = 0;
    while i < data.len() {
        let tag = data[i];
        i += 1;
        if out.len() + 8 > max_bytes {
            return Err(too_large());
        }
        for bit in 0..8 {
            if tag & (1 << bit) != 0 {
                let byte = *data
                    .get(i)
                    .ok_or_else(|| Error::encoding("truncated packed word"))?;
                out.push(byte);
                i += 1;
            } else {
                out.push(0);
            }
        }
        if tag == 0x00 || tag == 0xFF {
            let run = *data
                .get(i)
                .ok_or_else(|| Error::encoding("truncated packed run"))?
                as usize
                * 8;
            i += 1;
            if out.len() + run > max_bytes {
                return Err(too_large());
            }
            if tag == 0xFF {
                let words = data
                    .get(i..i + run)
                    .ok_or_else(|| Error::encoding("truncated packed run"))?;
                out.extend_from_slice(words);
                i += run;
            } else {
                out.resize(out.len() + run, 0);
            }
        }
    }
    Ok(out)
}

fn check_segment_table(unpacked: &[u8]) -> Result<()> {
    let u32_at = |at: usize| u32::from_le_bytes(unpacked[at..at + 4].try_into().unwrap()) as usize;
    if unpacked.len() < 8 {
        return Err(Error::encoding("message too short"));
    }
    let segments = u32_at(0) + 1;
    if segments > MAX_SEGMENTS {
        return Err(Error::encoding("too many segments"));
    }
    let table = (4 + segments * 4 + 7) & !7;
    if table > unpacked.len() {
        return Err(Error::encoding("truncated segment table"));
    }
    let total = table + (0..segments).map(|i| u32_at(4 + i * 4) * 8).sum::<usize>();
    if total != unpacked.len() {
        return Err(Error::encoding(
            "segment table does not match the message length",
        ));
    }
    Ok(())
}

/// Encodes a value as the struct `name` (`file.capnp:Name`), in the packed encoding.
///
/// # Errors
///
/// Fails when the schemas have no struct `name`, or the value does not fit it.
pub fn encode(name: &str, value: &Value) -> Result<Vec<u8>> {
    let s = struct_named(name)?;
    let mut message = Builder::new_default();
    dynamic::write_root(message.init_root::<RawPointer>().0, s, value)?;
    Ok(pack(&message))
}

/// Decodes packed bytes as the struct `name`.
///
/// # Errors
///
/// Fails when the schemas have no struct `name`, or the bytes are not a valid message of it within `max_bytes`.
pub fn decode(name: &str, data: &[u8], max_bytes: usize) -> Result<Value> {
    let s = struct_named(name)?;
    let message = unpack(data, max_bytes)?;
    dynamic::read_root(message.get_root::<RawPointerReader>()?.0, s)
}

/// Encodes a record as the struct `name`; content hashes are taken over these bytes.
///
/// # Errors
///
/// Fails as [`to_value`] or [`encode`] does.
pub fn encode_typed<T: Serialize + ?Sized>(name: &str, value: &T) -> Result<Vec<u8>> {
    encode(name, &to_value(value)?)
}

/// Decodes a record from the struct `name`.
///
/// # Errors
///
/// Fails as [`decode`] or [`from_value`] does.
pub fn decode_typed<T: DeserializeOwned>(name: &str, data: &[u8], max_bytes: usize) -> Result<T> {
    from_value(decode(name, data, max_bytes)?)
}

/// Reads the struct `name` at a message's pointer (a call's parameters).
pub(crate) fn read_struct_at(name: &str, content: capnp::any_pointer::Reader<'_>) -> Result<Value> {
    dynamic::read_root(content.get_as::<RawPointerReader>()?.0, struct_named(name)?)
}

/// Writes the struct `name` at a message's pointer.
pub(crate) fn write_struct_at(
    name: &str,
    content: capnp::any_pointer::Builder<'_>,
    value: &Value,
) -> Result<()> {
    dynamic::write_root(
        content.init_as::<RawPointer>().0,
        struct_named(name)?,
        value,
    )
}

/// A method of a function set by name.
pub(crate) fn method(name: &str) -> Result<&'static Method> {
    schemas().method(name).ok_or_else(|| {
        Error::protocol(
            StandardError::RpcMethodNotFound,
            format!("unknown method '{name}'"),
        )
    })
}

/// Moves flat parameters into the parameter structs that group them (`page` and `limit` into `PageQuery`), as a
/// parameter record's components without a name of their own take their parameters beside the record's own.
fn nest(s: &StructSchema, params: &Value) -> Value {
    let Value::Map(entries) = params else {
        return params.clone();
    };
    let mut entries = entries.clone();
    for field in &s.fields {
        let index::Kind::Struct(id) = field.kind else {
            continue;
        };
        let key = dynamic::snake(&field.name);
        // the field is usually called `page` too: only an already nested map is left alone
        if entries
            .iter()
            .any(|(k, v)| k.as_str() == Some(&key) && v.is_map())
        {
            continue;
        }
        let Some(inner) = schemas().by_id(id).filter(|inner| inner.name == PAGE_QUERY) else {
            continue;
        };
        let names: Vec<String> = inner
            .fields
            .iter()
            .filter(|f| !inner.is_presence(f))
            .map(|f| dynamic::snake(&f.name))
            .collect();
        let (moved, kept): (Vec<_>, Vec<_>) = entries
            .into_iter()
            .partition(|(k, _)| k.as_str().is_some_and(|k| names.iter().any(|n| n == k)));
        entries = kept;
        if !moved.is_empty() {
            entries.push((Value::from(key), Value::Map(moved)));
        }
    }
    Value::Map(entries)
}

/// Every method of every function set.
pub fn methods() -> impl Iterator<Item = &'static Method> {
    schemas().methods()
}

/// The method of a function set's interface at a number.
pub(crate) fn method_at(interface: u64, ordinal: u16) -> Option<&'static Method> {
    schemas().method_at(interface, ordinal)
}

/// Reads a method's parameters as flat parameters, the reverse of [`write_params`].
pub(crate) fn read_params(
    method: &Method,
    content: capnp::any_pointer::Reader<'_>,
) -> Result<Value> {
    let s = schemas()
        .by_id(method.params)
        .ok_or_else(|| Error::encoding(format!("{} has no parameter struct", method.name)))?;
    let Value::Map(entries) = dynamic::read_root(content.get_as::<RawPointerReader>()?.0, s)?
    else {
        return Ok(Value::Map(vec![]));
    };
    let mut flat = Vec::with_capacity(entries.len() + 1);
    for (key, value) in entries {
        let grouped = s.fields.iter().any(|f| {
            matches!(f.kind, index::Kind::Struct(id) if schemas().by_id(id).is_some_and(|i| i.name == PAGE_QUERY)) && key.as_str() == Some(&dynamic::snake(&f.name))
        });
        match value {
            Value::Map(inner) if grouped => flat.extend(inner),
            value => flat.push((key, value)),
        }
    }
    Ok(Value::Map(flat))
}

/// Writes a method's results: its result, or the error it failed with.
pub(crate) fn write_results(
    method: &Method,
    content: capnp::any_pointer::Builder<'_>,
    result: Result<&Value, &Error>,
) -> Result<()> {
    let s = schemas()
        .by_id(method.results)
        .ok_or_else(|| Error::encoding(format!("{} has no results struct", method.name)))?;
    let value = match result {
        Ok(value) => crate::encoding::map([("result", value.clone())]),
        Err(error) => crate::encoding::map([("error", error_value(error))]),
    };
    dynamic::write_root(content.init_as::<RawPointer>().0, s, &value)
}

/// The `Error` of a failed call's results. Failures of the library's own keep their text to themselves.
fn error_value(error: &Error) -> Value {
    let (code, message, data) = match error {
        Error::Protocol {
            code,
            message,
            data,
            ..
        } => (*code, message.as_str(), data.clone()),
        _ => (
            StandardError::InternalServerError.code(),
            "Internal server error",
            None,
        ),
    };
    crate::encoding::map([
        ("code", Value::from(code)),
        ("message", Value::from(message)),
        ("data", data.unwrap_or(Value::Nil)),
    ])
}

/// Writes a method's parameters into a call's content.
pub(crate) fn write_params(
    method: &Method,
    content: capnp::any_pointer::Builder<'_>,
    params: &Value,
) -> Result<()> {
    let s = schemas()
        .by_id(method.params)
        .ok_or_else(|| Error::encoding(format!("{} has no parameter struct", method.name)))?;
    dynamic::write_root(content.init_as::<RawPointer>().0, s, &nest(s, params))
}

/// Reads a method's results: the `result` field, or the `error` it failed with.
pub(crate) fn read_results(
    method: &Method,
    content: capnp::any_pointer::Reader<'_>,
) -> Result<Value> {
    let s = schemas()
        .by_id(method.results)
        .ok_or_else(|| Error::encoding(format!("{} has no results struct", method.name)))?;
    let results = dynamic::read_root(content.get_as::<RawPointerReader>()?.0, s)?;
    let mut result = Value::Nil;
    for (key, value) in results.as_map().into_iter().flatten() {
        match key.as_str() {
            Some("error") => return Err(error_from(value)),
            Some("result") => result = value.clone(),
            _ => {}
        }
    }
    Ok(result)
}

/// The error of a failed call's results.
pub(crate) fn error_from(value: &Value) -> Error {
    let get = |name: &str| crate::encoding::map_get(value, name);
    let code = get("code")
        .and_then(Value::as_i64)
        .unwrap_or(StandardError::Unknown.code());
    Error::Protocol {
        error: StandardError::from_code(code),
        code,
        message: get("message")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        data: get("data").cloned().filter(|d| !d.is_nil()),
        authenticated: true,
    }
}

impl From<capnp::Error> for Error {
    fn from(e: capnp::Error) -> Self {
        Error::encoding(format!("malformed Cap'n Proto message: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_round_trip() -> Result<()> {
        let key = format!("ml-dsa-65:{}", crate::encoding::b64(&[7; 4]));
        let value = crate::encoding::map([
            (
                "session_uuid",
                Value::from("01a22772-9276-7ded-9c96-e180d30b1f88"),
            ),
            ("address", Value::from("alice@coffee.com")),
            ("authenticated", Value::from(true)),
            (
                "flags",
                Value::Array(vec![
                    Value::from("registration_required"),
                    Value::from("ver_proof_of_work"),
                ]),
            ),
            ("created", Value::from(5)),
            ("expires", Value::from(0)),
        ]);
        let bytes = encode("objects.capnp:SessionInfo", &value)?;
        assert_eq!(decode("objects.capnp:SessionInfo", &bytes, 1 << 16)?, value);
        let typed = crate::encoding::map([
            ("algorithm", Value::from("ml-dsa-65")),
            ("raw", Value::Binary(vec![7; 4])),
        ]);
        let peer = crate::encoding::map([
            ("address", Value::from("bob@teapot.com")),
            ("account_key", Value::from(key.clone())),
        ]);
        let decoded = decode(
            "objects.capnp:Peer",
            &encode("objects.capnp:Peer", &peer)?,
            1 << 16,
        )?;
        assert_eq!(
            crate::encoding::map_get(&decoded, "account_key"),
            Some(&Value::from(key))
        );
        assert!(encode("objects/cryptography.capnp:TypedKey", &typed).is_ok());
        Ok(())
    }

    /// A name missing from either side would read as `Unknown`, which hides what it names.
    #[test]
    fn every_enumerant_has_a_rust_variant() {
        use crate::{objects::*, protocol::*};
        fn kept<T: serde::de::DeserializeOwned + serde::Serialize>(wire: &Value) -> bool {
            from_value::<T>(wire.clone())
                .ok()
                .and_then(|v| to_value(&v).ok())
                .as_ref()
                == Some(wire)
        }
        macro_rules! checks {
            ($($name:ident),* $(,)?) => { [$((stringify!($name), kept::<$name> as fn(&Value) -> bool)),*] };
        }
        let checks = checks![
            AccountLogEntryType,
            AliasRole,
            BoardEntryType,
            BoardItemType,
            BoardSort,
            BoardType,
            BotFeature,
            ChatEntryType,
            ChatMessageType,
            ChatRosterEventType,
            CleanupScope,
            DeliveryStatus,
            EndorsementRole,
            EventType,
            FileStatus,
            GrantStatus,
            Importance,
            InboxCategory,
            InboxMessageType,
            InformationFieldName,
            InputType,
            ManagementPermission,
            MediaType,
            P2pCallOutcome,
            P2pControlType,
            P2pEnvelopeType,
            P2pForwardType,
            P2pMediaType,
            P2pPolicy,
            P2pSignalType,
            PeerFlag,
            PrivacyState,
            ReachPassType,
            RecordClass,
            RelationshipEntryType,
            SessionFlag,
            SessionStatus,
            ShareableType,
            SharedCategory,
            SignatureStatus,
            SpaceJoin,
            SpacePermission,
            SpacePosting,
            SpacePropertyName,
            SpaceRole,
            StandingStatus,
            TransferMode,
            TransportType,
        ];
        let mut lost = vec![];
        for (id, schema) in schemas().enums() {
            let short = schema.name.rsplit([':', '.']).next().unwrap();
            match checks.iter().find(|(name, _)| *name == short) {
                Some((_, kept)) => {
                    for ordinal in 0..schema.enumerants.len() as u16 {
                        let wire = dynamic::enum_name(id, ordinal).unwrap();
                        if !kept(&wire) {
                            lost.push(format!("{short}.{wire}"));
                        }
                    }
                }
                // the documents are read by three methods, never by type; Cap'n Proto's own enums are not the protocol's
                None if short == "DocumentType" || schema.name.starts_with("capnp/") => {}
                None => lost.push(schema.name.clone()),
            }
        }
        assert!(lost.is_empty(), "{lost:?}");
    }

    #[test]
    fn nullable_numbers_use_presence_flags() -> Result<()> {
        let field = crate::encoding::map([
            ("name", Value::from("display_name")),
            ("value", Value::from("Alice")),
        ]);
        let decoded = decode(
            "objects.capnp:InformationField",
            &encode("objects.capnp:InformationField", &field)?,
            4096,
        )?;
        assert_eq!(decoded, field);
        Ok(())
    }

    #[test]
    fn plain_values_round_trip() -> Result<()> {
        let data = crate::encoding::map([
            ("reason", Value::from("stale")),
            ("highest", Value::from(42)),
            ("list", Value::Array(vec![Value::Nil, Value::from(1.5)])),
        ]);
        let error = crate::encoding::map([
            ("code", Value::from(-1006)),
            ("message", Value::from("replayed")),
            ("data", data),
        ]);
        assert_eq!(
            decode(
                "core.capnp:Error",
                &encode("core.capnp:Error", &error)?,
                4096
            )?,
            error
        );
        Ok(())
    }

    #[test]
    fn flat_page_parameters_are_nested() {
        let m = method("boardsListDirectory").unwrap();
        let s = schemas().by_id(m.params).unwrap();
        let flat = crate::encoding::map([
            ("query", Value::from("x")),
            ("page", Value::from(1)),
            ("limit", Value::from(20)),
        ]);
        let page = crate::encoding::map([("page", Value::from(1)), ("limit", Value::from(20))]);
        assert_eq!(
            nest(s, &flat),
            crate::encoding::map([("query", Value::from("x")), ("page", page.clone())])
        );
        // already nested stays as it is
        let nested = crate::encoding::map([("page", page)]);
        assert_eq!(nest(s, &nested), nested);
    }

    #[test]
    fn methods_have_fixed_ordinals() {
        let ping = method("ping").unwrap();
        assert_eq!(
            (ping.interface, ping.ordinal),
            (crate::protocol::interface::CORE, 0)
        );
        assert_eq!(
            method("inboxSend").unwrap().interface,
            crate::protocol::interface::INBOX
        );
        assert!(method("getSelf").is_err());
    }

    #[test]
    fn method_constants_are_the_schemas_methods() {
        let source = include_str!("../../protocol/mod.rs");
        let constants = &source[source.find("pub mod method {").unwrap()..];
        let constants = &constants[..constants.find("\n}").unwrap()];
        let constants: std::collections::BTreeSet<&str> = constants
            .lines()
            .filter_map(|l| l.trim().strip_prefix("pub const ")?.split('"').nth(1))
            .collect();
        let declared: std::collections::BTreeSet<&str> =
            schemas().methods().map(|m| m.name.as_str()).collect();
        assert_eq!(
            constants.difference(&declared).collect::<Vec<_>>(),
            Vec::<&&str>::new(),
            "constants without a method"
        );
        assert_eq!(
            declared.difference(&constants).collect::<Vec<_>>(),
            Vec::<&&str>::new(),
            "methods without a constant"
        );
    }

    #[test]
    fn unpack_refuses_bombs_and_truncation() {
        let mut message = Builder::new_default();
        message.init_root::<RawPointer>();
        let packed = pack(&message);
        assert!(unpack(&packed, 1024).is_ok());
        assert!(unpack(&packed[..packed.len() - 1], 1024).is_err());
        assert!(unpack(&[0x00, 0xFF, 0x00, 0xFF], 64 * 1024).is_err());
        let mut trailing = packed.clone();
        trailing.extend([0x00, 0x00]);
        assert!(unpack(&trailing, 1024).is_err());
    }

    #[test]
    fn the_items_of_a_page_find_their_list() {
        use crate::objects::{ChatEnvelope, InboxItem, SealedRecord, SyncRecord};
        fn required<T: serde::de::DeserializeOwned + Serialize>(
            fields: Vec<(&'static str, Value)>,
        ) -> Value {
            to_value(&from_value::<T>(crate::encoding::map(fields)).unwrap()).unwrap()
        }
        let uuid = || Value::from(uuid::Uuid::max().to_string());
        let (bytes, one) = (|| Value::Binary(vec![1; 32]), || Value::from(1));
        let chat = || ("chat", Value::from("chat:beans@coffee.com"));
        for item in [
            required::<InboxItem>(vec![
                ("item_uuid", uuid()),
                ("delivery_uuid", uuid()),
                ("generation", one()),
            ]),
            required::<SyncRecord>(vec![("record_id", bytes()), ("revision", one())]),
            required::<ChatEnvelope>(vec![
                ("chat_uuid", uuid()),
                ("event_uuid", uuid()),
                ("epoch", one()),
                ("sealed", bytes()),
            ]),
            required::<SealedRecord>(vec![
                ("record_uuid", uuid()),
                ("epoch", one()),
                ("sealed", bytes()),
                ("record_class", Value::from("message")),
            ]),
            crate::encoding::map([
                chat(),
                ("messages", Value::Array(vec![])),
                ("cursor", one()),
            ]),
            crate::encoding::map([
                ("board", Value::from("board:beans@coffee.com")),
                ("cursor", one()),
            ]),
            crate::encoding::map([
                ("scope", Value::from("x")),
                ("call_uuid", uuid()),
                ("position", one()),
            ]),
        ] {
            let page = crate::encoding::map([
                ("stream", Value::from("s")),
                ("items", Value::Array(vec![item.clone()])),
            ]);
            let read = decode(
                "objects/updates.capnp:UpdatePage",
                &encode("objects/updates.capnp:UpdatePage", &page).unwrap(),
                1 << 16,
            )
            .unwrap();
            let items = crate::encoding::map_get(&read, "items")
                .and_then(Value::as_array)
                .unwrap();
            for (key, value) in item.as_map().unwrap().iter().filter(|(_, v)| !v.is_nil()) {
                assert_eq!(
                    crate::encoding::map_get(&items[0], key.as_str().unwrap()),
                    Some(value),
                    "{key}"
                );
            }
        }
        let empty = crate::encoding::map([
            ("stream", Value::from("s")),
            ("items", Value::Array(vec![])),
        ]);
        assert!(encode("objects/updates.capnp:UpdatePage", &empty).is_ok());
        let unknown = crate::encoding::map([(
            "items",
            Value::Array(vec![crate::encoding::map([("nothing", one())])]),
        )]);
        assert!(encode("objects/updates.capnp:UpdatePage", &unknown).is_err());
    }
}
