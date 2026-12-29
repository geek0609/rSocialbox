//! Converts between [`Value`]s (the map form every record serializes to) and Cap'n Proto structs by schema.
//!
//! Keys are the fields' names in snake case, nullable numbers and enums carry a `hasX` flag, UUIDs are `Uuid {hi, lo}`,
//! keys are `TypedKey {algorithm, raw}`, maps are lists of `{key, value}` entries, enums travel by ordinal and
//! open-shaped values as `Value`.
//!
//! Fields are written in the order of the map's entries, which is the record's field order. Content is hashed over the
//! encoded bytes, so records declare their fields in the canonical order.

use super::index::{Field, Kind, StructSchema, schemas};
use crate::encoding::{Value, b64, unb64};
use crate::error::{Error, Result};
use capnp::private::layout::{
    PointerBuilder, PointerReader, StructBuilder, StructReader, StructSize,
};
use capnp::traits::{FromPointerBuilder, FromPointerReader};
use capnp::{data_list, primitive_list, struct_list, text_list};

/// The value of a parameter that passes the client's exported update listener, the only capability parameters carry;
/// written as capability 0.
pub(crate) const CAPABILITY: i8 = 0x43;

/// The struct schema of an id.
fn schema(id: u64) -> Result<&'static StructSchema> {
    schemas()
        .by_id(id)
        .ok_or_else(|| Error::encoding(format!("unknown struct @0x{id:016x}")))
}

fn malformed(what: impl std::fmt::Display) -> Error {
    Error::encoding(format!("malformed Cap'n Proto value: {what}"))
}

fn size(s: &StructSchema) -> StructSize {
    StructSize {
        data: s.data_words,
        pointers: s.pointers,
    }
}

/// `account_key` → `accountKey`.
pub(crate) fn camel(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut upper = false;
    for c in name.chars() {
        if c == '_' {
            upper = true;
        } else if upper {
            out.extend(c.to_uppercase());
            upper = false;
        } else {
            out.push(c);
        }
    }
    out
}

/// `accountKey` → `account_key`.
pub(crate) fn snake(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    for c in name.chars() {
        if c.is_ascii_uppercase() {
            out.push('_');
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

// Enums whose wire names are not the snake case of their enumerants
const ENUM_NAMES: &[(&str, &[(&str, &str)])] = &[
    (
        "EventType",
        &[
            ("unknown", "unknown.unknown"),
            ("accountLog", "account.log"),
            ("filesChanged", "files.changed"),
            ("inboxSettings", "inbox.settings"),
            ("inboxDelivery", "inbox.delivery"),
            ("chatDelivery", "chats.delivery"),
            ("boardChanged", "boards.changed"),
            ("botsPress", "bots.press"),
            ("settingsErase", "settings.erase"),
            ("profileChanged", "profile.changed"),
            ("settingsChanged", "settings.changed"),
        ],
    ),
    ("TransportType", &[("websocket", "ws"), ("http3", "h3")]),
    (
        "InboxMessageType",
        &[
            ("mail", "inbox.mail"),
            ("share", "inbox.share"),
            ("boardInvite", "boards.invite"),
            ("notification", "inbox.notification"),
            ("response", "inbox.response"),
            ("chatInvite", "chats.invite"),
            ("chatDecline", "chats.decline"),
            ("boardRequest", "boards.request"),
            ("chatRequest", "chats.request"),
            ("contactGrant", "core.grant"),
            ("accountMoved", "core.moved"),
            ("fileRequest", "files.request"),
            ("contactRequest", "core.request"),
            ("receipt", "inbox.receipt"),
            ("alert", "inbox.alert"),
        ],
    ),
];

fn renames(enum_name: &str) -> &'static [(&'static str, &'static str)] {
    let short = enum_name.rsplit([':', '.']).next().unwrap_or(enum_name);
    ENUM_NAMES
        .iter()
        .find(|(name, _)| *name == short)
        .map(|(_, r)| *r)
        .unwrap_or(&[])
}

fn enum_ordinal(id: u64, wire: &str) -> Result<u16> {
    let e = schemas()
        .enum_by_id(id)
        .ok_or_else(|| malformed("unknown enum"))?;
    let enumerant = renames(&e.name)
        .iter()
        .find(|(_, w)| *w == wire)
        .map(|(n, _)| n.to_string())
        .unwrap_or_else(|| camel(wire));
    e.enumerants
        .iter()
        .position(|n| *n == enumerant)
        .map(|p| p as u16)
        .ok_or_else(|| Error::encoding(format!("'{wire}' is not a {}", e.name)))
}

pub(super) fn enum_name(id: u64, ordinal: u16) -> Result<Value> {
    let e = schemas()
        .enum_by_id(id)
        .ok_or_else(|| malformed("unknown enum"))?;
    let enumerant = match e.enumerants.get(ordinal as usize) {
        Some(n) => n.as_str(),
        // a newer peer's enumerant reads as the enum's unknown, when it has one
        None if e.enumerants.iter().any(|n| n == "unknown") => "unknown",
        None => return Err(Error::encoding(format!("unknown {} {ordinal}", e.name))),
    };
    let wire = renames(&e.name)
        .iter()
        .find(|(n, _)| *n == enumerant)
        .map(|(_, w)| w.to_string())
        .unwrap_or_else(|| snake(enumerant));
    Ok(Value::from(wire))
}

const UUID: &str = "core.capnp:Uuid";
const PLAIN: &str = "core.capnp:Value";
const TYPED_KEY: &str = "objects/cryptography.capnp:TypedKey";

/// A list of `{key, value}` structs that a record holds as a map.
fn is_map_entry(s: &StructSchema) -> bool {
    s.name.ends_with("Entry")
        && s.field("key").is_some()
        && s.field("value").is_some()
        && s.fields
            .iter()
            .all(|f| matches!(f.name.as_str(), "key" | "value" | "hasValue"))
}

/// A struct of any schema, for reaching the elements of struct lists.
pub(crate) struct RawStruct;

/// A struct reader of any schema.
pub(crate) struct RawReader<'a>(pub StructReader<'a>);

/// A struct builder of any schema.
pub(crate) struct RawBuilder<'a>(pub StructBuilder<'a>);

impl capnp::introspect::Introspect for RawStruct {
    fn introspect() -> capnp::introspect::Type {
        capnp::introspect::TypeVariant::AnyPointer.into()
    }
}

impl capnp::traits::OwnedStruct for RawStruct {
    type Reader<'a> = RawReader<'a>;
    type Builder<'a> = RawBuilder<'a>;
}

impl<'a> From<StructReader<'a>> for RawReader<'a> {
    fn from(reader: StructReader<'a>) -> Self {
        RawReader(reader)
    }
}

impl<'a> From<StructBuilder<'a>> for RawBuilder<'a> {
    fn from(builder: StructBuilder<'a>) -> Self {
        RawBuilder(builder)
    }
}

impl<'a> capnp::traits::IntoInternalStructReader<'a> for RawReader<'a> {
    fn into_internal_struct_reader(self) -> StructReader<'a> {
        self.0
    }
}

impl capnp::traits::SetterInput<RawStruct> for RawReader<'_> {
    fn set_pointer_builder(
        mut pointer: PointerBuilder<'_>,
        value: Self,
        canonicalize: bool,
    ) -> capnp::Result<()> {
        pointer.set_struct(&value.0, canonicalize)
    }
}

impl capnp::traits::HasStructSize for RawBuilder<'_> {
    // Lists are sized by their schema before they are opened through this type, which never resizes them
    const STRUCT_SIZE: StructSize = StructSize {
        data: 0,
        pointers: 0,
    };
}

/// A pointer of a message, taken out of an `any_pointer` to write or read it by schema.
pub(crate) struct RawPointer<'a>(pub PointerBuilder<'a>);

/// A pointer of a message being read.
pub(crate) struct RawPointerReader<'a>(pub PointerReader<'a>);

impl<'a> FromPointerBuilder<'a> for RawPointer<'a> {
    fn init_pointer(builder: PointerBuilder<'a>, _length: u32) -> Self {
        RawPointer(builder)
    }

    fn get_from_pointer(
        builder: PointerBuilder<'a>,
        _default: Option<&'a [capnp::Word]>,
    ) -> capnp::Result<Self> {
        Ok(RawPointer(builder))
    }
}

impl<'a> FromPointerReader<'a> for RawPointerReader<'a> {
    fn get_from_pointer(
        reader: &PointerReader<'a>,
        _default: Option<&'a [capnp::Word]>,
    ) -> capnp::Result<Self> {
        Ok(RawPointerReader(*reader))
    }
}

/// The capability a client exports. Only its index in the payload's table is ever used.
struct ExportedCapability;

impl capnp::private::capability::ClientHook for ExportedCapability {
    fn add_ref(&self) -> Box<dyn capnp::private::capability::ClientHook> {
        Box::new(ExportedCapability)
    }

    fn new_call(
        &self,
        _: u64,
        _: u16,
        _: Option<capnp::MessageSize>,
    ) -> capnp::capability::Request<capnp::any_pointer::Owned, capnp::any_pointer::Owned> {
        unreachable!("the exported listener is only written as a pointer")
    }

    fn call(
        &self,
        _: u64,
        _: u16,
        _: Box<dyn capnp::private::capability::ParamsHook>,
        _: Box<dyn capnp::private::capability::ResultsHook>,
    ) -> capnp::capability::Promise<(), capnp::Error> {
        unreachable!("the exported listener is only written as a pointer")
    }

    fn get_brand(&self) -> usize {
        0
    }

    fn get_ptr(&self) -> usize {
        0
    }

    fn get_resolved(&self) -> Option<Box<dyn capnp::private::capability::ClientHook>> {
        None
    }

    fn when_more_resolved(
        &self,
    ) -> Option<
        capnp::capability::Promise<Box<dyn capnp::private::capability::ClientHook>, capnp::Error>,
    > {
        None
    }

    fn when_resolved(&self) -> capnp::capability::Promise<(), capnp::Error> {
        capnp::capability::Promise::ok(())
    }
}

/// Writes a map into a new struct at a pointer.
pub(crate) fn write_root(
    pointer: PointerBuilder<'_>,
    s: &StructSchema,
    value: &Value,
) -> Result<()> {
    write_struct(pointer.init_struct(size(s)), s, value)
}

fn entries(value: &Value) -> Result<&[(Value, Value)]> {
    match value {
        Value::Map(m) => Ok(m),
        Value::Nil => Ok(&[]),
        other => Err(Error::encoding(format!("expected a map, not {other}"))),
    }
}

/// Writes a map's entries into a struct, in their order.
pub(crate) fn write_struct(
    mut b: StructBuilder<'_>,
    s: &StructSchema,
    value: &Value,
) -> Result<()> {
    if s.name == PLAIN {
        return write_plain(b, s, value);
    }
    for (key, item) in entries(value)? {
        if item.is_nil() {
            continue;
        }
        let key = key
            .as_str()
            .ok_or_else(|| Error::encoding("map keys must be strings"))?;
        let name = camel(key);
        let field = match s.field(&name) {
            Some(field) => field,
            None if key == "items" && item.as_array().is_some_and(Vec::is_empty) => continue,
            None => union_list(s, key, item)
                .ok_or_else(|| Error::encoding(format!("{} has no field '{key}'", s.name)))?,
        };
        write_field(&mut b, s, field, item)?;
        if let Some(presence) = s.presence(field) {
            b.set_bool_field(presence.offset as usize, true);
        }
    }
    Ok(())
}

/// The list of a struct's union that `items` belong to (an update page's), the only one whose elements have every field
/// of the first item.
fn union_list<'a>(s: &'a StructSchema, key: &str, items: &Value) -> Option<&'a Field> {
    let first = items
        .as_array()
        .filter(|_| key == "items")?
        .first()?
        .as_map()?;
    let mut lists = s.fields.iter().filter(|f| {
        f.discriminant.is_some()
            && matches!(&f.kind, Kind::List(element) if matches!(**element, Kind::Struct(id)
                if schemas().by_id(id).is_some_and(|e| first.iter().all(|(k, _)| k.as_str().is_some_and(|k| e.field(&camel(k)).is_some())))))
    });
    lists.next().filter(|_| lists.next().is_none())
}

fn select(b: &StructBuilder<'_>, s: &StructSchema, f: &Field) {
    if let (Some(d), Some(offset)) = (f.discriminant, s.discriminant_offset) {
        b.set_data_field::<u16>(offset as usize, d);
    }
}

fn int(v: &Value) -> Result<i64> {
    match v {
        Value::Integer(i) => i
            .as_i64()
            .or_else(|| i.as_u64().map(|u| u as i64))
            .ok_or_else(|| malformed("integer")),
        Value::Boolean(b) => Ok(*b as i64),
        other => Err(Error::encoding(format!("expected an integer, not {other}"))),
    }
}

fn float(v: &Value) -> Result<f64> {
    match v {
        Value::F64(f) => Ok(*f),
        Value::F32(f) => Ok(*f as f64),
        Value::Integer(_) => Ok(int(v)? as f64),
        other => Err(Error::encoding(format!("expected a number, not {other}"))),
    }
}

fn text(v: &Value) -> Result<&str> {
    v.as_str()
        .ok_or_else(|| Error::encoding(format!("expected text, not {v}")))
}

fn bytes(v: &Value) -> Result<Vec<u8>> {
    match v {
        Value::Binary(b) => Ok(b.clone()),
        Value::String(s) => unb64(s.as_str().ok_or_else(|| malformed("text"))?),
        other => Err(Error::encoding(format!("expected bytes, not {other}"))),
    }
}

fn write_field(b: &mut StructBuilder<'_>, s: &StructSchema, f: &Field, v: &Value) -> Result<()> {
    select(b, s, f);
    let o = f.offset as usize;
    let d = f.default;
    match &f.kind {
        Kind::Void => {}
        Kind::Bool => b.set_bool_field_mask(o, int(v)? != 0, d != 0),
        Kind::Int8 => b.set_data_field_mask::<i8>(o, int(v)? as i8, d as i8),
        Kind::Int16 => b.set_data_field_mask::<i16>(o, int(v)? as i16, d as i16),
        Kind::Int32 => b.set_data_field_mask::<i32>(o, int(v)? as i32, d as i32),
        Kind::Int64 => b.set_data_field_mask::<i64>(o, int(v)?, d as i64),
        Kind::UInt8 => b.set_data_field_mask::<u8>(o, int(v)? as u8, d as u8),
        Kind::UInt16 => b.set_data_field_mask::<u16>(o, int(v)? as u16, d as u16),
        Kind::UInt32 => b.set_data_field_mask::<u32>(o, int(v)? as u32, d as u32),
        Kind::UInt64 => b.set_data_field_mask::<u64>(o, int(v)? as u64, d),
        Kind::Float32 => b.set_data_field_mask::<f32>(o, float(v)? as f32, d as u32),
        Kind::Float64 => b.set_data_field_mask::<f64>(o, float(v)?, d),
        Kind::Enum(id) => b.set_data_field_mask::<u16>(o, enum_ordinal(*id, text(v)?)?, d as u16),
        Kind::Group(id) => write_struct(b.reborrow(), schema(*id)?, v)?,
        Kind::Interface(_) => {
            return Err(Error::encoding("capabilities cannot be written as values"));
        }
        Kind::AnyPointer => match v {
            Value::Ext(CAPABILITY, _) => {
                write_capability(b.reborrow().get_pointer_field(o));
            }
            other => return Err(Error::encoding(format!("{} cannot hold {other}", f.name))),
        },
        kind => write_pointer(b.reborrow().get_pointer_field(o), kind, v)?,
    }
    Ok(())
}

/// Writes a capability pointer to the first entry of the payload's capability table.
pub(crate) fn write_capability(mut pointer: PointerBuilder<'_>) {
    let mut table = Vec::new();
    let mut pointer = pointer.reborrow();
    pointer.imbue(&mut table);
    pointer.set_capability(Box::new(ExportedCapability));
}

fn write_pointer(p: PointerBuilder<'_>, kind: &Kind, v: &Value) -> Result<()> {
    let mut p = p;
    match kind {
        Kind::Text => p.set_text(text(v)?.into()),
        Kind::Data => p.set_data(&bytes(v)?),
        Kind::Struct(id) => write_struct_value(p, schema(*id)?, v)?,
        Kind::List(element) => write_list(p, element, v)?,
        other => {
            return Err(Error::encoding(format!(
                "cannot write {other:?} at a pointer"
            )));
        }
    }
    Ok(())
}

fn write_struct_value(p: PointerBuilder<'_>, s: &StructSchema, v: &Value) -> Result<()> {
    let b = p.init_struct(size(s));
    write_struct_into(b, s, v)
}

/// Writes a struct value: typed values that travel as text (UUIDs, keys) or a map.
fn write_struct_into(b: StructBuilder<'_>, s: &StructSchema, v: &Value) -> Result<()> {
    match s.name.as_str() {
        UUID => {
            let uuid = uuid::Uuid::parse_str(text(v)?)
                .map_err(|_| Error::encoding(format!("'{v}' is not a UUID")))?;
            let (hi, lo) = uuid.as_u64_pair();
            b.set_data_field::<u64>(s.field("hi").unwrap().offset as usize, hi);
            b.set_data_field::<u64>(s.field("lo").unwrap().offset as usize, lo);
            Ok(())
        }
        TYPED_KEY => {
            let (algorithm, raw) = text(v)?
                .split_once(':')
                .ok_or_else(|| Error::encoding(format!("'{v}' is not a typed key")))?;
            let mut b = b;
            b.reborrow()
                .get_pointer_field(s.field("algorithm").unwrap().offset as usize)
                .set_text(algorithm.into());
            b.reborrow()
                .get_pointer_field(s.field("raw").unwrap().offset as usize)
                .set_data(&unb64(raw)?);
            Ok(())
        }
        _ => write_struct(b, s, v),
    }
}

fn write_list(mut p: PointerBuilder<'_>, element: &Kind, v: &Value) -> Result<()> {
    // A map travels as a list of {key, value} entries
    if let (Kind::Struct(id), Value::Map(map)) = (element, v) {
        let s = schema(*id)?;
        p.reborrow().init_struct_list(map.len() as u32, size(s));
        let list = struct_list::Builder::<RawStruct>::get_from_pointer(p, None)?;
        let key = s
            .field("key")
            .ok_or_else(|| malformed("map entry without a key"))?;
        let value = s
            .field("value")
            .ok_or_else(|| malformed("map entry without a value"))?;
        let mut list = list;
        for (i, (k, item)) in map.iter().enumerate() {
            let mut entry = list.reborrow().get(i as u32).0;
            write_field(&mut entry, s, key, k)?;
            if !item.is_nil() {
                write_field(&mut entry, s, value, item)?;
                if let Some(presence) = s.field("hasValue") {
                    entry.set_bool_field(presence.offset as usize, true);
                }
            }
        }
        return Ok(());
    }
    let items = match v {
        Value::Array(items) => items.as_slice(),
        other => return Err(Error::encoding(format!("expected a list, not {other}"))),
    };
    let n = items.len() as u32;
    macro_rules! primitives {
        ($t:ty, $conv:expr) => {{
            let mut list = primitive_list::Builder::<$t>::init_pointer(p, n);
            for (i, item) in items.iter().enumerate() {
                list.set(i as u32, $conv(item)?);
            }
        }};
    }
    match element {
        Kind::Bool => primitives!(bool, |v| int(v).map(|i| i != 0)),
        Kind::Int8 => primitives!(i8, |v| int(v).map(|i| i as i8)),
        Kind::Int16 => primitives!(i16, |v| int(v).map(|i| i as i16)),
        Kind::Int32 => primitives!(i32, |v| int(v).map(|i| i as i32)),
        Kind::Int64 => primitives!(i64, int),
        Kind::UInt8 => primitives!(u8, |v| int(v).map(|i| i as u8)),
        Kind::UInt16 => primitives!(u16, |v| int(v).map(|i| i as u16)),
        Kind::UInt32 => primitives!(u32, |v| int(v).map(|i| i as u32)),
        Kind::UInt64 => primitives!(u64, |v| int(v).map(|i| i as u64)),
        Kind::Float32 => primitives!(f32, |v| float(v).map(|f| f as f32)),
        Kind::Float64 => primitives!(f64, float),
        Kind::Enum(id) => primitives!(u16, |v| text(v).and_then(|t| enum_ordinal(*id, t))),
        Kind::Text => {
            let mut list = text_list::Builder::init_pointer(p, n);
            for (i, item) in items.iter().enumerate() {
                list.set(i as u32, text(item)?);
            }
        }
        Kind::Data => {
            let mut list = data_list::Builder::init_pointer(p, n);
            for (i, item) in items.iter().enumerate() {
                list.set(i as u32, &bytes(item)?);
            }
        }
        Kind::Struct(id) => {
            let s = schema(*id)?;
            p.reborrow().init_struct_list(n, size(s));
            let mut list = struct_list::Builder::<RawStruct>::get_from_pointer(p, None)?;
            for (i, item) in items.iter().enumerate() {
                // a missing record travels as an empty struct, which reads back as missing
                if item.is_nil() && s.name != PLAIN {
                    continue;
                }
                write_struct_into(list.reborrow().get(i as u32).0, s, item)?;
            }
        }
        other => {
            return Err(Error::encoding(format!(
                "lists of {other:?} are not supported"
            )));
        }
    }
    Ok(())
}

fn plain_field<'s>(s: &'s StructSchema, name: &str) -> &'s Field {
    s.field(name)
        .unwrap_or_else(|| panic!("core.capnp:Value has no field {name}"))
}

/// Writes an open-shaped value into a `Value` struct.
fn write_plain(mut b: StructBuilder<'_>, s: &StructSchema, v: &Value) -> Result<()> {
    let field = match v {
        Value::Nil => "null",
        Value::Boolean(_) => "bool",
        Value::Integer(_) => "int",
        Value::F32(_) | Value::F64(_) => "float",
        Value::String(_) => "text",
        Value::Binary(_) => "data",
        Value::Array(_) => "list",
        Value::Map(_) => "map",
        Value::Ext(..) => return Err(Error::encoding("extension values cannot be sent")),
    };
    let f = plain_field(s, field);
    if let Value::Map(entries) = v {
        select(&b, s, f);
        let entry = match &f.kind {
            Kind::List(e) => match **e {
                Kind::Struct(id) => schema(id)?,
                _ => return Err(malformed("Value.map")),
            },
            _ => return Err(malformed("Value.map")),
        };
        let mut p = b.reborrow().get_pointer_field(f.offset as usize);
        p.reborrow()
            .init_struct_list(entries.len() as u32, size(entry));
        let mut list = struct_list::Builder::<RawStruct>::get_from_pointer(p, None)?;
        let (key, value) = (plain_field(entry, "key"), plain_field(entry, "value"));
        for (i, (k, item)) in entries.iter().enumerate() {
            let mut element = list.reborrow().get(i as u32).0;
            let k = match k {
                Value::String(_) => k.clone(),
                other => Value::from(other.to_string()),
            };
            write_field(&mut element, entry, key, &k)?;
            let inner = element
                .reborrow()
                .get_pointer_field(value.offset as usize)
                .init_struct(size(s));
            write_plain(inner, s, item)?;
        }
        return Ok(());
    }
    if let Value::Array(items) = v {
        select(&b, s, f);
        let mut p = b.reborrow().get_pointer_field(f.offset as usize);
        p.reborrow().init_struct_list(items.len() as u32, size(s));
        let mut list = struct_list::Builder::<RawStruct>::get_from_pointer(p, None)?;
        for (i, item) in items.iter().enumerate() {
            write_plain(list.reborrow().get(i as u32).0, s, item)?;
        }
        return Ok(());
    }
    write_field(&mut b, s, f, v)
}

/// Reads the struct at a pointer as a map (`Nil` when the pointer is null).
pub(crate) fn read_root(p: PointerReader<'_>, s: &StructSchema) -> Result<Value> {
    if p.is_null() {
        return Ok(Value::Nil);
    }
    read_struct_value(p.get_struct(None)?, s)
}

fn is_empty_struct(r: &StructReader<'_>, s: &StructSchema) -> bool {
    let data_empty = (0..s.data_words as usize * 8).all(|i| r.get_data_field::<u8>(i) == 0);
    data_empty && (0..s.pointers).all(|i| r.is_pointer_field_null(i as usize))
}

fn which(r: &StructReader<'_>, s: &StructSchema) -> Option<u16> {
    s.discriminant_offset
        .map(|o| r.get_data_field::<u16>(o as usize))
}

fn read_struct_value(r: StructReader<'_>, s: &StructSchema) -> Result<Value> {
    match s.name.as_str() {
        UUID => {
            let hi = r.get_data_field::<u64>(s.field("hi").unwrap().offset as usize);
            let lo = r.get_data_field::<u64>(s.field("lo").unwrap().offset as usize);
            Ok(Value::from(uuid::Uuid::from_u64_pair(hi, lo).to_string()))
        }
        TYPED_KEY => {
            let algorithm = r
                .get_pointer_field(s.field("algorithm").unwrap().offset as usize)
                .get_text(None)?;
            let raw = r
                .get_pointer_field(s.field("raw").unwrap().offset as usize)
                .get_data(None)?;
            Ok(Value::from(format!(
                "{}:{}",
                algorithm.to_str().map_err(|_| malformed("text"))?,
                b64(raw)
            )))
        }
        PLAIN => read_plain(r, s),
        _ => read_struct(r, s),
    }
}

/// Reads a struct as a map with snake case keys, leaving out unset fields.
pub(crate) fn read_struct(r: StructReader<'_>, s: &StructSchema) -> Result<Value> {
    let active = which(&r, s);
    let mut out = Vec::with_capacity(s.fields.len());
    for f in &s.fields {
        if s.is_presence(f) {
            continue;
        }
        if f.discriminant.is_some() && f.discriminant != active {
            continue;
        }
        // The items of one of several types are the struct's union of lists
        let union_list = f.discriminant.is_some()
            && matches!(&f.kind, Kind::List(e) if matches!(**e, Kind::Struct(_)));
        if let Some(presence) = s.presence(f)
            && !r.get_bool_field(presence.offset as usize)
        {
            continue;
        }
        if let Some(value) = read_field(&r, f)? {
            out.push((
                Value::from(if union_list {
                    "items".to_owned()
                } else {
                    snake(&f.name)
                }),
                value,
            ));
        }
    }
    Ok(Value::Map(out))
}

fn read_field(r: &StructReader<'_>, f: &Field) -> Result<Option<Value>> {
    let o = f.offset as usize;
    let d = f.default;
    Ok(Some(match &f.kind {
        Kind::Void => return Ok(None),
        Kind::Bool => Value::from(r.get_bool_field_mask(o, d != 0)),
        Kind::Int8 => Value::from(r.get_data_field_mask::<i8>(o, d as i8)),
        Kind::Int16 => Value::from(r.get_data_field_mask::<i16>(o, d as i16)),
        Kind::Int32 => Value::from(r.get_data_field_mask::<i32>(o, d as i32)),
        Kind::Int64 => Value::from(r.get_data_field_mask::<i64>(o, d as i64)),
        Kind::UInt8 => Value::from(r.get_data_field_mask::<u8>(o, d as u8)),
        Kind::UInt16 => Value::from(r.get_data_field_mask::<u16>(o, d as u16)),
        Kind::UInt32 => Value::from(r.get_data_field_mask::<u32>(o, d as u32)),
        Kind::UInt64 => Value::from(r.get_data_field_mask::<u64>(o, d)),
        Kind::Float32 => Value::F32(r.get_data_field_mask::<f32>(o, d as u32)),
        Kind::Float64 => Value::F64(r.get_data_field_mask::<f64>(o, d)),
        Kind::Enum(id) => enum_name(*id, r.get_data_field_mask::<u16>(o, d as u16))?,
        Kind::Group(id) => read_struct(*r, schema(*id)?)?,
        Kind::Interface(_) => return Ok(None),
        Kind::AnyPointer if r.is_pointer_field_null(o) => return Ok(None),
        Kind::AnyPointer => Value::Ext(CAPABILITY, vec![]),
        kind => {
            let p = r.get_pointer_field(o);
            if p.is_null() {
                return Ok(None);
            }
            read_pointer(p, kind)?
        }
    }))
}

fn read_pointer(p: PointerReader<'_>, kind: &Kind) -> Result<Value> {
    Ok(match kind {
        Kind::Text => Value::from(
            p.get_text(None)?
                .to_str()
                .map_err(|_| malformed("text is not UTF-8"))?,
        ),
        Kind::Data => Value::Binary(p.get_data(None)?.to_vec()),
        Kind::Struct(id) => read_struct_value(p.get_struct(None)?, schema(*id)?)?,
        Kind::List(element) => read_list(p, element)?,
        other => {
            return Err(Error::encoding(format!(
                "cannot read {other:?} at a pointer"
            )));
        }
    })
}

fn read_list(p: PointerReader<'_>, element: &Kind) -> Result<Value> {
    macro_rules! primitives {
        ($t:ty, $conv:expr) => {{
            let list = primitive_list::Reader::<$t>::get_from_pointer(&p, None)?;
            (0..list.len())
                .map(|i| $conv(list.get(i)))
                .collect::<Result<Vec<Value>>>()?
        }};
    }
    let items: Vec<Value> = match element {
        Kind::Bool => primitives!(bool, |v: bool| Ok(Value::from(v))),
        Kind::Int8 => primitives!(i8, |v: i8| Ok(Value::from(v))),
        Kind::Int16 => primitives!(i16, |v: i16| Ok(Value::from(v))),
        Kind::Int32 => primitives!(i32, |v: i32| Ok(Value::from(v))),
        Kind::Int64 => primitives!(i64, |v: i64| Ok(Value::from(v))),
        Kind::UInt8 => primitives!(u8, |v: u8| Ok(Value::from(v))),
        Kind::UInt16 => primitives!(u16, |v: u16| Ok(Value::from(v))),
        Kind::UInt32 => primitives!(u32, |v: u32| Ok(Value::from(v))),
        Kind::UInt64 => primitives!(u64, |v: u64| Ok(Value::from(v))),
        Kind::Float32 => primitives!(f32, |v: f32| Ok(Value::F32(v))),
        Kind::Float64 => primitives!(f64, |v: f64| Ok(Value::F64(v))),
        Kind::Enum(id) => primitives!(u16, |v: u16| enum_name(*id, v)),
        Kind::Text => {
            let list = text_list::Reader::get_from_pointer(&p, None)?;
            let mut out = Vec::with_capacity(list.len() as usize);
            for i in 0..list.len() {
                out.push(Value::from(
                    list.get(i)?
                        .to_str()
                        .map_err(|_| malformed("text is not UTF-8"))?,
                ));
            }
            out
        }
        Kind::Data => {
            let list = data_list::Reader::get_from_pointer(&p, None)?;
            let mut out = Vec::with_capacity(list.len() as usize);
            for i in 0..list.len() {
                out.push(Value::Binary(list.get(i)?.to_vec()));
            }
            out
        }
        Kind::Struct(id) => {
            let s = schema(*id)?;
            let list = struct_list::Reader::<RawStruct>::get_from_pointer(&p, None)?;
            if is_map_entry(s) {
                let (key, value) = (s.field("key").unwrap(), s.field("value").unwrap());
                let presence = s.field("hasValue");
                let mut map = Vec::with_capacity(list.len() as usize);
                for i in 0..list.len() {
                    let entry = list.get(i).0;
                    let k = read_field(&entry, key)?.unwrap_or(Value::Nil);
                    let present = presence.map_or_else(
                        || {
                            !entry.is_pointer_field_null(value.offset as usize)
                                || value.kind.is_data()
                        },
                        |f| entry.get_bool_field(f.offset as usize),
                    );
                    let v = if present {
                        read_field(&entry, value)?.unwrap_or(Value::Nil)
                    } else {
                        Value::Nil
                    };
                    map.push((k, v));
                }
                return Ok(Value::Map(map));
            }
            let nullable = !matches!(s.name.as_str(), UUID | PLAIN | TYPED_KEY);
            let mut out = Vec::with_capacity(list.len() as usize);
            for i in 0..list.len() {
                let element = list.get(i).0;
                out.push(if nullable && is_empty_struct(&element, s) {
                    Value::Nil
                } else {
                    read_struct_value(element, s)?
                });
            }
            out
        }
        other => {
            return Err(Error::encoding(format!(
                "lists of {other:?} are not supported"
            )));
        }
    };
    Ok(Value::Array(items))
}

/// Reads an open-shaped value. Binary values stay binary.
fn read_plain(r: StructReader<'_>, s: &StructSchema) -> Result<Value> {
    let active = which(&r, s).unwrap_or(0);
    let f = s
        .fields
        .iter()
        .find(|f| f.discriminant == Some(active))
        .ok_or_else(|| malformed(format!("unknown value type {active}")))?;
    match f.name.as_str() {
        "null" => Ok(Value::Nil),
        "list" => {
            let p = r.get_pointer_field(f.offset as usize);
            if p.is_null() {
                return Ok(Value::Array(vec![]));
            }
            let list = struct_list::Reader::<RawStruct>::get_from_pointer(&p, None)?;
            (0..list.len())
                .map(|i| read_plain(list.get(i).0, s))
                .collect::<Result<Vec<_>>>()
                .map(Value::Array)
        }
        "map" => {
            let p = r.get_pointer_field(f.offset as usize);
            if p.is_null() {
                return Ok(Value::Map(vec![]));
            }
            let entry = match &f.kind {
                Kind::List(e) => match **e {
                    Kind::Struct(id) => schema(id)?,
                    _ => return Err(malformed("Value.map")),
                },
                _ => return Err(malformed("Value.map")),
            };
            let (key, value) = (plain_field(entry, "key"), plain_field(entry, "value"));
            let list = struct_list::Reader::<RawStruct>::get_from_pointer(&p, None)?;
            let mut map = Vec::with_capacity(list.len() as usize);
            for i in 0..list.len() {
                let element = list.get(i).0;
                let k = read_field(&element, key)?.unwrap_or_else(|| Value::from(""));
                let inner = element.get_pointer_field(value.offset as usize);
                let v = if inner.is_null() {
                    Value::Nil
                } else {
                    read_plain(inner.get_struct(None)?, s)?
                };
                map.push((k, v));
            }
            Ok(Value::Map(map))
        }
        "text" | "data" => Ok(read_field(&r, f)?.unwrap_or_else(|| {
            if f.name == "text" {
                Value::from("")
            } else {
                Value::Binary(vec![])
            }
        })),
        _ => Ok(read_field(&r, f)?.unwrap_or(Value::Nil)),
    }
}
