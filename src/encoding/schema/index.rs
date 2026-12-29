//! The compiled schemas (`schemas.bin`, a `CodeGeneratorRequest` written by `capnp compile -o-` at build time):
//! structs, enums and the RPC interfaces' methods, read once.

use capnp::schema_capnp::{field, node, type_, value};
use std::collections::HashMap;
use std::sync::LazyLock;

static SCHEMAS: LazyLock<Schemas> =
    LazyLock::new(|| Schemas::load(include_bytes!(concat!(env!("OUT_DIR"), "/schemas.bin"))));

/// Every schema node, loaded once from the compiled schemas.
pub(crate) fn schemas() -> &'static Schemas {
    &SCHEMAS
}

/// The type of a field or list element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Kind {
    Void,
    Bool,
    Int8,
    Int16,
    Int32,
    Int64,
    UInt8,
    UInt16,
    UInt32,
    UInt64,
    Float32,
    Float64,
    Text,
    Data,
    List(Box<Kind>),
    Enum(u64),
    Struct(u64),
    Group(u64),
    Interface(u64),
    AnyPointer,
}

impl Kind {
    /// Whether it lives in the data section (and so has no null).
    pub(crate) fn is_data(&self) -> bool {
        !matches!(
            self,
            Kind::Text
                | Kind::Data
                | Kind::List(_)
                | Kind::Struct(_)
                | Kind::Group(_)
                | Kind::Interface(_)
                | Kind::AnyPointer
        )
    }
}

/// A field of a struct.
#[derive(Debug, Clone)]
pub(crate) struct Field {
    pub name: String,
    pub kind: Kind,
    /// In units of the field's size (data fields) or pointers.
    pub offset: u32,
    /// The union member's discriminant.
    pub discriminant: Option<u16>,
    /// The default's bits (data fields).
    pub default: u64,
}

/// A struct node: its fields, unions and sizes.
#[derive(Debug, Clone)]
pub(crate) struct StructSchema {
    pub name: String,
    pub data_words: u16,
    pub pointers: u16,
    /// Where the union's discriminant sits in the data section, in 16-bit units.
    pub discriminant_offset: Option<u32>,
    pub fields: Vec<Field>,
}

impl StructSchema {
    /// A field by name.
    pub(crate) fn field(&self, name: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.name == name)
    }

    /// The Bool field telling whether a nullable data field is set (`hasX`).
    pub(crate) fn presence(&self, field: &Field) -> Option<&Field> {
        if !field.kind.is_data() || field.discriminant.is_some() {
            return None;
        }
        let mut name = String::with_capacity(field.name.len() + 3);
        name.push_str("has");
        let mut chars = field.name.chars();
        if let Some(c) = chars.next() {
            name.extend(c.to_uppercase());
        }
        name.push_str(chars.as_str());
        self.field(&name).filter(|f| f.kind == Kind::Bool)
    }

    /// Whether a field is the presence flag of another.
    pub(crate) fn is_presence(&self, field: &Field) -> bool {
        field.kind == Kind::Bool
            && field.name.strip_prefix("has").is_some_and(|rest| {
                self.fields.iter().any(|other| {
                    other.kind.is_data()
                        && other.discriminant.is_none()
                        && other.name.len() == rest.len()
                        && other.name.chars().next().map(|c| c.to_ascii_uppercase())
                            == rest.chars().next()
                        && other.name[1..] == rest[1..]
                })
            })
    }
}

/// An enum: its enumerants by ordinal.
#[derive(Debug, Clone)]
pub(crate) struct EnumSchema {
    pub name: String,
    pub enumerants: Vec<String>,
}

/// A method of a function set.
#[derive(Debug, Clone)]
pub struct Method {
    /// The wire name, unique across the protocol.
    pub name: String,
    /// The interface of its function set ([`crate::protocol::interface`]).
    pub interface: u64,
    /// Its number in the interface.
    pub ordinal: u16,
    pub(crate) params: u64,
    pub(crate) results: u64,
}

impl Method {
    /// The name of its function set.
    #[must_use]
    pub fn function_set(&self) -> &'static str {
        crate::protocol::interface::FUNCTION_SETS
            .iter()
            .find(|(_, i)| *i == self.interface)
            .map_or("unknown", |(name, _)| name)
    }
}

/// Everything the schemas define that the codec reads.
#[derive(Debug)]
pub(crate) struct Schemas {
    structs: HashMap<u64, StructSchema>,
    by_name: HashMap<String, u64>,
    enums: HashMap<u64, EnumSchema>,
    methods: HashMap<String, Method>,
    ordinals: HashMap<(u64, u16), String>,
}

impl Schemas {
    fn load(bytes: &[u8]) -> Self {
        let options = capnp::message::ReaderOptions {
            traversal_limit_in_words: Some(bytes.len() / 2 + 1024),
            nesting_limit: 64,
        };
        let message = capnp::serialize::read_message(&mut &bytes[..], options)
            .expect("schemas.bin is not a Cap'n Proto message");
        let request: capnp::schema_capnp::code_generator_request::Reader =
            message.get_root().expect("schemas.bin holds no request");
        let mut schemas = Schemas {
            structs: HashMap::new(),
            by_name: HashMap::new(),
            enums: HashMap::new(),
            methods: HashMap::new(),
            ordinals: HashMap::new(),
        };
        for node in request.get_nodes().expect("schemas.bin holds no nodes") {
            let id = node.get_id();
            let name = node
                .get_display_name()
                .ok()
                .and_then(|n| n.to_str().ok())
                .unwrap_or_default()
                .to_owned();
            match node.which().expect("unknown schema node") {
                node::Struct(s) if !node.get_is_generic() => {
                    let fields = s.get_fields().unwrap().iter().map(read_field).collect();
                    schemas.by_name.insert(name.clone(), id);
                    schemas.structs.insert(
                        id,
                        StructSchema {
                            name,
                            data_words: s.get_data_word_count(),
                            pointers: s.get_pointer_count(),
                            discriminant_offset: (s.get_discriminant_count() > 0)
                                .then(|| s.get_discriminant_offset()),
                            fields,
                        },
                    );
                }
                node::Enum(e) => {
                    let enumerants = e
                        .get_enumerants()
                        .unwrap()
                        .iter()
                        .map(|e| e.get_name().unwrap().to_str().unwrap().to_owned())
                        .collect();
                    schemas.enums.insert(id, EnumSchema { name, enumerants });
                }
                node::Interface(i) => {
                    for (ordinal, method) in i.get_methods().unwrap().iter().enumerate() {
                        let method_name = method.get_name().unwrap().to_str().unwrap().to_owned();
                        let entry = Method {
                            name: method_name.clone(),
                            interface: id,
                            ordinal: ordinal as u16,
                            params: method.get_param_struct_type(),
                            results: method.get_result_struct_type(),
                        };
                        // Only the function sets' methods are called by name; theirs are unique across the protocol
                        if (crate::protocol::interface::CORE..=crate::protocol::interface::P2P)
                            .contains(&id)
                        {
                            schemas
                                .ordinals
                                .insert((id, ordinal as u16), method_name.clone());
                            assert!(
                                schemas.methods.insert(method_name, entry).is_none(),
                                "duplicate method name in the schemas"
                            );
                        }
                    }
                }
                _ => {}
            }
        }
        schemas
    }

    /// A struct by id.
    pub(crate) fn by_id(&self, id: u64) -> Option<&StructSchema> {
        self.structs.get(&id)
    }

    /// A struct by its display name, `file.capnp:Name`.
    pub(crate) fn by_name(&self, name: &str) -> Option<&StructSchema> {
        self.by_name.get(name).and_then(|id| self.structs.get(id))
    }

    /// Every enum with its id.
    #[cfg(test)]
    pub(crate) fn enums(&self) -> impl Iterator<Item = (u64, &EnumSchema)> {
        self.enums.iter().map(|(id, e)| (*id, e))
    }

    /// An enum by id.
    pub(crate) fn enum_by_id(&self, id: u64) -> Option<&EnumSchema> {
        self.enums.get(&id)
    }

    /// The methods of every function set.
    pub(crate) fn methods(&self) -> impl Iterator<Item = &Method> {
        self.methods.values()
    }

    /// The method of an interface at a number.
    pub(crate) fn method_at(&self, interface: u64, ordinal: u16) -> Option<&Method> {
        self.ordinals
            .get(&(interface, ordinal))
            .and_then(|name| self.methods.get(name))
    }

    /// A method of a function set by name.
    pub(crate) fn method(&self, name: &str) -> Option<&Method> {
        self.methods.get(name)
    }
}

fn read_field(f: field::Reader) -> Field {
    let name = f.get_name().unwrap().to_str().unwrap().to_owned();
    let discriminant =
        (f.get_discriminant_value() != field::NO_DISCRIMINANT).then(|| f.get_discriminant_value());
    match f.which().unwrap() {
        field::Group(g) => Field {
            name,
            kind: Kind::Group(g.get_type_id()),
            offset: 0,
            discriminant,
            default: 0,
        },
        field::Slot(slot) => {
            let kind = read_type(slot.get_type().unwrap());
            let default = if kind.is_data() {
                slot.get_default_value().map(default_bits).unwrap_or(0)
            } else {
                0
            };
            Field {
                name,
                kind,
                offset: slot.get_offset(),
                discriminant,
                default,
            }
        }
    }
}

fn read_type(t: type_::Reader) -> Kind {
    match t.which().unwrap() {
        type_::Void(()) => Kind::Void,
        type_::Bool(()) => Kind::Bool,
        type_::Int8(()) => Kind::Int8,
        type_::Int16(()) => Kind::Int16,
        type_::Int32(()) => Kind::Int32,
        type_::Int64(()) => Kind::Int64,
        type_::Uint8(()) => Kind::UInt8,
        type_::Uint16(()) => Kind::UInt16,
        type_::Uint32(()) => Kind::UInt32,
        type_::Uint64(()) => Kind::UInt64,
        type_::Float32(()) => Kind::Float32,
        type_::Float64(()) => Kind::Float64,
        type_::Text(()) => Kind::Text,
        type_::Data(()) => Kind::Data,
        type_::List(l) => Kind::List(Box::new(read_type(l.get_element_type().unwrap()))),
        type_::Enum(e) => Kind::Enum(e.get_type_id()),
        type_::Struct(s) => Kind::Struct(s.get_type_id()),
        type_::Interface(i) => Kind::Interface(i.get_type_id()),
        type_::AnyPointer(_) => Kind::AnyPointer,
    }
}

fn default_bits(v: value::Reader) -> u64 {
    match v.which() {
        Ok(value::Bool(b)) => b as u64,
        Ok(value::Int8(n)) => n as u8 as u64,
        Ok(value::Int16(n)) => n as u16 as u64,
        Ok(value::Int32(n)) => n as u32 as u64,
        Ok(value::Int64(n)) => n as u64,
        Ok(value::Uint8(n)) => n as u64,
        Ok(value::Uint16(n)) => n as u64,
        Ok(value::Uint32(n)) => n as u64,
        Ok(value::Uint64(n)) => n,
        Ok(value::Float32(f)) => f.to_bits() as u64,
        Ok(value::Float64(f)) => f.to_bits(),
        Ok(value::Enum(n)) => n as u64,
        _ => 0,
    }
}
