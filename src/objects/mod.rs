//! The protocol's objects, one module per family, each with its signing bytes and checks. Objects serialize to the
//! wire with [`crate::encoding`].
//!
//! ```
//! use rsocialbox::objects::{Address, PeerAddress};
//!
//! let alice = PeerAddress::parse("alice@coffee.com")?;
//! assert_eq!((alice.username(), alice.domain()), ("alice", "coffee.com"));
//! assert!(matches!(Address::parse("!news@coffee.com")?, Address::Space(_)));
//! # Ok::<(), rsocialbox::Error>(())
//! ```

/// An enum with wire names; `default X` makes unknown names decode as `X` (newer peers' values).
macro_rules! named_enum {
    ($(#[$meta:meta])* pub enum $name:ident { $($variant:ident = $wire:literal),* $(,)? } $(default $default:ident)?) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        #[allow(missing_docs)]
        pub enum $name {
            $($variant),*
        }

        impl $name {
            /// Every value.
            pub const ALL: &'static [$name] = &[$($name::$variant),*];

            /// The wire name.
            pub fn name(self) -> &'static str {
                match self {
                    $($name::$variant => $wire),*
                }
            }

            /// The value of a wire name.
            pub fn from_name(name: &str) -> Option<Self> {
                match name {
                    $($wire => Some($name::$variant),)*
                    _ => None,
                }
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.name())
            }
        }

        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.name())
            }
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let name = String::deserialize(deserializer)?;
                #[allow(unused_variables)]
                let fallback: Option<$name> = None;
                $(let fallback = Some($name::$default);)?
                $name::from_name(&name).or(fallback).ok_or_else(|| serde::de::Error::custom(format!("unknown {} {name}", stringify!($name))))
            }
        }
    };
}
pub(crate) use named_enum;

mod account;
mod address;
mod boards;
mod bots;
mod chats;
mod contacts;
mod core;
mod files;
mod inbox;
mod management;
pub mod markup;
mod p2p;
mod server;
mod signed;
mod spaces;
mod updates;
mod validate;

pub use account::*;
pub use address::*;
pub use boards::*;
pub use bots::*;
pub use chats::*;
pub use contacts::*;
pub use core::*;
pub use files::*;
pub use inbox::*;
pub use management::*;
pub use markup::TextFormat;
pub use p2p::*;
pub use server::*;
pub use signed::Signed;
pub use spaces::*;
pub use updates::*;
