//! # rsocialbox
//!
//! Socialbox, the federated, end-to-end encrypted messaging protocol, in one crate, including a full client.
//! This crate includes everything needed to be related to the protocol.
//!
//! # Parts
//!
//! - [`protocol`]: the version, constants, server properties, method names and wire enums.
//! - [`encoding`]: length-prefixed signing bytes, JSON, MessagePack and the Cap'n Proto codec.
//! - [`crypto`]: typed keys, ML-DSA-65 signatures, the `x25519-mlkem768` KEM, seals and the transparency log.
//! - [`objects`]: every protocol object, with its signing and checks.
//! - [`verify`]: replaying and checking account, space and relationship logs.
//! - [`files`]: sealed `SBOX` files (identity, session and bot keys), archives and portable files.
//! - [`session`], [`transport`] and [`resolver`]: envelopes and their keys, frames and HTTP, DNS and host key pins.
//! - [`server`]: the server side of the handshake, sessions and method dispatch, without I/O or policy.
//!
//! # A server
//!
//! A server registers one handler per method and passes the envelopes it receives to its sessions:
//!
//! ```
//! use rsocialbox::server::{Methods, Request};
//!
//! let methods = Methods::<()>::new()
//!     .on("ping", |_: Request<()>| async { Ok(true) })?;
//! # Ok::<(), rsocialbox::Error>(())
//! ```
//!
//! `tests/server.rs` builds a complete server on the public API: listeners, the handshake, sessions and pushes.

pub mod crypto;
pub mod encoding;
pub mod error;
pub mod files;
mod locks;
pub mod objects;
pub mod protocol;
pub mod resolver;
mod rpc;
pub mod server;
pub mod session;
pub mod transport;
pub mod verify;

/// A boxed, sendable future (used by the handler traits).
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;
pub use error::{Error, Result, StandardError};
