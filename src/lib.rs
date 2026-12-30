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
//! - [`session`], [`rpc`], [`transport`] and [`resolver`]: envelopes and their keys, the Cap'n Proto RPC they carry,
//!   frames and HTTP, DNS and host key pins.
//! - [`client`]: the client and its function sets ([`SocialboxClient::inbox`], [`SocialboxClient::chats`], …), the
//!   outbox, the local history and bots.
//! - [`server`]: the server side of the handshake, sessions and method dispatch, without I/O or policy.
//! - [`engine`]: front that owns clients and keeps them in one data directory.
//!
//! # A client
//!
//! ```no_run
//! use rsocialbox::files::IdentityFile;
//! use rsocialbox::objects::PeerAddress;
//! use rsocialbox::SocialboxClient;
//! use rsocialbox::client::RecoveryCode;
//!
//! # async fn run() -> rsocialbox::Result<()> {
//! // A new account: the identity file holds the account key, so it is saved before anything else
//! let identity = IdentityFile::generate(PeerAddress::parse("alice@coffee.com")?);
//! identity.save("alice.sbkey".as_ref(), Some("passphrase"))?;
//! // Every account has a recovery key; its code is what the user writes down to get the account back
//! let code = RecoveryCode::generate();
//! println!("write this down: {code}");
//! let client = SocialboxClient::builder()
//!     .identity(identity)
//!     .recovery_key(code.public_key())
//!     .connect()
//!     .await?;
//! println!("signed in to {}", client.domain());
//! # Ok(())
//! # }
//! ```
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

pub mod client;
pub mod crypto;
pub mod encoding;
pub mod engine;
pub mod error;
pub mod files;
mod locks;
pub mod objects;
pub mod protocol;
pub mod resolver;
pub mod rpc;
pub mod server;
pub mod session;
pub mod transport;
pub mod verify;

pub use client::bot::{BotHandler, SocialboxBot};
pub use client::{AddressProbe, Builder, SocialboxClient};

/// A boxed, sendable future (used by the handler traits).
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;
pub use client::history::LocalHistory;
pub use error::{Error, Result, StandardError};
