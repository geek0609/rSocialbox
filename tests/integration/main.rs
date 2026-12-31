//! Integration tests against the Socialbox servers of `tests/servers` (coffee.com, teapot.com, milk.com and sugar.com on
//! localhost), which run the published image: `make docker-up`, then `make integration`.
//!
//! They are skipped unless `SOCIALBOX_DNS_MOCKS` names the DNS mock file, as `make integration` does.

mod accounts;
mod boards;
mod calls;
mod chats;
mod engine;
mod files;
mod mail;
mod servers;
mod spaces;
mod support;
mod sync;
