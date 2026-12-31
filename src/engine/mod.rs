//! An app makes clients (one account each) on a [`ClientManager`], sends them [`Request`]s and reads [`Response`]s,
//! which carry both answers and pushed updates. The engine owns every client's state and keeps it in one data
//! directory, in Socialbox's own sealed files.
//!
//! ```no_run
//! use rsocialbox::engine::{ClientManager, DeviceKey, Parameters, Request};
//!
//! # async fn run() {
//! let manager = ClientManager::new(tokio::runtime::Handle::current());
//! let client = manager.create_client_id();
//! manager.send(
//!     client,
//!     1,
//!     Request::SetParameters(Parameters {
//!         data_directory: "data".into(),
//!         device_key: DeviceKey::Passphrase { passphrase: "correct horse".into() },
//!         client_name: "example".into(),
//!         client_version: "1.0".into(),
//!     }),
//! );
//! while let Some(response) = manager.next().await {
//!     // request_id 0 is an update, such as Object::UpdateAccountState
//!     println!("{} {:?}", response.request_id, response.object);
//! }
//! # }
//! ```

mod actor;
pub mod api;
mod messaging;
mod store;

pub use api::*;

use crate::encoding::{Encoding, decode_typed};
use crate::locks::Lock;
use actor::{Actor, Message};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use store::Store;
use tokio::runtime::Handle;
use tokio::sync::mpsc;

/// What the manager and its clients' actors share.
pub(crate) struct Shared {
    next_id: AtomicU32,
    clients: Mutex<HashMap<ClientId, mpsc::UnboundedSender<Message>>>,
    responses: mpsc::UnboundedSender<Response>,
    stores: Mutex<HashMap<PathBuf, Weak<Store>>>,
}

impl Shared {
    /// The data directory's store, shared by every client that has it open. The key is checked each time.
    fn open_store(&self, directory: &Path, key: &DeviceKey) -> crate::Result<Arc<Store>> {
        let mut stores = self.stores.locked();
        let opened = Store::open(directory, key)?;
        if let Some(store) = stores.get(directory).and_then(Weak::upgrade) {
            return Ok(store);
        }
        let store = Arc::new(opened);
        stores.retain(|_, s| s.strong_count() > 0);
        stores.insert(directory.to_owned(), Arc::downgrade(&store));
        Ok(store)
    }
}

/// Makes clients and carries their requests and responses. One serves every account of an app.
pub struct ClientManager {
    shared: Arc<Shared>,
    responses: tokio::sync::Mutex<mpsc::UnboundedReceiver<Response>>,
    runtime: Handle,
}

impl std::fmt::Debug for ClientManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientManager").finish_non_exhaustive()
    }
}

impl ClientManager {
    /// A manager whose clients run on the runtime.
    #[must_use]
    pub fn new(runtime: Handle) -> Self {
        let (responses, received) = mpsc::unbounded_channel();
        let shared = Arc::new(Shared {
            next_id: AtomicU32::new(1),
            clients: Mutex::default(),
            responses,
            stores: Mutex::default(),
        });
        Self {
            shared,
            responses: tokio::sync::Mutex::new(received),
            runtime,
        }
    }

    /// A new client. Its first update is [`AccountState::WaitParameters`].
    pub fn create_client_id(&self) -> ClientId {
        let id = self.shared.next_id.fetch_add(1, Ordering::Relaxed);
        let (inbox, messages) = mpsc::unbounded_channel();
        self.shared.clients.locked().insert(id, inbox.clone());
        self.runtime
            .spawn(Actor::new(id, self.shared.clone(), inbox).run(messages));
        id
    }

    /// Sends a request. Its answer comes back with the same `request_id`, which should not be 0.
    pub fn send(&self, client_id: ClientId, request_id: RequestId, request: Request) {
        let sent = self
            .shared
            .clients
            .locked()
            .get(&client_id)
            .map(|inbox| inbox.send(Message::Request(request_id, request)).is_ok());
        if sent != Some(true) {
            let object = Object::Error {
                code: -1,
                message: format!("there is no client {client_id}, or it is closed"),
            };
            let _ = self.shared.responses.send(Response {
                client_id,
                request_id,
                object,
            });
        }
    }

    /// Sends a request in its JSON form, where bytes are unpadded base64url. One that cannot be read is answered with
    /// [`Object::Error`].
    pub fn send_json(&self, client_id: ClientId, request_id: RequestId, request: &[u8]) {
        match decode_typed(Encoding::Json, request) {
            Ok(request) => self.send(client_id, request_id, request),
            Err(e) => {
                let _ = self.shared.responses.send(Response {
                    client_id,
                    request_id,
                    object: Object::error(&e),
                });
            }
        }
    }

    /// The next response or update.
    pub async fn next(&self) -> Option<Response> {
        self.responses.lock().await.recv().await
    }

    /// The next response or update, waiting up to `timeout`. Blocks, so call it outside the runtime's tasks.
    pub fn receive(&self, timeout: Duration) -> Option<Response> {
        self.runtime.block_on(async {
            tokio::time::timeout(timeout, self.next())
                .await
                .ok()
                .flatten()
        })
    }
}
