//! The data plane: chunk transfers over HTTP, with progress.

use super::{CHUNK_TIMEOUT, Files, FilesState, PARALLEL_CHUNKS};
use crate::SocialboxClient;
use crate::client::Hold;
use crate::crypto::{TicketRequest, hash, ticket_id};
use crate::encoding::b64;
use crate::error::{Error, Result, StandardError};
use crate::locks::Lock;
use crate::objects::{FileReference, Transfer};
use crate::protocol::mode;
use crate::protocol::{ServerProperty, TransportType, header, now_ms};
use crate::transport::{
    HttpRequest, HttpResponse, HttpTransport, MAX_ERROR_BODY, Method, require_success,
};
use std::collections::BTreeMap;
use std::sync::Mutex;
use uuid::Uuid;

/// The last request number of every live ticket, by ticket id, with the ticket's expiry. A server takes a number once,
/// so the count outlives any one data client.
static NUMBERS: Mutex<BTreeMap<[u8; 16], (i64, i64)>> = Mutex::new(BTreeMap::new());

fn next_number(transfer: &Transfer) -> i64 {
    let mut numbers = NUMBERS.locked();
    let now = now_ms();
    numbers.retain(|_, (_, expires)| *expires > now);
    let entry = numbers.entry(ticket_id(&transfer.ticket));
    let entry = entry.or_insert((0, transfer.expires));
    entry.0 += 1;
    entry.0
}

/// The data plane of a server (directly or through the proxy tunnel), at most `max_transfers` chunks at once.
#[derive(Debug, Clone)]
pub struct DataTransferClient {
    pub(super) http: HttpTransport,
    pub(super) slots: std::sync::Arc<tokio::sync::Semaphore>,
    pub(super) width: usize,
    pub(super) store: Option<std::sync::Arc<super::ChunkStore>>,
}

impl DataTransferClient {
    /// A data client of a connected client's server.
    ///
    /// # Errors
    ///
    /// Fails when the client is not connected, or its server does not run the data plane.
    pub fn of(client: &SocialboxClient) -> Result<Self> {
        let server = client
            .server()
            .ok_or_else(|| Error::protocol(StandardError::ServerUnavailable, "not connected"))?;
        // The data plane follows the RPC transport: over HTTP/3 transfers share one connection's streams, over HTTP/1.1
        // each takes a connection. A tunnel always uses HTTP/1.1
        let http = match client.tunnel() {
            Some(tunnel) => HttpTransport::with_factory(tunnel, client.timeout())?,
            None if client.transport_type() == TransportType::Http3 => HttpTransport::new_http3(
                &server.record.endpoint(TransportType::Http3),
                client.timeout(),
            )?,
            None => HttpTransport::new(
                &server.record.endpoint(TransportType::Http),
                client.timeout(),
            )?,
        };
        let http = client.counted(http);
        let slots = (server.info.property(ServerProperty::MAX_TRANSFERS) as usize).max(1);
        Ok(Self {
            http,
            slots: std::sync::Arc::new(tokio::sync::Semaphore::new(slots)),
            width: slots.min(PARALLEL_CHUNKS),
            store: client.inner.chunk_store.clone(),
        })
    }

    /// How many chunks one transfer keeps in flight: the server's `max_transfers`, at most `PARALLEL_CHUNKS`. Every
    /// transfer shares the same slots, so several at once never pass `max_transfers` together.
    #[must_use]
    pub fn width(&self) -> usize {
        self.width
    }

    async fn request(
        &self,
        method: Method,
        transfer: &Transfer,
        index: i64,
        body: Vec<u8>,
        max_body: usize,
    ) -> Result<HttpResponse> {
        let number = next_number(transfer);
        let body_hash = hash(&body);
        let mode = mode::DATA;
        let proof = TicketRequest {
            method: method.as_str(),
            mode,
            path: "/",
            number,
            chunk: index,
            range: "",
            length: body.len() as i64,
            body_hash: &body_hash,
        }
        .proof(&transfer.ticket);
        let mut headers = vec![
            (header::TICKET, b64(&ticket_id(&transfer.ticket))),
            (header::REQUEST, number.to_string()),
            (header::PROOF, b64(&proof)),
            (header::CHUNK, index.to_string()),
        ];
        if !body.is_empty() {
            headers.push((header::BODY_HASH, b64(&body_hash)));
        }
        self.http
            .execute(HttpRequest {
                mode: Some(mode),
                headers: &headers,
                body,
                max_body,
                ..HttpRequest::new(method, "/", CHUNK_TIMEOUT)
            })
            .await
    }

    /// Stores a sealed chunk; `false` when the server already had it.
    ///
    /// # Errors
    ///
    /// Fails with the server's refusal, or when the request fails or times out.
    pub async fn put(&self, transfer: &Transfer, index: i64, sealed: Vec<u8>) -> Result<bool> {
        let _slot = self.slots.acquire().await.map_err(|_| Error::Closed)?;
        let response = self
            .request(Method::PUT, transfer, index, sealed, MAX_ERROR_BODY)
            .await?;
        match response.status {
            201 => Ok(true),
            200 => Ok(false),
            _ => require_success(response, true).map(|_| false),
        }
    }

    /// Reads a sealed chunk of at most `max_size` bytes.
    ///
    /// # Errors
    ///
    /// Fails with the server's refusal, or when the request fails, times out, or returns more than `max_size` bytes.
    pub async fn get(&self, transfer: &Transfer, index: i64, max_size: i64) -> Result<Vec<u8>> {
        let _slot = self.slots.acquire().await.map_err(|_| Error::Closed)?;
        // A chunk is read up to the largest size the file's shape allows, an error body up to its own cap
        let cap = (max_size.max(0) as usize).max(MAX_ERROR_BODY);
        let response = self
            .request(Method::GET, transfer, index, Vec::new(), cap)
            .await?;
        let body = require_success(response, true)?;
        if body.len() as i64 > max_size {
            return Err(Error::protocol(
                StandardError::ServerUnavailable,
                "the server sent a chunk larger than the file's shape allows",
            ));
        }
        Ok(body)
    }
}

/// A file moving to or from the server, as far as it got.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferProgress {
    /// The file's UUID.
    pub file_uuid: Uuid,
    /// The file's name.
    pub name: String,
    /// `true` for an upload, `false` for a download.
    pub upload: bool,
    /// Plaintext bytes moved so far.
    pub done: i64,
    /// The file's plaintext size, in bytes.
    pub total: i64,
}

/// Takes a transfer out of the list when it ends, however it ends.
pub(super) struct Tracked<'a> {
    pub(super) state: &'a FilesState,
    pub(super) file_uuid: Uuid,
    /// Tickets are bound to the session.
    _hold: Hold,
}

impl Tracked<'_> {
    pub(super) fn advance(&self, bytes: i64) {
        if let Some(t) = self.state.transfers.locked().get_mut(&self.file_uuid) {
            t.done = (t.done + bytes).min(t.total);
        }
    }
}

impl Drop for Tracked<'_> {
    fn drop(&mut self) {
        self.state.transfers.locked().remove(&self.file_uuid);
    }
}

impl<'a> Files<'a> {
    /// The `/data` plane of this client's server.
    ///
    /// # Errors
    ///
    /// Fails as [`DataTransferClient::of`] does.
    pub fn data(&self) -> Result<DataTransferClient> {
        let mut data = self.client.inner.files.data.locked();
        if let Some(d) = data.as_ref() {
            return Ok(d.clone());
        }
        let fresh = DataTransferClient::of(self.client)?;
        *data = Some(fresh.clone());
        Ok(fresh)
    }

    /// The uploads and downloads running now, with how far each got.
    #[must_use]
    pub fn transfers(&self) -> Vec<TransferProgress> {
        self.client
            .inner
            .files
            .transfers
            .locked()
            .values()
            .cloned()
            .collect()
    }

    pub(super) fn track(&self, reference: &FileReference, upload: bool, done: i64) -> Tracked<'_> {
        let state = &self.client.inner.files;
        let progress = TransferProgress {
            file_uuid: reference.file_uuid,
            name: reference.name.clone(),
            upload,
            done: done.min(reference.size),
            total: reference.size,
        };
        state
            .transfers
            .locked()
            .insert(reference.file_uuid, progress);
        Tracked {
            state,
            file_uuid: reference.file_uuid,
            _hold: self.client.hold(),
        }
    }

    /// Forgets the data client (a reconnect may change the endpoint).
    pub fn close_data(&self) {
        *self.client.inner.files.data.locked() = None;
    }
}
