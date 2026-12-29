//! HTTP/3 over QUIC: the same requests as HTTP/1.1, on one connection whose streams carry requests in parallel. It
//! never falls back to TCP, so a network that blocks UDP fails the connect and the client moves on to its next
//! transport.

use super::http::HttpResponse;
use crate::error::{Error, Result, StandardError};
use bytes::{Buf, Bytes};
use http::{HeaderMap, Method};
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

type Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

/// An HTTP/3 client of one server (`https://host:port`), connecting on first use and again after the connection ends.
pub struct H3Client {
    host: String,
    port: u16,
    connect_timeout: Duration,
    endpoint: quinn::Endpoint,
    sender: Mutex<Option<Sender>>,
}

impl std::fmt::Debug for H3Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H3Client")
            .field("host", &self.host)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

fn failure(e: impl std::fmt::Display) -> Error {
    Error::protocol(
        StandardError::ServerUnavailable,
        format!("HTTP/3 request failed: {e}"),
    )
}

impl H3Client {
    /// A client of an `https://host:port` endpoint. HTTP/3 always runs over TLS.
    ///
    /// # Errors
    ///
    /// Fails when the endpoint is not `https://host:port`, or the QUIC endpoint cannot be set up.
    pub fn new(endpoint: &str, connect_timeout: Duration) -> Result<Self> {
        let authority = endpoint
            .strip_prefix("https://")
            .ok_or_else(|| {
                Error::invalid(format!("HTTP/3 needs an https endpoint, not '{endpoint}'"))
            })?
            .trim_end_matches('/');
        let bad_port = || Error::invalid(format!("bad port in '{endpoint}'"));
        let (host, port) = match authority
            .strip_prefix('[')
            .and_then(|rest| rest.split_once(']'))
        {
            Some((host, rest)) => (
                host.to_owned(),
                match rest.strip_prefix(':') {
                    Some(p) => p.parse().map_err(|_| bad_port())?,
                    None => 443,
                },
            ),
            None => match authority.rsplit_once(':') {
                Some((host, port)) => (host.to_owned(), port.parse().map_err(|_| bad_port())?),
                None => (authority.to_owned(), 443),
            },
        };

        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut tls = tokio_rustls::rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
            .map_err(|e| Error::invalid(e.to_string()))?;
        let mut endpoint = quinn::Endpoint::client(SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], 0)))
            .or_else(|_| quinn::Endpoint::client(SocketAddr::from(([0, 0, 0, 0], 0))))?;
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
        Ok(Self {
            host,
            port,
            connect_timeout,
            endpoint,
            sender: Mutex::new(None),
        })
    }

    async fn connect(&self) -> Result<Sender> {
        let target = (self.host.as_str(), self.port);
        let addresses: Vec<SocketAddr> = tokio::task::spawn_blocking({
            let (host, port) = (self.host.clone(), self.port);
            move || {
                (host.as_str(), port)
                    .to_socket_addrs()
                    .map(Iterator::collect)
            }
        })
        .await
        .map_err(failure)?
        .map_err(|e| failure(format!("cannot resolve {}: {e}", target.0)))?;
        let mut last = None;
        for address in addresses {
            let connecting = match self.endpoint.connect(address, &self.host) {
                Ok(connecting) => connecting,
                Err(e) => {
                    last = Some(failure(e));
                    continue;
                }
            };
            match tokio::time::timeout(self.connect_timeout, connecting).await {
                Ok(Ok(connection)) => {
                    let (mut driver, sender) =
                        h3::client::new(h3_quinn::Connection::new(connection))
                            .await
                            .map_err(failure)?;
                    // The driver runs the connection's control stream until it closes
                    tokio::spawn(async move {
                        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
                    });
                    return Ok(sender);
                }
                Ok(Err(e)) => last = Some(failure(e)),
                Err(_) => last = Some(failure("connect timed out")),
            }
        }
        Err(last.unwrap_or_else(|| failure(format!("no address for {}", self.host))))
    }

    async fn sender(&self) -> Result<Sender> {
        let mut sender = self.sender.lock().await;
        if let Some(existing) = sender.as_ref() {
            return Ok(existing.clone());
        }
        let fresh = self.connect().await?;
        *sender = Some(fresh.clone());
        Ok(fresh)
    }

    /// Sends a request and reads a response body of at most `max_body` bytes.
    ///
    /// # Errors
    ///
    /// Fails when the connection cannot be made, the exchange takes longer than `timeout`, or the body is larger than
    /// `max_body`.
    pub async fn execute(
        &self,
        method: Method,
        path_and_query: &str,
        headers: HeaderMap,
        body: Vec<u8>,
        timeout: Duration,
        max_body: usize,
    ) -> Result<HttpResponse> {
        let attempt = async {
            let mut sender = self.sender().await?;
            let uri = format!("https://{}:{}{}", self.host, self.port, path_and_query);
            let mut request = http::Request::builder()
                .method(method)
                .uri(uri)
                .body(())
                .map_err(failure)?;
            *request.headers_mut() = headers;
            let mut stream = match sender.send_request(request).await {
                Ok(stream) => stream,
                Err(e) => {
                    // The connection ended; the next request connects again
                    self.sender.lock().await.take();
                    return Err(failure(e));
                }
            };
            if !body.is_empty() {
                stream.send_data(Bytes::from(body)).await.map_err(failure)?;
            }
            stream.finish().await.map_err(failure)?;
            let response = stream.recv_response().await.map_err(failure)?;
            let reserved = response
                .headers()
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()?.parse::<usize>().ok())
                .unwrap_or(0);
            let mut received = Vec::with_capacity(reserved.min(max_body));
            while let Some(mut chunk) = stream.recv_data().await.map_err(failure)? {
                if chunk.remaining() > max_body - received.len() {
                    stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                    return Err(failure(format!(
                        "the response is larger than {max_body} bytes"
                    )));
                }
                while chunk.has_remaining() {
                    let piece = chunk.chunk();
                    received.extend_from_slice(piece);
                    let n = piece.len();
                    chunk.advance(n);
                }
            }
            Ok(HttpResponse {
                status: response.status().as_u16(),
                headers: response.headers().clone(),
                body: received,
            })
        };
        tokio::time::timeout(timeout, attempt)
            .await
            .map_err(|_| failure("timed out"))?
    }

    /// Closes the connection.
    pub fn close(&self) {
        self.endpoint.close(0u32.into(), b"");
    }
}
