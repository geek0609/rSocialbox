//! The streaming transports: frames over raw TCP (length-prefixed, after the `SBX` preamble) and over WebSocket
//! (one binary message per frame). Every envelope the server sends goes to the listener.

use super::frame::{raw, read_raw, write_raw};
use super::{Counter, Inbound, Listener, TransportError};
use crate::encoding::{Encoding, decode_typed, encode_typed};
use crate::error::{Error, Result, StandardError};
use crate::locks::Lock;
use crate::objects::{ClientHello, ServerHello, ServerInfo};
use crate::protocol::{TCP_PREAMBLE, TransportType, WEBSOCKET_SUBPROTOCOL, constant, frame};
use crate::session::SealedEnvelope;
use futures_util::stream::FuturesUnordered;
use futures_util::{SinkExt, StreamExt};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

/// How long a `PING` waits for its `PONG`.
const PING_TIMEOUT: Duration = Duration::from_secs(15);
/// Most addresses of a host tried.
const MAX_ADDRESSES: usize = 8;
/// How long an address gets before the next one is tried alongside.
const ADDRESS_DELAY: Duration = Duration::from_millis(250);

type Pending<T> = oneshot::Sender<Result<T>>;

#[derive(Debug)]
struct Shared {
    kind: TransportType,
    out: mpsc::UnboundedSender<Vec<u8>>,
    control: Mutex<Option<(u8, Pending<Vec<u8>>)>>,
    control_lock: tokio::sync::Mutex<()>,
    listener: Listener,
    closed: AtomicBool,
    fatal: Mutex<Option<TransportError>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    /// When the server was last heard from.
    heard_at: Mutex<Instant>,
    /// Whether the server sent anything on this connection.
    answered: AtomicBool,
    counter: OnceLock<Arc<Counter>>,
}

/// The length before each frame on TCP; a WebSocket message's header is about as long.
const FRAME_HEADER: usize = 4;

fn closed_error() -> Error {
    Error::protocol(StandardError::ServerUnavailable, "the connection is closed")
}

impl Shared {
    fn failure(&self) -> Error {
        match self.fatal.locked().clone() {
            Some(e) => e.into_error(),
            None => closed_error(),
        }
    }

    fn wrote(&self, bytes: usize) {
        if let Some(counter) = self.counter.get() {
            counter.sent(bytes + FRAME_HEADER);
        }
    }

    fn heard(&self) {
        *self.heard_at.locked() = Instant::now();
        self.answered.store(true, Ordering::SeqCst);
    }

    fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some((_, tx)) = self.control.locked().take() {
            let _ = tx.send(Err(self.failure()));
        }
        let _ = self.listener.send(Inbound::Error(self.failure()));
        for task in self.tasks.locked().drain(..) {
            task.abort();
        }
    }

    fn send(&self, kind: u8, payload: &[u8]) -> Result<()> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(self.failure());
        }
        self.out
            .send(raw(kind, payload))
            .map_err(|_| self.failure())
    }

    fn on_frame(&self, data: &[u8]) -> Result<()> {
        if let Some(counter) = self.counter.get() {
            counter.received(data.len() + FRAME_HEADER);
        }
        let (&kind, payload) = data
            .split_first()
            .ok_or_else(|| Error::encoding("empty frame"))?;
        match kind {
            frame::HELLO_REPLY | frame::INFO_REPLY | frame::PONG => {
                let mut control = self.control.locked();
                if control
                    .as_ref()
                    .is_some_and(|(expected, _)| *expected == kind)
                {
                    let _ = control.take().unwrap().1.send(Ok(payload.to_vec()));
                }
            }
            frame::ENVELOPE => {
                if let Ok(envelope) = SealedEnvelope::from_bytes(payload) {
                    let _ = self.listener.send(Inbound::Envelope(envelope));
                }
            }
            frame::ERROR => {
                let error = decode_typed::<TransportError>(Encoding::Msgpack, payload).unwrap_or(
                    TransportError {
                        code: StandardError::Unknown.code(),
                        message: "malformed transport error".into(),
                        reference: 0,
                        data: None,
                    },
                );
                if error.reference != 0 {
                    let _ = self.listener.send(Inbound::Error(error.into_error()));
                } else if let Some((_, tx)) = self.control.locked().take() {
                    let _ = tx.send(Err(error.into_error()));
                } else {
                    *self.fatal.locked() = Some(error);
                }
            }
            frame::PING => self.send(frame::PONG, &[])?,
            other => return Err(Error::encoding(format!("unexpected frame 0x{other:02x}"))),
        }
        Ok(())
    }
}

/// Closes the connection with the last handle on it, as its own tasks keep it open.
#[derive(Debug)]
struct Handle(Arc<Shared>);

impl Drop for Handle {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// A TCP or WebSocket connection, closed when the last clone is dropped.
#[derive(Debug, Clone)]
pub struct StreamTransport {
    shared: Arc<Shared>,
    timeout: Duration,
    _handle: Arc<Handle>,
}

impl StreamTransport {
    fn new(
        kind: TransportType,
        listener: Listener,
        timeout: Duration,
    ) -> (Self, mpsc::UnboundedReceiver<Vec<u8>>) {
        let (out, rx) = mpsc::unbounded_channel();
        let shared = Arc::new(Shared {
            kind,
            out,
            control: Mutex::new(None),
            control_lock: tokio::sync::Mutex::new(()),
            listener,
            closed: AtomicBool::new(false),
            fatal: Mutex::new(None),
            tasks: Mutex::new(Vec::new()),
            heard_at: Mutex::new(Instant::now()),
            answered: AtomicBool::new(false),
            counter: OnceLock::new(),
        });
        let transport = Self {
            _handle: Arc::new(Handle(shared.clone())),
            shared,
            timeout,
        };
        (transport, rx)
    }

    /// Connects over TCP: `tcp://host:port` or `tls://host:port`.
    ///
    /// # Errors
    ///
    /// Fails when the endpoint is malformed, or the connection, TLS or preamble does not complete within `timeout`.
    pub async fn connect_tcp(
        endpoint: &str,
        listener: Listener,
        timeout: Duration,
    ) -> Result<Self> {
        let (tls, address) = match endpoint.split_once("://") {
            Some(("tls", rest)) => (true, rest),
            Some((_, rest)) => (false, rest),
            None => (false, endpoint),
        };
        let host = address
            .rsplit_once(':')
            .map_or(address, |(h, _)| h)
            .to_owned();
        let address = if address.contains(':') {
            address.to_owned()
        } else {
            format!("{address}:{}", if tls { 443 } else { 80 })
        };
        let deadline = tokio::time::Instant::now() + timeout;
        let unreachable = |e: std::io::Error| {
            Error::protocol(
                StandardError::ServerUnavailable,
                format!("failed to connect to {endpoint}: {e}"),
            )
        };
        let socket = tokio::time::timeout_at(deadline, async {
            connect_any(tokio::net::lookup_host(&address).await?.collect()).await
        })
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(unreachable)?;
        socket.set_nodelay(true)?;
        if tls {
            let mut roots = tokio_rustls::rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let config = tokio_rustls::rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let name = tokio_rustls::rustls::pki_types::ServerName::try_from(host)
                .map_err(|e| Error::invalid(e.to_string()))?;
            let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
            let stream = tokio::time::timeout_at(deadline, connector.connect(name, socket))
                .await
                .map_err(|_| Error::Timeout)?
                .map_err(unreachable)?;
            Self::run_tcp(stream, listener, timeout).await
        } else {
            Self::run_tcp(socket, listener, timeout).await
        }
    }

    async fn run_tcp<S: AsyncRead + AsyncWrite + Send + 'static>(
        stream: S,
        listener: Listener,
        timeout: Duration,
    ) -> Result<Self> {
        let (transport, mut rx) = Self::new(TransportType::Tcp, listener, timeout);
        let (mut reader, mut writer) = tokio::io::split(stream);
        writer.write_all(TCP_PREAMBLE).await?;
        writer.flush().await?;
        let shared = transport.shared.clone();
        let write_task = tokio::spawn(async move {
            while let Some(f) = rx.recv().await {
                if write_raw(&mut writer, &f).await.is_err() {
                    shared.close();
                    return;
                }
                shared.wrote(f.len());
            }
        });
        let shared = transport.shared.clone();
        let read_task = tokio::spawn(async move {
            // a large frame on a slow line is still the server talking
            loop {
                match read_raw(&mut reader, constant::MAX_FRAME_SIZE, || shared.heard()).await {
                    Ok(Some(data)) if shared.on_frame(&data).is_ok() => {}
                    Err(Error::Protocol { code, message, .. }) => {
                        *shared.fatal.locked() = Some(TransportError {
                            code,
                            message,
                            reference: 0,
                            data: None,
                        });
                        break;
                    }
                    _ => break,
                }
            }
            shared.close();
        });
        transport
            .shared
            .tasks
            .locked()
            .extend([write_task, read_task]);
        Ok(transport)
    }

    /// Connects over WebSocket: `ws://host:port/ws` or `wss://…`.
    ///
    /// # Limitations
    ///
    /// A frame counts as heard only once it is whole, so a slow link must deliver a large frame within the idle timeout.
    ///
    /// # Errors
    ///
    /// Fails when the endpoint is not a WebSocket URL, or the connection or upgrade does not complete within `timeout`.
    pub async fn connect_ws(endpoint: &str, listener: Listener, timeout: Duration) -> Result<Self> {
        use tokio_tungstenite::tungstenite::Message;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
        let mut request = endpoint
            .into_client_request()
            .map_err(|e| Error::invalid(e.to_string()))?;
        request.headers_mut().insert(
            "Sec-WebSocket-Protocol",
            http::HeaderValue::from_static(WEBSOCKET_SUBPROTOCOL),
        );
        let limit = Some(constant::MAX_FRAME_SIZE + 1);
        let limits = WebSocketConfig::default()
            .max_message_size(limit)
            .max_frame_size(limit);
        let connecting = tokio_tungstenite::connect_async_with_config(request, Some(limits), false);
        let (socket, _) = tokio::time::timeout(timeout, connecting)
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|e| {
                Error::protocol(
                    StandardError::ServerUnavailable,
                    format!("failed to connect to {endpoint}: {e}"),
                )
            })?;
        let (transport, mut rx) = Self::new(TransportType::WebSocket, listener, timeout);
        let (mut sink, mut source) = socket.split();
        let shared = transport.shared.clone();
        let write_task = tokio::spawn(async move {
            while let Some(f) = rx.recv().await {
                let length = f.len();
                if sink.send(Message::Binary(f.into())).await.is_err() {
                    shared.close();
                    return;
                }
                shared.wrote(length);
            }
            let _ = sink.close().await;
        });
        let shared = transport.shared.clone();
        let read_task = tokio::spawn(async move {
            while let Some(Ok(message)) = source.next().await {
                shared.heard();
                match message {
                    Message::Binary(data)
                        if (data.is_empty()
                            || data.len() > constant::MAX_FRAME_SIZE + 1
                            || shared.on_frame(&data).is_err()) =>
                    {
                        break;
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            shared.close();
        });
        transport
            .shared
            .tasks
            .locked()
            .extend([write_task, read_task]);
        Ok(transport)
    }

    /// Counts the frames from now on.
    pub(crate) fn count(&self, counter: Arc<Counter>) {
        let _ = self.shared.counter.set(counter);
    }

    /// Which transport the connection uses: TCP or WebSocket.
    #[must_use]
    pub fn kind(&self) -> TransportType {
        self.shared.kind
    }

    async fn control(
        &self,
        kind: u8,
        payload: &[u8],
        reply: u8,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        let _guard = self.shared.control_lock.lock().await;
        let (tx, rx) = oneshot::channel();
        *self.shared.control.locked() = Some((reply, tx));
        if let Err(e) = self.shared.send(kind, payload) {
            self.shared.control.locked().take();
            return Err(e);
        }
        let result = tokio::time::timeout(timeout, rx).await;
        self.shared.control.locked().take();
        match result {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => Err(self.shared.failure()),
            Err(_) => Err(Error::Timeout),
        }
    }

    /// `INFO`.
    ///
    /// # Errors
    ///
    /// Fails with [`Error::Timeout`] when the server does not answer in time, when the connection failed, or when the
    /// answer is not server information.
    pub async fn info(&self) -> Result<ServerInfo> {
        decode_typed(
            Encoding::Msgpack,
            &self
                .control(frame::INFO, &[], frame::INFO_REPLY, self.timeout)
                .await?,
        )
    }

    /// `HELLO`.
    ///
    /// # Errors
    ///
    /// Fails with the server's refusal, [`Error::Timeout`] when it does not answer in time, or when the connection
    /// failed.
    pub async fn hello(&self, hello: &ClientHello) -> Result<ServerHello> {
        decode_typed(
            Encoding::Msgpack,
            &self
                .control(
                    frame::HELLO,
                    &encode_typed(Encoding::Msgpack, hello)?,
                    frame::HELLO_REPLY,
                    self.timeout,
                )
                .await?,
        )
    }

    /// `PING`. Anything the server sent meanwhile counts as its answer, since the `PONG` may wait behind a large frame.
    ///
    /// # Errors
    ///
    /// Fails with [`Error::Timeout`] when the server sends nothing in time, or when the connection failed.
    pub async fn ping(&self) -> Result<()> {
        let sent = Instant::now();
        match self
            .control(frame::PING, &[], frame::PONG, PING_TIMEOUT)
            .await
        {
            Err(Error::Timeout) if self.is_connected() && *self.shared.heard_at.locked() > sent => {
                Ok(())
            }
            answer => answer.map(|_| ()),
        }
    }

    /// How long the server has been silent.
    #[must_use]
    pub fn silence(&self) -> Duration {
        self.shared.heard_at.locked().elapsed()
    }

    /// Whether the server sent anything on this connection.
    #[must_use]
    pub fn is_answered(&self) -> bool {
        self.shared.answered.load(Ordering::SeqCst)
    }

    /// Sends an envelope; what the server answers reaches the listener.
    ///
    /// # Errors
    ///
    /// Fails with the error that ended the connection, once it has ended.
    pub fn send(&self, envelope: &SealedEnvelope) -> Result<()> {
        if let Some(e) = self.shared.fatal.locked().clone() {
            return Err(e.into_error());
        }
        self.shared.send(frame::ENVELOPE, &envelope.to_bytes())
    }

    /// Whether the connection is open and the server did not end it with an error.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        !self.shared.closed.load(Ordering::SeqCst) && self.shared.fatal.locked().is_none()
    }

    /// Closes the connection.
    pub fn close(&self) {
        self.shared.close();
    }
}

/// Connects to the first address that answers, trying the next one when one fails or is slow.
async fn connect_any(addresses: Vec<SocketAddr>) -> std::io::Result<tokio::net::TcpStream> {
    let mut addresses = addresses.into_iter().take(MAX_ADDRESSES);
    let mut connecting = FuturesUnordered::new();
    let mut last = std::io::Error::new(std::io::ErrorKind::NotFound, "the host has no address");
    loop {
        if let Some(address) = addresses.next() {
            connecting.push(tokio::net::TcpStream::connect(address));
        } else if connecting.is_empty() {
            return Err(last);
        }
        tokio::select! {
            Some(connected) = connecting.next() => match connected {
                Ok(stream) => return Ok(stream),
                Err(e) => last = e,
            },
            _ = tokio::time::sleep(ADDRESS_DELAY), if addresses.len() > 0 => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn a_dead_address_does_not_stop_the_next() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = server.local_addr().unwrap();
        let closed = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        assert_eq!(
            connect_any(vec![closed, open])
                .await
                .unwrap()
                .peer_addr()
                .unwrap(),
            open
        );
        assert!(connect_any(vec![closed]).await.is_err());
        assert!(connect_any(vec![]).await.is_err());
    }

    #[tokio::test]
    async fn a_silent_tls_server_times_out() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("tls://{}", server.local_addr().unwrap());
        let (tx, _rx) = mpsc::unbounded_channel();
        let connected = StreamTransport::connect_tcp(&endpoint, tx, Duration::from_millis(200));
        assert!(matches!(connected.await, Err(Error::Timeout)));
    }

    #[tokio::test]
    async fn a_dropped_connection_closes() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("tcp://{}", server.local_addr().unwrap());
        let (tx, _rx) = mpsc::unbounded_channel();
        let client = StreamTransport::connect_tcp(&endpoint, tx, Duration::from_secs(5))
            .await
            .unwrap();
        let (mut peer, _) = server.accept().await.unwrap();
        drop(client.clone());
        assert!(client.is_connected());
        drop(client);
        let mut sent = vec![];
        let read = peer.read_to_end(&mut sent);
        assert!(
            tokio::time::timeout(Duration::from_secs(5), read)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn an_http_answer_means_no_tcp() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("tcp://{}", server.local_addr().unwrap());
        let (tx, _rx) = mpsc::unbounded_channel();
        let client = StreamTransport::connect_tcp(&endpoint, tx, Duration::from_secs(5))
            .await
            .unwrap();
        let (mut peer, _) = server.accept().await.unwrap();
        peer.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            .await
            .unwrap();
        let error = client.info().await.unwrap_err();
        assert_eq!(error.standard(), Some(StandardError::TransportDisabled));
    }

    #[tokio::test]
    async fn a_ping_counts_anything_the_server_sends() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("tcp://{}", server.local_addr().unwrap());
        let (tx, _rx) = mpsc::unbounded_channel();
        let client = StreamTransport::connect_tcp(&endpoint, tx, Duration::from_secs(5))
            .await
            .unwrap();
        let (mut peer, _) = server.accept().await.unwrap();
        assert!(!client.is_answered());
        let mut preamble = vec![0; TCP_PREAMBLE.len()];
        peer.read_exact(&mut preamble).await.unwrap();
        tokio::time::pause();
        let pinged = tokio::spawn({
            let client = client.clone();
            async move { client.ping().await }
        });
        // a PING of the server's own, and no PONG
        peer.write_all(&[0, 0, 0, 1, frame::PING]).await.unwrap();
        while !client.is_answered() {
            tokio::task::yield_now().await;
        }
        assert!(pinged.await.unwrap().is_ok());
        assert!(
            matches!(client.ping().await, Err(Error::Timeout)),
            "silence is a dead connection"
        );
    }
}
