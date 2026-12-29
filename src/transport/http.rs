//! The HTTP transport: sealed envelopes over `POST /` (`Socialbox-Mode: rpc`), with the envelope header in
//! `Socialbox-*` headers; the answer to each envelope is the response's body. The same requests travel over HTTP/1.1 or
//! HTTP/3, and every response body is read up to a cap, so a server cannot make the client hold more.

use super::h3::H3Client;
use super::{Counter, Inbound, Listener, TransportError};
use crate::BoxFuture;
use crate::encoding::{Encoding, Value, decode_typed, encode_typed, map};
use crate::error::{Error, Result, StandardError};
use crate::objects::{ClientHello, ServerHello, ServerInfo};
use crate::protocol::{
    CONTENT_TYPE_JSON, CONTENT_TYPE_SEALED, EnvelopeType, TransportType, constant, header, mode,
    parse_version,
};
use crate::session::{EnvelopeHeader, SealedEnvelope};
pub use http::Method;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use uuid::Uuid;

/// The largest response body the RPC routes accept: one envelope of the largest frame any server may advertise.
pub const MAX_BODY: usize = constant::MAX_FRAME_SIZE + 1;
/// The largest error body read from the data plane.
pub const MAX_ERROR_BODY: usize = 64 * 1024;

/// Where a request goes: its URL and the headers that route it.
#[derive(Debug, Clone)]
pub struct Target {
    /// The full URL of the request.
    pub url: String,
    /// Routing headers (`Socialbox-Mode`, proxy headers).
    pub headers: Vec<(&'static str, String)>,
}

/// Builds the target of a route (a path and, on `/`, a `Socialbox-Mode`); the proxy tunnel routes it through the home
/// server.
pub trait RequestFactory: Send + Sync + std::fmt::Debug {
    /// The target of a request.
    fn target<'a>(&'a self, request: &'a HttpRequest<'_>) -> BoxFuture<'a, Result<Target>>;
}

#[derive(Debug)]
struct Direct(String);

impl RequestFactory for Direct {
    fn target<'a>(&'a self, request: &'a HttpRequest<'_>) -> BoxFuture<'a, Result<Target>> {
        Box::pin(async move {
            Ok(Target {
                url: format!("{}{}", self.0, request.path),
                headers: request
                    .mode
                    .map(|m| (header::MODE, m.to_owned()))
                    .into_iter()
                    .collect(),
            })
        })
    }
}

/// A request for [`HttpTransport::execute`].
#[derive(Debug)]
pub struct HttpRequest<'a> {
    /// The HTTP method.
    pub method: Method,
    /// The route, such as `/` or `/info`.
    pub path: &'a str,
    /// The `mode` query parameter of route `/`, if any.
    pub mode: Option<&'a str>,
    /// Headers sent besides the ones the transport adds.
    pub headers: &'a [(&'a str, String)],
    /// The request's body.
    pub body: Vec<u8>,
    /// How long the whole exchange may take.
    pub timeout: Duration,
    /// The largest response body accepted, in bytes.
    pub max_body: usize,
}

impl<'a> HttpRequest<'a> {
    /// A request without mode, extra headers or body, accepting responses up to [`MAX_BODY`].
    #[must_use]
    pub fn new(method: Method, path: &'a str, timeout: Duration) -> Self {
        Self {
            method,
            path,
            mode: None,
            headers: &[],
            body: Vec::new(),
            timeout,
            max_body: MAX_BODY,
        }
    }
}

/// A response, its body read in full up to the request's cap.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    /// The HTTP status code.
    pub status: u16,
    /// The response's headers.
    pub headers: HeaderMap,
    /// The response's body.
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
enum Backend {
    Http1(reqwest::Client),
    Http3(Arc<H3Client>),
}

/// An HTTP connection to a server, over HTTP/1.1 or HTTP/3.
#[derive(Debug, Clone)]
pub struct HttpTransport {
    backend: Backend,
    factory: Arc<dyn RequestFactory>,
    timeout: Duration,
    closed: Arc<AtomicBool>,
    listener: Option<Listener>,
    counter: Arc<Counter>,
}

/// The size of headers as HTTP/1.1 writes them.
fn size_of(headers: &HeaderMap) -> usize {
    headers
        .iter()
        .map(|(name, value)| name.as_str().len() + value.len() + 4)
        .sum()
}

fn failure(e: impl std::fmt::Display) -> Error {
    Error::protocol(
        StandardError::ServerUnavailable,
        format!("HTTP request failed: {e}"),
    )
}

/// A network that drops QUIC never answers, and the next transport waits for that.
const H3_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

impl HttpTransport {
    /// An HTTP/1.1 transport to `http(s)://host:port`.
    ///
    /// # Errors
    ///
    /// Fails when the HTTP client cannot be built.
    pub fn new(endpoint: &str, timeout: Duration) -> Result<Self> {
        Self::with_factory(
            Arc::new(Direct(endpoint.trim_end_matches('/').to_owned())),
            timeout,
        )
    }

    /// An HTTP/3 transport to `https://host:port`.
    ///
    /// # Errors
    ///
    /// Fails when the endpoint is not `https://host:port`, or the QUIC endpoint cannot be set up.
    pub fn new_http3(endpoint: &str, timeout: Duration) -> Result<Self> {
        let endpoint = endpoint.trim_end_matches('/');
        Ok(Self {
            backend: Backend::Http3(Arc::new(H3Client::new(
                endpoint,
                timeout.min(H3_CONNECT_TIMEOUT),
            )?)),
            factory: Arc::new(Direct(endpoint.to_owned())),
            timeout,
            closed: Arc::new(AtomicBool::new(false)),
            listener: None,
            counter: Arc::default(),
        })
    }

    /// An HTTP/1.1 transport whose requests come from a factory (the proxy tunnel, which always uses HTTP/1.1).
    ///
    /// # Errors
    ///
    /// Fails when the HTTP client cannot be built.
    pub fn with_factory(factory: Arc<dyn RequestFactory>, timeout: Duration) -> Result<Self> {
        let client = reqwest::Client::builder()
            .connect_timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| Error::invalid(e.to_string()))?;
        Ok(Self {
            backend: Backend::Http1(client),
            factory,
            timeout,
            closed: Arc::new(AtomicBool::new(false)),
            listener: None,
            counter: Arc::default(),
        })
    }

    /// Delivers the answers to envelopes to a listener.
    #[must_use]
    pub fn with_listener(mut self, listener: Listener) -> Self {
        self.listener = Some(listener);
        self
    }

    /// Counts the requests and answers from now on.
    pub(crate) fn counted(mut self, counter: Arc<Counter>) -> Self {
        self.counter = counter;
        self
    }

    /// Always [`TransportType::Http`].
    #[must_use]
    pub fn kind(&self) -> TransportType {
        match self.backend {
            Backend::Http1(_) => TransportType::Http,
            Backend::Http3(_) => TransportType::Http3,
        }
    }

    /// The default request timeout.
    #[must_use]
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Sends a request to a route and reads the response body up to the request's `max_body` bytes.
    ///
    /// # Errors
    ///
    /// Fails when the transport is closed, the route cannot be reached, the server does not answer within the
    /// request's timeout, or the answer is larger than `max_body`. A non-success status is not an error here: it is
    /// in the returned response.
    pub async fn execute(&self, request: HttpRequest<'_>) -> Result<HttpResponse> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(Error::Closed);
        }
        let target = self.factory.target(&request).await?;
        let HttpRequest {
            method,
            headers,
            body,
            timeout,
            max_body,
            ..
        } = request;
        let mut map = HeaderMap::new();
        for (name, value) in target
            .headers
            .iter()
            .map(|(n, v)| (*n, v.as_str()))
            .chain(headers.iter().map(|(n, v)| (*n, v.as_str())))
        {
            let name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|e| Error::invalid(e.to_string()))?;
            map.append(
                name,
                HeaderValue::from_str(value).map_err(|e| Error::invalid(e.to_string()))?,
            );
        }
        self.counter
            .sent(target.url.len() + size_of(&map) + body.len());
        let counter = &self.counter;
        match &self.backend {
            Backend::Http1(client) => {
                let send = async {
                    let mut response = client
                        .request(method, &target.url)
                        .headers(map)
                        .body(body)
                        .send()
                        .await
                        .map_err(failure)?;
                    let status = response.status().as_u16();
                    let headers = response.headers().clone();
                    counter.received(size_of(&headers));
                    let mut received = Vec::with_capacity(
                        response
                            .content_length()
                            .map_or(0, |n| (n as usize).min(max_body)),
                    );
                    while let Some(chunk) = response.chunk().await.map_err(failure)? {
                        counter.received(chunk.len());
                        if chunk.len() > max_body - received.len() {
                            return Err(failure(format!(
                                "the response is larger than {max_body} bytes"
                            )));
                        }
                        received.extend_from_slice(&chunk);
                    }
                    Ok(HttpResponse {
                        status,
                        headers,
                        body: received,
                    })
                };
                tokio::time::timeout(timeout, send)
                    .await
                    .map_err(|_| failure("timed out"))?
            }
            Backend::Http3(client) => {
                let path = target
                    .url
                    .find("://")
                    .and_then(|i| {
                        target.url[i + 3..]
                            .find('/')
                            .map(|j| &target.url[i + 3 + j..])
                    })
                    .unwrap_or("/");
                // boxed: every call carries this future, whichever transport it takes
                let response =
                    Box::pin(client.execute(method, path, map, body, timeout, max_body)).await?;
                counter.received(size_of(&response.headers) + response.body.len());
                Ok(response)
            }
        }
    }

    /// `GET /info`.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::execute`] does, with the server's refusal, or when the answer is not server information.
    pub async fn info(&self) -> Result<ServerInfo> {
        let response = self
            .execute(HttpRequest::new(Method::GET, "/info", self.timeout))
            .await?;
        decode_typed(Encoding::Json, &require_success(response, false)?)
    }

    /// `POST /handshake`.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::execute`] does, with the server's refusal, or when the answer is not a server hello.
    pub async fn hello(&self, hello: &ClientHello) -> Result<ServerHello> {
        let body = encode_typed(Encoding::Json, hello)?;
        let response = self
            .execute(HttpRequest {
                headers: &[("Content-Type", CONTENT_TYPE_JSON.to_owned())],
                body,
                ..HttpRequest::new(Method::POST, "/handshake", self.timeout)
            })
            .await?;
        decode_typed(Encoding::Json, &require_success(response, false)?)
    }

    /// `POST /` in mode `rpc`; the server's answer goes to the listener. With a `wait`, the server holds the request
    /// until it has something to send or the wait ends (`204`).
    ///
    /// # Errors
    ///
    /// Fails as [`Self::execute`] does, or with the server's refusal of the request as a whole.
    pub async fn send(&self, envelope: &SealedEnvelope, wait: Duration) -> Result<()> {
        let mut headers = envelope_headers(&envelope.header).to_vec();
        if !wait.is_zero() {
            headers.push((header::WAIT, wait.as_millis().to_string()));
        }
        let mut response = self
            .execute(HttpRequest {
                mode: Some(mode::RPC),
                headers: &headers,
                body: envelope.payload.clone(),
                ..HttpRequest::new(Method::POST, "/", self.timeout + wait)
            })
            .await?;
        if response.status == 204 {
            return Ok(());
        }
        let headers = std::mem::take(&mut response.headers);
        let body = require_success(
            HttpResponse {
                headers: headers.clone(),
                ..response
            },
            false,
        )?;
        let answer = SealedEnvelope::from_http(&headers, body)?;
        if let Some(listener) = &self.listener {
            let _ = listener.send(Inbound::Envelope(answer));
        }
        Ok(())
    }

    /// `GET /ping`.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::execute`] does, or with the server's refusal.
    pub async fn ping(&self) -> Result<()> {
        let response = self
            .execute(HttpRequest::new(Method::GET, "/ping", self.timeout))
            .await?;
        require_success(response, false).map(|_| ())
    }

    /// Whether the transport is open.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        !self.closed.load(Ordering::SeqCst)
    }

    /// Closes the transport.
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        if let Backend::Http3(client) = &self.backend {
            client.close();
        }
    }
}

/// The headers an envelope travels under, either way.
fn envelope_headers(h: &EnvelopeHeader) -> [(&'static str, String); 6] {
    [
        ("Content-Type", CONTENT_TYPE_SEALED.to_owned()),
        (header::VERSION, h.version()),
        (header::ENVELOPE, h.kind.name().to_owned()),
        (header::SESSION, h.session.to_string()),
        (header::SEQUENCE, h.seq.to_string()),
        (header::TIMESTAMP, h.time.to_string()),
    ]
}

impl SealedEnvelope {
    /// The envelope of an HTTP request or response: its `Socialbox-*` headers and body.
    ///
    /// # Errors
    ///
    /// Fails when an envelope header is missing or malformed, or the body is shorter than a seal.
    pub fn from_http(headers: &HeaderMap, body: Vec<u8>) -> Result<Self> {
        Self::new(header_from(headers)?, body)
    }
}

/// How long the client lets the server hold an HTTP request for something to send (`Socialbox-Wait`). The server caps
/// it by its own policy.
pub fn wait_of(headers: &HeaderMap) -> Option<Duration> {
    headers
        .get(header::WAIT)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()
        .filter(|ms| *ms > 0)
        .map(Duration::from_millis)
}

impl HttpResponse {
    /// A server's answer.
    ///
    /// # Panics
    ///
    /// Panics when a header name is not a valid HTTP header name, or a value holds characters HTTP does not allow.
    #[must_use]
    pub fn new(status: u16, headers: &[(&'static str, String)], body: Vec<u8>) -> Self {
        let headers = headers.iter().map(|(name, value)| {
            (
                HeaderName::from_bytes(name.as_bytes())
                    .expect("the protocol's header names are valid"),
                HeaderValue::from_str(value).expect("printable values are valid"),
            )
        });
        Self {
            status,
            headers: headers.collect(),
            body,
        }
    }

    /// The answer of a JSON route (`/info`, `/handshake`).
    ///
    /// # Errors
    ///
    /// Fails when the value does not encode as JSON.
    pub fn json<T: serde::Serialize + ?Sized>(value: &T) -> Result<Self> {
        Ok(Self::new(
            200,
            &[("Content-Type", CONTENT_TYPE_JSON.to_owned())],
            encode_typed(Encoding::Json, value)?,
        ))
    }

    /// The answer to an envelope: the next one queued for the session, or `204` without one.
    #[must_use]
    pub fn envelope(envelope: Option<SealedEnvelope>) -> Self {
        let no_store = ("Cache-Control", "no-store".to_owned());
        match envelope {
            Some(envelope) => Self::new(
                200,
                &[envelope_headers(&envelope.header).as_slice(), &[no_store]].concat(),
                envelope.payload,
            ),
            None => Self::new(204, &[no_store], Vec::new()),
        }
    }

    /// The answer to a request that failed as a whole.
    ///
    /// # Errors
    ///
    /// Fails when the refusal does not encode, which does not happen for errors this crate makes.
    pub fn error(error: &Error) -> Result<Self> {
        let refusal = TransportError::new(error, 0);
        Self::refusal(
            StandardError::from_code(refusal.code).http_status(),
            refusal,
        )
    }

    /// The answer to a failed request of the data plane or the proxy, which are not RPC and keep any error's own code.
    ///
    /// # Errors
    ///
    /// As [`Self::error`].
    pub fn data_error(error: &Error) -> Result<Self> {
        match error {
            Error::Protocol {
                error: kind,
                message,
                data,
                ..
            } if !matches!(
                kind,
                StandardError::InternalServerError | StandardError::Unknown
            ) =>
            {
                let refusal = TransportError {
                    code: kind.code(),
                    message: message.clone(),
                    reference: 0,
                    data: data.clone(),
                };
                Self::refusal(kind.data_plane_status(), refusal)
            }
            _ => Self::error(error),
        }
    }

    fn refusal(status: u16, refusal: TransportError) -> Result<Self> {
        let body = encode_typed(Encoding::Json, &refusal)?;
        let mut headers = vec![
            ("Content-Type", CONTENT_TYPE_JSON.to_owned()),
            (header::ERROR, refusal.code.to_string()),
        ];
        if let Some(seconds) = refusal.into_error().retry_after() {
            headers.push((header::RETRY_AFTER, seconds.to_string()));
        }
        Ok(Self::new(status, &headers, body))
    }
}

fn header_from(headers: &HeaderMap) -> Result<EnvelopeHeader> {
    let get = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| Error::encoding(format!("missing header {name}")))
    };
    let (major, minor) = parse_version(get(header::VERSION)?)?;
    let num = |name: &str| {
        get(name)?
            .parse::<i64>()
            .map_err(|_| Error::encoding("malformed envelope headers"))
    };
    let seq = num(header::SEQUENCE)?;
    if seq < 0 {
        return Err(Error::encoding("sequence numbers must be below 2^63"));
    }
    Ok(EnvelopeHeader {
        major,
        minor,
        kind: EnvelopeType::from_name(get(header::ENVELOPE)?)
            .ok_or_else(|| Error::encoding("unknown envelope type"))?,
        session: Uuid::parse_str(get(header::SESSION)?)
            .map_err(|_| Error::encoding("malformed session header"))?,
        seq,
        time: num(header::TIMESTAMP)?,
    })
}

fn retry_after(headers: &HeaderMap) -> Option<i64> {
    let value = headers.get(header::RETRY_AFTER)?.to_str().ok()?.trim();
    value.parse::<i64>().ok().map(|v| v.max(0))
}

/// Returns a successful (200) body or the error the response carries. On the data plane RPC codes are kept.
pub(crate) fn require_success(response: HttpResponse, data_plane: bool) -> Result<Vec<u8>> {
    let HttpResponse {
        status,
        headers,
        body,
    } = response;
    if status == 200 {
        return Ok(body);
    }
    let parsed: Option<TransportError> = (!body.is_empty())
        .then(|| decode_typed(Encoding::Json, &body).ok())
        .flatten();
    let code = headers
        .get(header::ERROR)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<i64>().ok())
        .or(parsed.as_ref().map(|p| p.code));
    let mut error = code.map(StandardError::from_code);
    if !(data_plane && error.is_some_and(|e| e != StandardError::Unknown))
        && !error.is_some_and(|e| e.is_transport())
    {
        error = Some(StandardError::from_http_status(status));
    }
    let error = error.unwrap();
    let mut data = parsed.as_ref().and_then(|p| p.data.clone());
    if data.is_none() {
        data = retry_after(&headers).map(|r| map([("retry_after", Value::from(r))]));
    }
    let message = parsed
        .and_then(|p| (!p.message.is_empty()).then_some(p.message))
        .unwrap_or_else(|| format!("the server answered with HTTP {status}"));
    Err(Error::Protocol {
        error,
        code: error.code(),
        message,
        data,
        authenticated: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn a_redirect_is_not_followed() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", server.local_addr().unwrap());
        let client = HttpTransport::new(&endpoint, Duration::from_secs(5)).unwrap();
        let asked = tokio::spawn(async move { client.info().await });
        let (mut peer, _) = server.accept().await.unwrap();
        let _ = peer.read(&mut [0; 1024]).await.unwrap();
        let answer = format!(
            "HTTP/1.1 302 Found\r\nLocation: {endpoint}/other\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        peer.write_all(answer.as_bytes()).await.unwrap();
        drop(peer);
        assert!(asked.await.unwrap().is_err());
        let again = tokio::time::timeout(Duration::from_millis(100), server.accept()).await;
        assert!(again.is_err(), "nothing is sent where the server points");
    }
}
