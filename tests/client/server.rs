//! A small server in this process and on a local port, built on the crate's public API alone.

use crate::session::{Handshake, ServerSession, SessionState};
use http::{HeaderMap, HeaderName, Method};
use rsocialbox::crypto::{CryptoParams, SigningKeyPair, TicketRequest, hash, ticket_id};
use rsocialbox::encoding::{Encoding, Value, b64, decode_typed, to_value};
use rsocialbox::objects::{
    ClientHello, FinishFailure, FinishResult, HostKey, HostKeyFingerprint, PeerAddress,
    ServerDescription, ServerHello, ServerInfo, SessionInfo,
};
use rsocialbox::protocol::{EnvelopeType, TransportType, constant, header, mode, now_ms};
use rsocialbox::resolver::{MemoryHostKeyStore, ServerResolver};
use rsocialbox::rpc::Call;
use rsocialbox::session::{ReplayWindow, SealedEnvelope};
use rsocialbox::transport::{Frame, HttpResponse, TransportError, read_preamble, wait_of};
use rsocialbox::{Error, Result, StandardError};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use uuid::Uuid;

const DOMAIN: &str = "coffee.com";
pub const TICKET: [u8; 32] = [7; 32];

pub struct Server {
    host_key: SigningKeyPair,
    info: ServerInfo,
    pings: Arc<AtomicUsize>,
    pending: Mutex<HashMap<Uuid, Handshake>>,
    pub sessions: Mutex<HashMap<Uuid, Arc<ServerSession>>>,
    /// The session each renewed one replaces, until its first envelope.
    renewed: Mutex<HashMap<Uuid, Uuid>>,
    /// Refuses every finish.
    pub refuses: AtomicBool,
    /// The numbers taken of [`TICKET`], and the chunk stored with it.
    numbers: Mutex<ReplayWindow>,
    chunk: Mutex<Vec<u8>>,
    connections: Mutex<JoinSet<()>>,
    /// Handles each envelope twice, as when something on the way repeats it.
    pub repeats: AtomicBool,
}

impl Server {
    /// Starts a server; returns it, a resolver that finds it, and how often `ping` ran.
    pub async fn start() -> (Arc<Self>, Arc<ServerResolver>, Arc<AtomicUsize>) {
        let host = SigningKeyPair::generate();
        let key = HostKey {
            key: host.public_key().clone(),
            expires: 0,
        };
        let pings = Arc::new(AtomicUsize::new(0));
        let transports = [TransportType::Tcp, TransportType::Http];
        let server = Arc::new(Self {
            info: ServerInfo::create(
                ServerDescription {
                    domain: DOMAIN,
                    keys: vec![key.clone()],
                    transports: &transports,
                    ..Default::default()
                },
                &host,
            ),
            host_key: host,
            pings: pings.clone(),
            pending: Mutex::default(),
            sessions: Mutex::default(),
            renewed: Mutex::default(),
            refuses: AtomicBool::new(false),
            numbers: Mutex::new(ReplayWindow::new(0, constant::REPLAY_WINDOW)),
            chunk: Mutex::default(),
            connections: Mutex::default(),
            repeats: AtomicBool::new(false),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let resolver = ServerResolver::new(None, Arc::new(MemoryHostKeyStore::default()));
        let roles: String = CryptoParams::default()
            .roles()
            .iter()
            .map(|(role, name)| format!("{role}={name};"))
            .collect();
        resolver.add_mock(
            DOMAIN,
            &format!(
                "v=sb;host=127.0.0.1:{};{roles}keys={}",
                listener.local_addr().unwrap().port(),
                HostKeyFingerprint::of(&key)
            ),
        );
        let accepting = server.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let server = accepting.clone();
                accepting.connections.lock().unwrap().spawn(async move {
                    let _ = stream.set_nodelay(true);
                    let mut first = [0; 3];
                    let _ = stream.peek(&mut first).await;
                    let _ = if &first == b"SBX" {
                        server.stream(stream).await
                    } else {
                        server.http(stream).await
                    };
                });
            }
        });
        (server, Arc::new(resolver), pings)
    }

    /// Forgets everything but what a server stores, and drops every connection.
    pub async fn restart(&self, change: impl Fn(&mut SessionState)) {
        let mut connections = std::mem::take(&mut *self.connections.lock().unwrap());
        connections.shutdown().await;
        for session in self.sessions.lock().unwrap().values_mut() {
            let mut state = session.state();
            change(&mut state);
            *session = Arc::new(ServerSession::new(state));
        }
    }

    fn hello(&self, hello: &ClientHello) -> Result<ServerHello> {
        let (answer, handshake) = Handshake::answer(hello, &self.host_key)?;
        let mut pending = self.pending.lock().unwrap();
        pending.insert(answer.session_uuid, handshake);
        Ok(answer)
    }

    /// Handles a FINISH; returns the answer to send.
    fn finish(&self, sealed: &SealedEnvelope) -> Result<SealedEnvelope> {
        let uuid = sealed.header.session;
        let handshake = self.pending.lock().unwrap().remove(&uuid);
        let (finish, session) = handshake.ok_or_else(unknown)?.finish(sealed)?;
        let refuse = |error: StandardError| {
            session.seal_finish(&FinishResult {
                session: None,
                error: Some(FinishFailure {
                    code: error.code() as i32,
                    message: Some("refused".into()),
                    data: None,
                }),
            })
        };
        if self.refuses.load(Ordering::SeqCst) {
            return refuse(StandardError::NameTaken);
        }
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(old) = finish.renews {
            let known = sessions.get(&old).and_then(|s| s.identity_key.as_ref());
            if known.is_none() || known != finish.identity_key.as_ref() {
                return refuse(StandardError::SessionNotFound);
            }
            self.renewed.lock().unwrap().insert(uuid, old);
        }
        let answer = session.seal_finish(&FinishResult {
            session: Some(session_info(&session)),
            error: None,
        })?;
        sessions.insert(uuid, Arc::new(session));
        Ok(answer)
    }

    /// Handles an envelope until its calls are answered; returns its session.
    async fn envelope(&self, sealed: &SealedEnvelope) -> Result<Arc<ServerSession>> {
        let uuid = sealed.header.session;
        let session = self.sessions.lock().unwrap().get(&uuid).cloned();
        let session = session.ok_or_else(unknown)?;
        let calls = session.receive(sealed)?;
        if let Some(old) = self.renewed.lock().unwrap().remove(&uuid) {
            self.sessions.lock().unwrap().remove(&old);
        }
        if self.repeats.load(Ordering::SeqCst) {
            assert!(session.receive(sealed)?.is_empty());
        }
        let answered = &session;
        let running = calls.into_iter().map(|call| async move {
            answered.answer(call.id, self.run(answered, &call).await);
        });
        futures_util::future::join_all(running).await;
        Ok(session)
    }

    /// Runs a method.
    async fn run(&self, session: &ServerSession, call: &Call) -> Result<Value> {
        match call.method.name.as_str() {
            "ping" => {
                self.pings.fetch_add(1, Ordering::SeqCst);
                Ok(true.into())
            }
            "sessionsGetState" => to_value(&session_info(session)),
            "updatesSubscribe" => {
                session.rpc.listen(call.id);
                Ok(Value::Nil)
            }
            "settingsSetOtp" => {
                tokio::time::sleep(Duration::from_millis(400)).await;
                Ok("slow".into())
            }
            "blocksList" => Err(Error::protocol(StandardError::QuotaExceeded, "no more")),
            _ => Err(Error::protocol(
                StandardError::RpcMethodNotFound,
                "this server does not run that method",
            )),
        }
    }

    /// A TCP connection. WebSocket would carry the same frames, one per message.
    async fn stream(self: Arc<Self>, stream: TcpStream) -> Result<()> {
        let (mut reader, mut writer) = stream.into_split();
        read_preamble(&mut reader).await?;
        let (out, mut frames) = mpsc::unbounded_channel::<Frame>();
        // both end with the connection
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            while let Some(frame) = frames.recv().await {
                if frame.write(&mut writer).await.is_err() {
                    return;
                }
            }
        });
        let mut attached = None;
        while let Some(frame) = Frame::read(&mut reader, constant::MAX_FRAME_SIZE).await? {
            match frame {
                Frame::Ping => drop(out.send(Frame::Pong)),
                Frame::Info => drop(out.send(Frame::InfoReply(self.info.clone()))),
                Frame::Hello(hello) => drop(out.send(self.hello(&hello).map_or_else(
                    |e| Frame::Error(TransportError::new(&e, 0)),
                    Frame::HelloReply,
                ))),
                Frame::Envelope(sealed) if sealed.header.kind == EnvelopeType::Finish => {
                    drop(out.send(self.finish(&sealed).map_or_else(
                        |e| Frame::Error(TransportError::new(&e, sealed.header.seq)),
                        Frame::Envelope,
                    )));
                }
                Frame::Envelope(sealed) => {
                    let uuid = sealed.header.session;
                    if attached != Some(uuid)
                        && let Some(session) = self.sessions.lock().unwrap().get(&uuid).cloned()
                    {
                        attached = Some(uuid);
                        let out = out.clone();
                        tasks.spawn(async move {
                            loop {
                                session.queued().await;
                                while let Ok(Some(sealed)) = session.flush() {
                                    let _ = out.send(Frame::Envelope(sealed));
                                }
                            }
                        });
                    }
                    let (server, out) = (self.clone(), out.clone());
                    tasks.spawn(async move {
                        if let Err(e) = server.envelope(&sealed).await {
                            let refusal = TransportError::new(&e, sealed.header.seq);
                            let _ = out.send(Frame::Error(refusal));
                        }
                    });
                }
                _ => {
                    return Err(Error::protocol(
                        StandardError::RpcBadRequest,
                        "unexpected frame",
                    ));
                }
            }
        }
        Ok(())
    }

    /// An HTTP connection, as far as the client uses HTTP.
    async fn http(self: Arc<Self>, stream: TcpStream) -> Result<()> {
        let mut stream = BufReader::new(stream);
        loop {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await?);
            }
            let head = String::from_utf8(head).unwrap();
            let mut lines = head.lines();
            let route = lines.next().unwrap().rsplit_once(' ').unwrap().0.to_owned();
            let headers: HeaderMap = lines
                .filter_map(|l| l.split_once(": "))
                .map(|(n, v)| (n.parse::<HeaderName>().unwrap(), v.parse().unwrap()))
                .collect();
            let length = headers
                .get("content-length")
                .map_or(0, |l| l.to_str().unwrap().parse().unwrap());
            let mut body = vec![0; length];
            stream.read_exact(&mut body).await?;
            let answer = match self.route(&route, &headers, body).await {
                Ok(answer) => answer,
                Err(e) if headers.get("Socialbox-Mode").is_some_and(|m| m == "data") => {
                    HttpResponse::data_error(&e)?
                }
                Err(e) => HttpResponse::error(&e)?,
            };
            let mut text = format!("HTTP/1.1 {} X\r\n", answer.status);
            for (name, value) in &answer.headers {
                text += &format!("{name}: {}\r\n", value.to_str().unwrap());
            }
            if answer.status != 204 {
                text += &format!("Content-Length: {}\r\n", answer.body.len());
            }
            stream.write_all((text + "\r\n").as_bytes()).await?;
            stream.write_all(&answer.body).await?;
            stream.flush().await?;
        }
    }

    async fn route(&self, route: &str, headers: &HeaderMap, body: Vec<u8>) -> Result<HttpResponse> {
        match route {
            "GET /info" => HttpResponse::json(&self.info),
            "GET /" | "PUT /" => {
                let method: Method = route.split_once(' ').unwrap().0.parse().unwrap();
                self.check_ticket(&method, headers, &body)?;
                let mut chunk = self.chunk.lock().unwrap();
                if method == Method::PUT {
                    *chunk = body;
                    return Ok(plain(201, vec![]));
                }
                Ok(plain(200, chunk.clone()))
            }
            "POST /handshake" => {
                HttpResponse::json(&self.hello(&decode_typed(Encoding::Json, &body)?)?)
            }
            "POST /" => {
                let sealed = SealedEnvelope::from_http(headers, body)?;
                if sealed.header.kind == EnvelopeType::Finish {
                    return Ok(HttpResponse::envelope(Some(self.finish(&sealed)?)));
                }
                let session = self.envelope(&sealed).await?;
                let mut next = session.flush()?;
                if let (None, Some(wait)) = (&next, wait_of(headers)) {
                    next = session.wait(wait.min(Duration::from_secs(25))).await?;
                }
                Ok(HttpResponse::envelope(next))
            }
            _ => Err(Error::protocol(
                StandardError::TransportDisabled,
                "no such route",
            )),
        }
    }

    /// Checks that a data request proves [`TICKET`], and takes its number.
    fn check_ticket(&self, method: &Method, headers: &HeaderMap, body: &[u8]) -> Result<()> {
        let text = |name| headers.get(name).map_or("", |v| v.to_str().unwrap());
        let number = text(header::REQUEST).parse().unwrap();
        let proof = TicketRequest {
            method: method.as_str(),
            mode: mode::DATA,
            path: "/",
            number,
            chunk: text(header::CHUNK).parse().unwrap(),
            range: text("Range"),
            length: body.len() as i64,
            body_hash: &hash(body),
        }
        .proof(&TICKET);
        let proven = text(header::TICKET) == b64(&ticket_id(&TICKET))
            && text(header::PROOF) == b64(&proof)
            && self.numbers.lock().unwrap().accept(number);
        proven.then_some(()).ok_or_else(|| {
            Error::protocol(StandardError::TransferInvalid, "the ticket is not proven")
        })
    }

    /// The only session.
    pub fn session(&self) -> Arc<ServerSession> {
        self.sessions
            .lock()
            .unwrap()
            .values()
            .next()
            .unwrap()
            .clone()
    }
}

fn plain(status: u16, body: Vec<u8>) -> HttpResponse {
    HttpResponse {
        status,
        headers: HeaderMap::new(),
        body,
    }
}

fn unknown() -> Error {
    Error::protocol(StandardError::SessionNotFound, "unknown session")
}

fn session_info(session: &ServerSession) -> SessionInfo {
    SessionInfo {
        session_uuid: session.uuid,
        address: session
            .identity_key
            .as_ref()
            .map(|_| PeerAddress::parse("john@coffee.com").unwrap()),
        authenticated: true,
        flags: vec![],
        challenges: vec![],
        created: now_ms(),
        expires: now_ms() + 60_000,
    }
}
