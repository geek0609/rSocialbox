//! A small server built on the public API alone, in this process and on a local port, with the real client as its peer.
//! The README's "Building a server" section describes the same steps.

use rsocialbox::client::DataTransferClient;
use rsocialbox::crypto::{CryptoParams, SigningKeyPair, ticket_id};
use rsocialbox::encoding::{Bytes, Encoding, Value, decode_typed, encode_typed};
use rsocialbox::files::IdentityFile;
use rsocialbox::objects::{
    ClientHello, Event, EventType, HostKey, HostKeyFingerprint, PeerAddress, ServerDescription,
    ServerInfo, SessionInfo, Transfer, TransferMode, UpdatePage,
};
use rsocialbox::protocol::{EnvelopeType, TransportType, constant, now_ms};
use rsocialbox::resolver::{MemoryHostKeyStore, ServerResolver};
use rsocialbox::server::{
    Methods, PendingHandshake, Request, ServerIdentity, ServerSession, SessionState,
    TicketedRequest,
};
use rsocialbox::session::{ReplayWindow, SealedEnvelope};
use rsocialbox::transport::{Frame, HttpResponse, TransportError, read_preamble, wait_of};
use rsocialbox::{Error, Result, SocialboxClient, StandardError};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use uuid::Uuid;

const DOMAIN: &str = "coffee.com";
const TICKET: [u8; 32] = [7; 32];

struct Server {
    identity: ServerIdentity,
    info: ServerInfo,
    methods: Methods<()>,
    pending: Mutex<HashMap<Uuid, Arc<PendingHandshake>>>,
    sessions: Mutex<HashMap<Uuid, Arc<ServerSession>>>,
    /// The session each renewed one replaces, until its first envelope.
    renewed: Mutex<HashMap<Uuid, Uuid>>,
    /// Refuses every finish.
    refuses: AtomicBool,
    /// The numbers taken of [`TICKET`], and the chunk stored with it.
    numbers: Mutex<ReplayWindow>,
    chunk: Mutex<Vec<u8>>,
    connections: Mutex<JoinSet<()>>,
    /// Handles each envelope twice, as when something on the way repeats it.
    repeats: AtomicBool,
}

impl Server {
    /// Starts a server; returns it, a resolver that finds it, and how often `ping` ran.
    async fn start() -> (Arc<Self>, Arc<ServerResolver>, Arc<AtomicUsize>) {
        let host = SigningKeyPair::generate();
        let key = HostKey {
            key: host.public_key().clone(),
            expires: 0,
        };
        let pings = Arc::new(AtomicUsize::new(0));
        let counter = pings.clone();
        let methods = Methods::new()
            .on("ping", move |_| {
                counter.fetch_add(1, Ordering::SeqCst);
                async { Ok(true) }
            })
            .unwrap()
            .on("sessionsGetState", |r: Request<()>| async move {
                Ok(session_info(&r.session))
            })
            .unwrap()
            .on("updatesSubscribe", |r: Request<()>| async move {
                r.session.listen(r.call.id);
                Ok(())
            })
            .unwrap()
            .on("settingsSetOtp", |_| async {
                tokio::time::sleep(Duration::from_millis(400)).await;
                Ok("slow")
            })
            .unwrap()
            .on("blocksList", |_| async {
                Err::<(), _>(Error::protocol(StandardError::QuotaExceeded, "no more"))
            })
            .unwrap()
            .on("settingsDeleteOtp", |_| async {
                panic!("a fault in a handler") as Result<()>
            })
            .unwrap();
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
            identity: ServerIdentity::new(DOMAIN, host),
            methods,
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
    async fn restart(&self, change: impl Fn(&mut SessionState)) {
        let mut connections = std::mem::take(&mut *self.connections.lock().unwrap());
        connections.shutdown().await;
        for session in self.sessions.lock().unwrap().values_mut() {
            let stored = encode_typed(Encoding::Json, &session.state()).unwrap();
            let mut state: SessionState = decode_typed(Encoding::Json, &stored).unwrap();
            change(&mut state);
            *session = Arc::new(ServerSession::restore(state).unwrap());
        }
    }

    fn hello(&self, hello: ClientHello) -> Result<rsocialbox::objects::ServerHello> {
        let (answer, pending) = self.identity.hello(hello)?;
        self.pending
            .lock()
            .unwrap()
            .insert(answer.session_uuid, Arc::new(pending));
        Ok(answer)
    }

    /// Handles a FINISH; returns the answer to send.
    fn finish(&self, sealed: &SealedEnvelope) -> Result<SealedEnvelope> {
        let uuid = sealed.header.session;
        let pending = self
            .pending
            .lock()
            .unwrap()
            .get(&uuid)
            .cloned()
            .ok_or_else(unknown)?;
        let finished = match pending.finish(sealed)? {
            Ok(finished) => finished,
            Err(refusal) => return Ok(refusal),
        };
        self.pending.lock().unwrap().remove(&uuid);
        if self.refuses.load(Ordering::SeqCst) {
            return finished.refuse(Error::protocol(StandardError::NameTaken, "taken"));
        }
        if let Some(old) = finished.finish().renews {
            let sessions = self.sessions.lock().unwrap();
            let known = sessions.get(&old).and_then(|s| s.identity_key().cloned());
            if known.is_none() || known != finished.finish().identity_key {
                return finished.refuse(unknown());
            }
            self.renewed.lock().unwrap().insert(uuid, old);
        }
        let info = SessionInfo {
            session_uuid: uuid,
            address: finished.finish().identify_as.clone(),
            authenticated: true,
            flags: vec![],
            challenges: vec![],
            created: now_ms(),
            expires: now_ms() + 60_000,
        };
        let (session, answer) = finished.accept(&info)?;
        session.offer(self.methods.function_sets());
        self.sessions
            .lock()
            .unwrap()
            .insert(uuid, Arc::new(session));
        Ok(answer)
    }

    /// Handles an envelope until its calls are answered; returns its session.
    async fn envelope(&self, sealed: &SealedEnvelope) -> Result<Arc<ServerSession>> {
        let uuid = sealed.header.session;
        let session = self
            .sessions
            .lock()
            .unwrap()
            .get(&uuid)
            .cloned()
            .ok_or_else(unknown)?;
        let calls = session.receive(sealed)?;
        if let Some(old) = self.renewed.lock().unwrap().remove(&uuid) {
            self.sessions.lock().unwrap().remove(&old);
        }
        if self.repeats.load(Ordering::SeqCst) {
            assert!(session.receive(sealed)?.is_empty());
        }
        self.methods.dispatch(&session, &(), calls).await;
        Ok(session)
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
                Frame::Hello(hello) => drop(out.send(self.hello(hello).map_or_else(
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
            let headers: http::HeaderMap = lines
                .filter_map(|l| l.split_once(": "))
                .map(|(n, v)| (n.parse::<http::HeaderName>().unwrap(), v.parse().unwrap()))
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

    async fn route(
        &self,
        route: &str,
        headers: &http::HeaderMap,
        body: Vec<u8>,
    ) -> Result<HttpResponse> {
        match route {
            "GET /info" => HttpResponse::json(&self.info),
            "GET /" | "PUT /" => {
                let method = route.split_once(' ').unwrap().0.parse().unwrap();
                let request = TicketedRequest::data(&method, "/", headers)?;
                if request.id != ticket_id(&TICKET) {
                    return Err(Error::protocol(StandardError::TransferInvalid, "unknown"));
                }
                request.take(&TICKET, &mut self.numbers.lock().unwrap())?;
                request.check_body(&body)?;
                let mut chunk = self.chunk.lock().unwrap();
                if method == http::Method::PUT {
                    *chunk = body;
                    return Ok(plain(201, vec![]));
                }
                Ok(plain(200, chunk.clone()))
            }
            "POST /handshake" => {
                HttpResponse::json(&self.hello(decode_typed(Encoding::Json, &body)?)?)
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

    fn session(&self) -> Arc<ServerSession> {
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
        headers: http::HeaderMap::new(),
        body,
    }
}

fn unknown() -> Error {
    Error::protocol(StandardError::SessionNotFound, "unknown session")
}

fn session_info(session: &ServerSession) -> SessionInfo {
    SessionInfo {
        session_uuid: session.uuid(),
        address: session
            .identity_key()
            .map(|_| PeerAddress::parse("john@coffee.com").unwrap()),
        authenticated: true,
        flags: vec![],
        challenges: vec![],
        created: now_ms(),
        expires: now_ms() + 60_000,
    }
}

fn event(id: i64) -> Value {
    let event = Event {
        id,
        kind: EventType::InboxDelivery,
        data: None,
        created: now_ms(),
    };
    rsocialbox::encoding::to_value(&event).unwrap()
}

async fn sign_in(resolver: &Arc<ServerResolver>, transport: TransportType) -> SocialboxClient {
    try_sign_in(resolver, transport)
        .await
        .expect("the client signs in")
}

async fn try_sign_in(
    resolver: &Arc<ServerResolver>,
    transport: TransportType,
) -> Result<SocialboxClient> {
    let identity = IdentityFile::generate(PeerAddress::parse("john@coffee.com").unwrap());
    SocialboxClient::builder()
        .resolver(resolver.clone())
        .identity(identity)
        .transports(vec![transport])
        .connect()
        .await
}

async fn call(client: &SocialboxClient, method: &str) -> Result<Value> {
    client
        .call_value(method, Value::Map(vec![]), Some(Duration::from_secs(10)))
        .await
}

const TRANSPORTS: [TransportType; 2] = [TransportType::Tcp, TransportType::Http];

#[tokio::test]
async fn clients_sign_in_and_call_methods() {
    for transport in TRANSPORTS {
        let (server, resolver, _) = Server::start().await;
        let client = sign_in(&resolver, transport).await;
        assert!(server.session().identity_key().is_some());
        assert!(
            call(&client, "blocksList")
                .await
                .unwrap_err()
                .is(StandardError::QuotaExceeded)
        );
        assert!(
            call(&client, "settingsDeleteOtp")
                .await
                .unwrap_err()
                .is(StandardError::InternalServerError),
            "a panic fails its call alone"
        );
        // a method without a handler, and a function set without any
        assert!(
            call(&client, "grantsList")
                .await
                .unwrap_err()
                .is(StandardError::RpcMethodNotFound)
        );
        assert!(
            call(&client, "inboxList")
                .await
                .unwrap_err()
                .is(StandardError::RpcMethodNotFound)
        );

        // a slow call holds up neither others nor the envelopes after it
        let started = Instant::now();
        let slow = call(&client, "settingsSetOtp");
        let fast = async {
            for _ in 0..20 {
                assert!(client.ping().await.unwrap());
            }
            started.elapsed()
        };
        let (slow, fast) = tokio::join!(slow, fast);
        assert_eq!(slow.unwrap(), Value::from("slow"));
        assert!(
            fast < Duration::from_millis(400),
            "{fast:?} over {transport:?}"
        );
        client.close();
    }
}

#[tokio::test]
async fn pushes_reach_the_client() {
    for transport in TRANSPORTS {
        let (server, resolver, _) = Server::start().await;
        let client = sign_in(&resolver, transport).await;
        let mut events = client.subscribe_events();
        client.ping().await.unwrap();
        let session = server.session();
        while !session.is_listening() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // more than the window lets go unanswered
        for cursor in 1..=20 {
            let page = UpdatePage {
                stream: "account".into(),
                after: cursor - 1,
                items: vec![event(cursor)],
                cursor,
                more: false,
                floor: Some(0),
                reset: false,
                signal: None,
            };
            let sent = async {
                while !session.push(&page).unwrap() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            let received = async {
                loop {
                    tokio::select! {
                        page = events.recv() => return page.unwrap(),
                        // HTTP holds a request open for what the server sends, and acknowledges with the next
                        r = client.await_pushes(Duration::from_secs(5)) => r.unwrap(),
                    }
                    tokio::task::yield_now().await;
                }
            };
            let both = async { tokio::join!(sent, received).1 };
            let page = tokio::time::timeout(Duration::from_secs(10), both)
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "page {cursor} over {transport:?}, listening: {}, can push: {}",
                        session.is_listening(),
                        session.can_push()
                    )
                });
            assert_eq!((page.cursor, page.items.len()), (cursor, 1));
        }
        client.close();
    }
}

#[tokio::test]
async fn a_repeated_envelope_runs_once() {
    let (server, resolver, pings) = Server::start().await;
    let client = sign_in(&resolver, TransportType::Tcp).await;
    client.ping().await.unwrap();
    let before = pings.load(Ordering::SeqCst);
    server.repeats.store(true, Ordering::SeqCst);
    // the refusal overtakes the answer, and a call that may have run is never sent again
    assert!(
        client
            .ping()
            .await
            .unwrap_err()
            .is(StandardError::ReplayDetected)
    );
    server.repeats.store(false, Ordering::SeqCst);
    assert_eq!(pings.load(Ordering::SeqCst), before + 1);
    assert!(client.ping().await.unwrap());
}

#[tokio::test]
async fn sessions_outlive_a_restart() {
    for (transport, ahead) in TRANSPORTS.into_iter().flat_map(|t| [(t, 0), (t, 5000)]) {
        let (server, resolver, pings) = Server::start().await;
        let client = sign_in(&resolver, transport).await;
        client.ping().await.unwrap();
        // counters stored ahead of their real values have the client catch up
        server
            .restart(|state| {
                state.client_seq += ahead;
                state.server_seq += ahead;
            })
            .await;
        let before = pings.load(Ordering::SeqCst);
        let mut answer = client.ping().await;
        if answer.is_err() {
            // the dropped connection may be noticed only by the first call after it
            answer = client.ping().await;
        }
        assert!(answer.unwrap(), "{transport:?}, {ahead} ahead");
        assert_eq!(pings.load(Ordering::SeqCst), before + 1);
        assert!(server.session().state().client_seq > ahead);
        client.close();
    }
}

#[tokio::test]
async fn refusals_reach_the_client() {
    for transport in TRANSPORTS {
        let (server, resolver, _) = Server::start().await;
        let client = sign_in(&resolver, transport).await;
        server.sessions.lock().unwrap().clear();
        let error = client.ping().await.unwrap_err();
        assert!(
            error.is(StandardError::SessionNotFound),
            "{error} over {transport:?}"
        );
    }
}

#[tokio::test]
async fn sessions_with_expired_keys_are_renewed() {
    for transport in TRANSPORTS {
        let (server, resolver, pings) = Server::start().await;
        let client = sign_in(&resolver, transport).await;
        client.ping().await.unwrap();
        let first = server.session().uuid();
        server
            .restart(|state| state.keys_created -= constant::TRANSPORT_KEY_LIFETIME_MS + 1)
            .await;
        let before = pings.load(Ordering::SeqCst);
        let mut answer = client.ping().await;
        for _ in 0..2 {
            if answer.is_err() {
                // the connection dropped, then the keys were refused; the call after that renews
                answer = client.ping().await;
            }
        }
        assert!(answer.unwrap(), "{transport:?}");
        assert_eq!(pings.load(Ordering::SeqCst), before + 1);
        // the old session ended with the first envelope of the new one
        assert_eq!(server.sessions.lock().unwrap().len(), 1);
        assert_ne!(server.session().uuid(), first);
        assert_eq!(client.session_uuid(), Some(server.session().uuid()));
        client.close();
    }
}

#[tokio::test]
async fn a_saved_session_continues_with_new_keys() {
    let (server, resolver, _) = Server::start().await;
    let client = sign_in(&resolver, TransportType::Tcp).await;
    client.ping().await.unwrap();
    let file = client.export_session(true).unwrap();
    let first = server.session().uuid();
    client.close();
    let client = SocialboxClient::restore(file, Some(resolver))
        .await
        .unwrap();
    assert!(client.ping().await.unwrap());
    assert_eq!(server.sessions.lock().unwrap().len(), 1);
    assert_ne!(server.session().uuid(), first);
}

#[tokio::test]
async fn a_refused_finish_says_why() {
    for transport in TRANSPORTS {
        let (server, resolver, _) = Server::start().await;
        server.refuses.store(true, Ordering::SeqCst);
        let error = try_sign_in(&resolver, transport).await.unwrap_err();
        assert!(
            error.is(StandardError::HandshakeRefused)
                && error.data("reason") == Some(&StandardError::NameTaken.code().into()),
            "{error} over {transport:?}"
        );
    }
}

#[tokio::test]
async fn chunks_travel_with_ticket_proofs() {
    let (_server, resolver, _) = Server::start().await;
    let client = sign_in(&resolver, TransportType::Http).await;
    let data = DataTransferClient::of(&client).unwrap();
    let transfer = |ticket: [u8; 32], mode| Transfer {
        ticket: Bytes(ticket.to_vec()),
        mode,
        expires: now_ms() + 60_000,
    };
    let upload = transfer(TICKET, TransferMode::Upload);
    assert!(data.put(&upload, 0, b"sealed".to_vec()).await.unwrap());
    let download = transfer(TICKET, TransferMode::Download);
    assert_eq!(data.get(&download, 0, 100).await.unwrap(), b"sealed");
    let other = transfer([8; 32], TransferMode::Upload);
    let error = data.put(&other, 0, vec![1]).await.unwrap_err();
    assert!(error.is(StandardError::TransferInvalid), "{error}");
}
