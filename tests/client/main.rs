//! The client against a small server in this process: signing in, calls, pushes, reconnects and transfers.

mod server;
mod session;

use rsocialbox::client::DataTransferClient;
use rsocialbox::encoding::{Bytes, Value};
use rsocialbox::files::IdentityFile;
use rsocialbox::objects::{Event, EventType, PeerAddress, Transfer, TransferMode, UpdatePage};
use rsocialbox::protocol::{TransportType, constant, now_ms};
use rsocialbox::resolver::ServerResolver;
use rsocialbox::{Result, SocialboxClient, StandardError};
use server::{Server, TICKET};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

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
        assert!(server.session().identity_key.is_some());
        assert!(
            call(&client, "blocksList")
                .await
                .unwrap_err()
                .is(StandardError::QuotaExceeded)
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
        while !session.rpc.is_listening() {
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
                        session.rpc.is_listening(),
                        session.rpc.can_push()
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
        let first = server.session().uuid;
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
        assert_ne!(server.session().uuid, first);
        assert_eq!(client.session_uuid(), Some(server.session().uuid));
        client.close();
    }
}

#[tokio::test]
async fn a_saved_session_continues_with_new_keys() {
    let (server, resolver, _) = Server::start().await;
    let client = sign_in(&resolver, TransportType::Tcp).await;
    client.ping().await.unwrap();
    let file = client.export_session(true).unwrap();
    let first = server.session().uuid;
    client.close();
    let client = SocialboxClient::restore(file, Some(resolver))
        .await
        .unwrap();
    assert!(client.ping().await.unwrap());
    assert_eq!(server.sessions.lock().unwrap().len(), 1);
    assert_ne!(server.session().uuid, first);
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
