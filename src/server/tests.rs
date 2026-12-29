use super::session::rpc_error;
use super::*;
use crate::crypto::{CryptoParams, KexKeyPair, SigningKeyPair};
use crate::encoding::Value;
use crate::error::{Error, Result, StandardError, VerificationReason};
use crate::objects::{ClientFinish, ClientHello, SessionInfo};
use crate::protocol::{EnvelopeType, VERSION, constant, now_ms};
use crate::rpc::{self, RpcState};
use crate::session::{EnvelopeHeader, SealedEnvelope, Session, seal_envelope};
use uuid::Uuid;

const MAX_FRAME: usize = 1 << 20;

fn hello(ephemeral: &KexKeyPair) -> ClientHello {
    ClientHello {
        version: VERSION.into(),
        crypto: CryptoParams::default(),
        ephemeral_key: ephemeral.public_key().clone(),
        server_domain: "coffee.com".into(),
    }
}

fn finish(signer: Option<&SigningKeyPair>) -> ClientFinish {
    ClientFinish {
        identify_as: signer.map(|_| crate::objects::PeerAddress::parse("john@coffee.com").unwrap()),
        identity_key: signer.map(|s| s.public_key().clone()),
        client_name: "test".into(),
        client_version: "1".into(),
        ..Default::default()
    }
}

fn begin() -> (Session, [u8; 32], PendingHandshake) {
    let server = ServerIdentity::new("coffee.com", SigningKeyPair::generate());
    let ephemeral = KexKeyPair::generate();
    let hello = hello(&ephemeral);
    let (answer, pending) = server.hello(hello.clone()).unwrap();
    let (session, transcript) = Session::establish(&hello, &answer, &ephemeral).unwrap();
    (session, transcript, pending)
}

fn info(session_uuid: Uuid) -> SessionInfo {
    SessionInfo {
        session_uuid,
        address: None,
        authenticated: true,
        flags: vec![],
        challenges: vec![],
        created: now_ms(),
        expires: now_ms() + 60_000,
    }
}

fn established(signer: Option<&SigningKeyPair>) -> (Session, PendingHandshake, ServerSession) {
    let (client, transcript, pending) = begin();
    let sealed = client
        .seal_finish(&transcript, finish(signer), signer, None)
        .unwrap();
    let finished = pending.finish(&sealed).unwrap().unwrap();
    let (session, answer) = finished.accept(&info(pending.session_uuid())).unwrap();
    assert!(client.open_finish(&answer).unwrap().session.is_some());
    (client, pending, session)
}

fn fails<T>(result: Result<T>, error: StandardError) {
    match result {
        Err(e) if e.is(error) => {}
        Err(e) => panic!("expected {error:?}, got {e}"),
        Ok(_) => panic!("expected {error:?}"),
    }
}

#[test]
fn hellos_that_do_not_fit_are_refused() {
    let server = ServerIdentity::new("coffee.com", SigningKeyPair::generate());
    let ephemeral = KexKeyPair::generate();
    let check = |error, change: fn(&mut ClientHello)| {
        let mut hello = hello(&ephemeral);
        change(&mut hello);
        fails(server.hello(hello), error);
    };
    check(StandardError::UnsupportedVersion, |h| {
        h.version = "2.0".into()
    });
    check(StandardError::UnsupportedAlgorithm, |h| {
        h.crypto.hash = "sha-1".into()
    });
    check(StandardError::WrongDomain, |h| {
        h.server_domain = "teapot.com".into()
    });
    check(StandardError::HandshakeFailed, |h| {
        h.ephemeral_key = SigningKeyPair::generate().public_key().clone()
    });
}

#[test]
fn finishes_that_do_not_hold_are_refused_sealed() {
    let signer = SigningKeyPair::generate();
    let check = |error: StandardError, change: fn(&mut ClientFinish)| {
        let (client, transcript, pending) = begin();
        let mut finish = finish(Some(&signer));
        change(&mut finish);
        let sealed = client
            .seal_finish(&transcript, finish, Some(&signer), None)
            .unwrap();
        let refusal = pending.finish(&sealed).unwrap().unwrap_err();
        let result = client.open_finish(&refusal).unwrap();
        assert_eq!(i64::from(result.error.unwrap().code), error.code());
    };
    check(StandardError::HandshakeFailed, |f| f.identity_key = None);
    check(StandardError::HandshakeFailed, |f| {
        f.identity_key = Some(KexKeyPair::generate().public_key().clone())
    });
    check(StandardError::HandshakeFailed, |f| {
        f.client_name = "x".repeat(65)
    });
    check(StandardError::HandshakeFailed, |f| {
        f.client_version = "x".repeat(33)
    });
    check(StandardError::HandshakeFailed, |f| {
        (f.identify_as, f.identity_key) = (None, None);
        f.renews = Some(Uuid::nil());
    });
    check(StandardError::InvalidSignature, |f| {
        f.identity_key = Some(SigningKeyPair::generate().public_key().clone())
    });
}

#[test]
fn a_handshake_finishes_once_and_for_its_transcript() {
    let signer = SigningKeyPair::generate();
    let account = SigningKeyPair::generate();
    let (client, transcript, pending) = begin();
    let seal = |t: &[u8]| {
        client
            .seal_finish(t, finish(Some(&signer)), Some(&signer), Some(&account))
            .unwrap()
    };
    let sealed = seal(&transcript);
    let mut forged = sealed.clone();
    *forged.payload.last_mut().unwrap() ^= 1;
    fails(pending.finish(&forged), StandardError::RpcBadRequest);
    fails(
        pending.finish(&client.seal_messages(&[]).unwrap()),
        StandardError::RpcBadRequest,
    );
    fails(
        pending.finish(&seal(&transcript)),
        StandardError::HandshakeFailed,
    );
    let finished = pending.finish(&sealed).unwrap().unwrap();
    assert!(finished.proves_account(account.public_key()));
    assert!(!finished.proves_account(signer.public_key()));
    fails(pending.finish(&sealed), StandardError::RpcBadRequest);

    let (client, _, pending) = begin();
    let sealed = client
        .seal_finish(&transcript, finish(Some(&signer)), Some(&signer), None)
        .unwrap();
    assert!(pending.finish(&sealed).unwrap().is_err());
}

#[test]
fn keys_are_dropped_after_their_lifetime() {
    let (client, _, session) = established(None);
    let old = ServerSession::restore(SessionState {
        keys_created: now_ms() - constant::TRANSPORT_KEY_LIFETIME_MS - 1,
        ..session.state()
    })
    .unwrap();
    fails(
        old.receive(&client.seal_messages(&rpc::empty_messages()).unwrap()),
        StandardError::SessionExpired,
    );
}

#[test]
fn envelopes_are_checked_in_order() {
    let (client, pending, session) = established(Some(&SigningKeyPair::generate()));
    let body = rpc::empty_messages();
    let good = client.seal_messages(&body).unwrap();
    fails(
        session.receive(&SealedEnvelope {
            payload: vec![0; constant::MAX_FRAME_SIZE + 1],
            ..good.clone()
        }),
        StandardError::RequestTooLarge,
    );
    let mut other = good.clone();
    other.header.session = Uuid::nil();
    fails(session.receive(&other), StandardError::SessionNotFound);
    let mut tampered = good.clone();
    tampered.header.seq += 1;
    fails(session.receive(&tampered), StandardError::RpcBadRequest);
    for time in [now_ms() - 120_000, i64::MIN, i64::MAX] {
        let header = EnvelopeHeader {
            time,
            ..EnvelopeHeader::now(EnvelopeType::Messages, session.uuid(), 50)
        };
        fails(
            session.receive(&seal_envelope(header, &pending.keys.c2s, &body).unwrap()),
            StandardError::ClockSkew,
        );
    }
    assert!(session.receive(&good).unwrap().is_empty());
    fails(session.receive(&good), StandardError::ReplayDetected);
    fails(
        session.receive(&client.seal_messages(b"nonsense").unwrap()),
        StandardError::RpcBadRequest,
    );
}

#[test]
fn replayed_calls_learn_where_the_server_is() {
    let (client, _, session) = established(None);
    let state = RpcState::client();
    let call = || {
        state
            .call(crate::encoding::schema::method("ping").unwrap(), Value::Nil)
            .unwrap()
    };
    let first = call();
    let sealed = client.seal_messages(&state.flush().unwrap()).unwrap();
    assert_eq!(session.receive(&sealed).unwrap().len(), 1);
    assert!(
        session.receive(&sealed).unwrap().is_empty(),
        "it does not run again"
    );
    let refusal = client.open(&session.flush().unwrap().unwrap()).unwrap();
    state.receive(&refusal.body, MAX_FRAME).unwrap();
    let error = futures_util::future::FutureExt::now_or_never(first.result())
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (
            error.data("reason").and_then(Value::as_str),
            error.data("highest").and_then(Value::as_i64)
        ),
        (Some("seen"), Some(2))
    );

    // a session restored further on tells the client that its call never ran
    let restored = ServerSession::restore(SessionState {
        client_seq: 100,
        server_seq: 100,
        ..session.state()
    })
    .unwrap();
    let state = RpcState::client();
    let second = state
        .call(crate::encoding::schema::method("ping").unwrap(), Value::Nil)
        .unwrap();
    restored
        .receive(&client.seal_messages(&state.flush().unwrap()).unwrap())
        .unwrap();
    state
        .receive(
            &client
                .open(&restored.flush().unwrap().unwrap())
                .unwrap()
                .body,
            MAX_FRAME,
        )
        .unwrap();
    let error = futures_util::future::FutureExt::now_or_never(second.result())
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (
            error.data("reason").and_then(Value::as_str),
            error.data("highest").and_then(Value::as_i64)
        ),
        (Some("stale"), Some(100))
    );
}

#[test]
fn failures_inside_a_method_become_rpc_errors() {
    assert!(
        rpc_error(Error::protocol(StandardError::TooManyRequests, ""))
            .is(StandardError::RateLimited)
    );
    assert!(rpc_error(Error::protocol(StandardError::Forbidden, "")).is(StandardError::Forbidden));
    assert!(
        rpc_error(Error::verification(VerificationReason::BadSignature, ""))
            .is(StandardError::InvalidSignature)
    );
    let io = rpc_error(std::io::Error::other("/var/lib/secret").into());
    assert!(io.is(StandardError::InternalServerError) && !io.to_string().contains("secret"));
}
