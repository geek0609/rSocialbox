//! The RPC state, tested from both sides.

use super::*;
use crate::encoding::map_get;

#[test]
fn calls_pipeline_on_the_function_set() {
    let state = RpcState::client();
    let ping = schema::method("ping").unwrap();
    let pending = state.call(ping, Value::Map(vec![])).unwrap();
    assert_eq!(pending.question(), 2);
    let body = state.flush().unwrap();
    assert!(state.flush().is_none());
    let reader = schema::unpack(&body, 1 << 16).unwrap();
    let root = reader
        .get_root::<RawPointerReader>()
        .unwrap()
        .0
        .get_struct(None)
        .unwrap();
    let list = struct_list::Reader::<rpc_capnp::message::Owned>::get_from_pointer(
        &root.get_pointer_field(0),
        None,
    )
    .unwrap();
    assert_eq!(list.len(), 3);
    assert!(matches!(
        list.get(0).which(),
        Ok(message::Which::Bootstrap(_))
    ));
    let Ok(message::Which::Call(Ok(call))) = list.get(2).which() else {
        panic!("not a call")
    };
    assert_eq!(
        (call.get_interface_id(), call.get_method_id()),
        (interface::CORE, 0)
    );
}

#[test]
fn the_listener_survives_params() {
    assert_eq!(crate::encoding::to_value(&listener()).unwrap(), listener());
}

#[test]
fn listener_parameters_carry_a_capability() {
    let state = RpcState::client();
    let subscribe = schema::method("updatesSubscribe").unwrap();
    let params =
        crate::encoding::map([("listener", listener()), ("streams", Value::Array(vec![]))]);
    let _pending = state.call(subscribe, params).unwrap();
    assert!(state.flush().is_some());
}

const MAX: usize = 1 << 24;

fn connected() -> (RpcState, RpcState) {
    let server = RpcState::server(MAX);
    server.offer(vec![interface::CORE, interface::BOARDS]);
    (RpcState::client(), server)
}

/// Carries everything one side has queued to the other.
fn carry(from: &RpcState, to: &RpcState) -> Received {
    let mut all = Received::default();
    while let Some(body) = from.flush() {
        let received = to.receive(&body, MAX).unwrap();
        all.pages.extend(received.pages);
        all.calls.extend(received.calls);
        all.queued |= received.queued;
    }
    all
}

fn method(name: &str) -> &'static Method {
    schema::method(name).unwrap()
}

/// The exports and answers a state holds.
fn held(state: &RpcState) -> (usize, usize) {
    let inner = state.lock();
    (inner.exports.len(), inner.answers.len())
}

fn done(mut pending: Pending) -> Result<Value> {
    pending.result.try_recv().expect("the call was answered")
}

/// Writes one envelope of messages.
fn envelope(count: u32, mut write: impl FnMut(u32, message::Builder<'_>)) -> Vec<u8> {
    let mut message = Builder::new_default();
    let mut list = message_list(&mut message, count);
    for i in 0..count {
        write(i, list.reborrow().get(i));
    }
    schema::pack(&message)
}

fn promised_call(
    mut m: message::Builder<'_>,
    question: u32,
    on: u32,
    path: &[u16],
    interface: u64,
    number: u16,
) {
    let mut call = m.reborrow().init_call();
    call.set_question_id(question);
    call.set_interface_id(interface);
    call.set_method_id(number);
    let mut promised = call.init_target().init_promised_answer();
    promised.set_question_id(on);
    let mut transform = promised.init_transform(path.len() as u32);
    for (i, field) in path.iter().enumerate() {
        transform
            .reborrow()
            .get(i as u32)
            .set_get_pointer_field(*field);
    }
}

#[test]
fn calls_are_answered_in_any_order() {
    let (client, server) = connected();
    let first = client.call(method("ping"), Value::Nil).unwrap();
    let second = client
        .call(
            method("boardsListDirectory"),
            map([("page", Value::from(2)), ("limit", Value::from(10))]),
        )
        .unwrap();
    let calls = carry(&client, &server).calls;
    assert_eq!(
        calls
            .iter()
            .map(|c| c.method.name.as_str())
            .collect::<Vec<_>>(),
        ["ping", "boardsListDirectory"]
    );
    // numbered pages arrive beside the other parameters, as they were given
    assert_eq!(
        map_get(&calls[1].params, "page").and_then(Value::as_i64),
        Some(2)
    );
    assert_eq!(
        map_get(&calls[1].params, "limit").and_then(Value::as_i64),
        Some(10)
    );
    let mut refusal = Error::protocol(StandardError::QuotaExceeded, "full");
    if let Error::Protocol { data, .. } = &mut refusal {
        *data = Some(map([("limit", Value::from(5))]));
    }
    server.answer(calls[1].id, Err(refusal));
    carry(&server, &client);
    let error = done(second).unwrap_err();
    assert!(
        error.is(StandardError::QuotaExceeded)
            && error.data("limit").and_then(Value::as_i64) == Some(5),
        "{error}"
    );
    server.answer(calls[0].id, Ok(Value::from(true)));
    carry(&server, &client);
    assert_eq!(done(first).unwrap(), Value::from(true));
    // answered methods hold nothing; the session and two function sets stay
    assert_eq!(server.lock().answers.len(), 3);
    assert!(!client.has_queued() && !server.has_queued());
}

#[test]
fn results_that_cannot_be_written_fail_their_own_call() {
    let (client, server) = connected();
    let pending = client.call(method("ping"), Value::Nil).unwrap();
    let calls = carry(&client, &server).calls;
    server.answer(calls[0].id, Ok(Value::Map(vec![])));
    carry(&server, &client);
    assert!(
        done(pending)
            .unwrap_err()
            .is(StandardError::InternalServerError)
    );
}

#[test]
fn unknown_targets_fail_the_calls_on_them() {
    let (client, server) = connected();
    let refused = client
        .call(method("chatsListDirectory"), Value::Nil)
        .unwrap();
    let fine = client.call(method("ping"), Value::Nil).unwrap();
    let calls = carry(&client, &server).calls;
    assert_eq!(
        calls.len(),
        1,
        "a function set that is not offered hands out nothing"
    );
    server.answer(calls[0].id, Ok(Value::from(true)));
    carry(&server, &client);
    assert!(
        done(refused)
            .unwrap_err()
            .is(StandardError::RpcMethodNotFound)
    );
    assert!(done(fine).is_ok());
    // a method's answer holds no capability, whether it runs or is unknown
    let body = envelope(2, |i, m| match i {
        0 => promised_call(m, 90, 0, &[], interface::CORE, 0),
        _ => promised_call(m, 91, 77, &[0], interface::CORE, 0),
    });
    assert!(server.receive(&body, MAX).unwrap().calls.is_empty());
    assert_eq!(server.lock().replies.len(), 2);
    // a call on its own answer would wait for itself
    let body = envelope(1, |_, m| promised_call(m, 92, 92, &[], interface::CORE, 0));
    assert!(server.receive(&body, MAX).unwrap().calls.is_empty());
    assert_eq!(server.lock().replies.len(), 3);
}

#[test]
fn a_late_finish_keeps_its_place_until_the_return() {
    let (client, server) = connected();
    let pending = client.call(method("ping"), Value::Nil).unwrap();
    let question = pending.question();
    let calls = carry(&client, &server).calls;
    let before = server.lock().answers.len();
    server
        .receive(
            &envelope(1, |_, m| m.init_finish().set_question_id(question)),
            MAX,
        )
        .unwrap();
    assert_eq!(
        server.lock().answers.len(),
        before,
        "a call still running counts against the limit"
    );
    client.cancel(question);
    server.answer(calls[0].id, Ok(Value::from(true)));
    carry(&server, &client);
    assert_eq!(server.lock().answers.len(), before - 1);
    // finishing the function set, and releasing its capability, drops the export
    assert_eq!(server.lock().exports.len(), 2);
    server
        .receive(
            &envelope(1, |_, m| {
                let mut f = m.init_finish();
                f.set_question_id(1);
                f.set_release_result_caps(true);
            }),
            MAX,
        )
        .unwrap();
    assert_eq!(held(&server), (1, 1));
}

#[test]
fn more_than_the_limits_is_refused() {
    let (client, server) = connected();
    let pending: Vec<_> = (0..100)
        .map(|_| client.call(method("ping"), Value::Nil).unwrap())
        .collect();
    let calls = carry(&client, &server).calls;
    assert_eq!(
        calls.len(),
        MAX_ANSWERS - 2,
        "the session and its function set are held too"
    );
    carry(&server, &client);
    calls
        .iter()
        .for_each(|c| server.answer(c.id, Ok(Value::from(true))));
    carry(&server, &client);
    let (good, bad): (Vec<_>, Vec<_>) = pending.into_iter().map(done).partition(Result::is_ok);
    assert_eq!((good.len(), bad.len()), (calls.len(), 100 - calls.len()));
    assert!(
        bad.iter()
            .all(|e| e.as_ref().unwrap_err().is(StandardError::ServerUnavailable))
    );

    for breaks in [
        envelope(129, |_, m| m.init_finish().set_question_id(5)),
        envelope(2, |_, m| promised_call(m, 7, 1, &[0], interface::CORE, 0)),
        envelope(1, |_, m| {
            promised_call(m, 7, 1, &[0; 5], interface::CORE, 0)
        }),
        envelope(1, |_, mut m| {
            promised_call(m.reborrow(), 7, 1, &[0], interface::CORE, 0);
            let Ok(message::Which::Call(Ok(call))) = m.which() else {
                unreachable!()
            };
            call.init_params()
                .init_cap_table(1)
                .get(0)
                .set_sender_promise(1);
        }),
        envelope(1, |_, m| m.init_abort().set_reason("no")),
        b"nonsense".to_vec(),
    ] {
        let (client, server) = connected();
        let _pending = client.call(method("ping"), Value::Nil).unwrap();
        let call = carry(&client, &server).calls.remove(0);
        carry(&server, &client);
        assert!(server.receive(&breaks, MAX).is_err());
        // the server starts over, and the calls of before go nowhere
        assert_eq!(held(&server), (0, 0));
        server.answer(call.id, Ok(Value::from(true)));
        assert!(!server.has_queued() && !server.listen(call.id));
    }
}

#[test]
fn a_bootstrap_starts_over() {
    let (client, server) = connected();
    let lost = client.call(method("ping"), Value::Nil).unwrap();
    let old = carry(&client, &server).calls.remove(0);
    client.fail(&Error::Closed);
    assert!(
        done(lost).is_err()
            && client.is_aborted()
            && client.call(method("ping"), Value::Nil).is_err()
    );
    let client = RpcState::client();
    let pending = client.call(method("ping"), Value::Nil).unwrap();
    let call = carry(&client, &server).calls.remove(0);
    // both have the same question id
    server.answer(old.id, Ok(Value::from(false)));
    server.answer(call.id, Ok(Value::from(true)));
    carry(&server, &client);
    assert_eq!(done(pending).unwrap(), Value::from(true));
}

#[test]
fn a_late_answer_is_finished_without_another_call() {
    let client = RpcState::client();
    let late = envelope(1, |_, m| {
        let mut answer = m.init_return();
        answer.set_answer_id(7);
        answer.init_results();
    });
    assert!(client.receive(&late, MAX).unwrap().queued);
    assert!(client.flush().is_some());
}

#[test]
fn envelopes_stay_within_the_budget() {
    let server = RpcState::server(3000);
    server.offer(vec![interface::CORE]);
    let client = RpcState::client();
    let pending: Vec<_> = (0..5)
        .map(|_| client.call(method("settingsSetOtp"), Value::Nil).unwrap())
        .collect();
    let calls = carry(&client, &server).calls;
    // random text does not pack
    let text = |n: usize| Value::from(hex::encode(crate::crypto::random_bytes(n / 2)));
    calls[..4]
        .iter()
        .for_each(|c| server.answer(c.id, Ok(text(1200))));
    server.answer(calls[4].id, Ok(text(4000)));
    let mut sizes = vec![];
    while let Some(body) = server.flush() {
        sizes.push(body.len());
        client.receive(&body, MAX).unwrap();
    }
    assert!(
        sizes.len() == 2 && sizes.iter().all(|s| *s < 3000),
        "{sizes:?}"
    );
    let mut results: Vec<_> = pending.into_iter().map(done).collect();
    assert!(
        results
            .pop()
            .unwrap()
            .unwrap_err()
            .is(StandardError::LimitExceeded),
        "no envelope could carry it"
    );
    assert!(results.iter().all(Result::is_ok));
}

#[test]
fn pushes_reach_the_listener_within_the_window() {
    let (client, server) = connected();
    let subscribe = || {
        client
            .call(
                method("updatesSubscribe"),
                map([("listener", listener()), ("streams", Value::Array(vec![]))]),
            )
            .unwrap()
    };
    let page = map([
        ("stream", Value::from("account")),
        ("after", Value::from(1)),
        ("cursor", Value::from(2)),
    ]);
    assert!(!server.push(page.clone()).unwrap(), "nobody listens");
    for _ in 0..2 {
        // subscribing again passes the same listener once more
        let pending = subscribe();
        let call = carry(&client, &server).calls.remove(0);
        assert!(server.listen(call.id));
        server.answer(call.id, Ok(Value::Nil));
        carry(&server, &client);
        done(pending).unwrap();
    }
    let sent = (0..10)
        .filter(|_| server.push(page.clone()).unwrap())
        .count();
    assert_eq!((sent, server.can_push()), (PUSH_WINDOW, false));
    let received = carry(&server, &client);
    assert_eq!(received.pages.len(), PUSH_WINDOW);
    assert_eq!(
        map_get(&received.pages[0], "stream").and_then(Value::as_str),
        Some("account")
    );
    assert!(received.queued, "acknowledgements");
    carry(&client, &server);
    assert!(server.can_push());
    // a call that does not keep its listener gives it back, and the one before stays
    let pending = subscribe();
    let call = carry(&client, &server).calls.remove(0);
    server.answer(call.id, Ok(Value::Nil));
    carry(&server, &client);
    done(pending).unwrap();
    assert_eq!(client.lock().exports[&0].references, 2);
    assert!(server.push(page.clone()).unwrap());
    server.stop_listening();
    carry(&server, &client);
    assert!(client.lock().exports.is_empty() && server.lock().imports.is_empty());
    carry(&client, &server);
    assert!(!server.push(page).unwrap() && !server.is_listening());
}

#[test]
fn a_refused_envelope_answers_every_call() {
    let (client, server) = connected();
    let pending = client.call(method("ping"), Value::Nil).unwrap();
    let body = client.flush().unwrap();
    let mut error = Error::protocol(StandardError::ReplayDetected, "again");
    if let Error::Protocol { data, .. } = &mut error {
        *data = Some(map([
            ("reason", Value::from("stale")),
            ("highest", Value::from(9)),
        ]));
    }
    let refusal = refuse_all(&body, MAX, &error).unwrap().unwrap();
    client.receive(&refusal, MAX).unwrap();
    let refused = done(pending).unwrap_err();
    assert!(
        refused.is(StandardError::ReplayDetected)
            && refused.data("highest").and_then(Value::as_i64) == Some(9)
    );
    assert!(
        refuse_all(&empty_messages(), MAX, &error)
            .unwrap()
            .is_none()
    );
    assert!(!server.has_queued());
}

#[test]
fn unknown_messages_come_back_unimplemented() {
    let (client, server) = connected();
    server
        .receive(&envelope(1, |_, m| m.init_resolve().set_promise_id(3)), MAX)
        .unwrap();
    let body = server.flush().unwrap();
    read_messages(&body, MAX, |list| {
        assert!(matches!(
            list.unwrap().get(0).which(),
            Ok(message::Which::Unimplemented(_))
        ));
        Ok(())
    })
    .unwrap();
    // and one that comes back is not answered again
    assert!(!client.receive(&body, MAX).unwrap().queued);
}
