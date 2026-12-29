//! Call signals.

use crate::support::{
    COFFEE, OFFER_SDP, TEAPOT, await_message, register, register_at, require_servers, resolver,
};
use rsocialbox::SocialboxClient;
use rsocialbox::crypto::uuid_v7;
use rsocialbox::protocol::TransportType;

/// The first signal of a scope's call stream that matches, opened and verified.
async fn await_signal(
    client: &SocialboxClient,
    scope: &str,
    wanted: impl Fn(&rsocialbox::objects::P2pSignal) -> bool,
) -> rsocialbox::objects::P2pSignal {
    for _ in 0..40 {
        if let Some(page) = client.p2p().poll(scope, 0).await.unwrap()
            && let Some(found) = client
                .p2p()
                .open(&page)
                .await
                .into_iter()
                .map(|r| r.signal)
                .find(|s| wanted(s))
        {
            return found;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    panic!("the signal never arrived at {scope}");
}

fn offer() -> rsocialbox::objects::P2pPayload {
    rsocialbox::objects::P2pPayload {
        sdp: Some(OFFER_SDP.into()),
        ..Default::default()
    }
}

#[tokio::test]
async fn ice_servers_come_with_credentials() {
    let resolver = require_servers!();
    let (_, alice) = register(&resolver, TransportType::Tcp).await;
    let servers = alice.p2p().ice_servers().await.unwrap();
    assert!(!servers.is_empty(), "the server offers STUN or TURN");
    for server in servers
        .iter()
        .filter(|s| s.urls.iter().any(|u| u.starts_with("turn")))
    {
        assert!(
            server.username.is_some() && server.credential.is_some(),
            "{:?}",
            server.urls
        );
        // a client can only use what it can reach: a docker alias resolves inside the docker network alone
        assert!(
            server.urls.iter().all(|u| !u.contains("coturn")),
            "{:?}",
            server.urls
        );
    }
    alice.close();
}

#[tokio::test]
async fn direct_call_signals_reach_the_peer() {
    use rsocialbox::objects::{DirectChat, InboxMessageType, P2pMediaType, P2pSignalType};
    let resolver = require_servers!();
    let (alice_id, alice) = register_at(&resolver, COFFEE, TransportType::Tcp).await;
    let (bob_id, bob) = register_at(&resolver, TEAPOT, TransportType::Tcp).await;

    let chat = alice
        .chats()
        .start_direct(&bob_id.address, None)
        .await
        .unwrap();
    bob.chats()
        .accept_invite(&await_message(&bob, InboxMessageType::ChatInvite).await)
        .await
        .unwrap();
    let mut active = false;
    for _ in 0..40 {
        let _ = alice.chats().sync_direct().await;
        if alice
            .chats()
            .list_direct_chats_with(&bob_id.address)
            .await
            .unwrap()
            .iter()
            .any(|c| c.chat_uuid == chat.chat_uuid && c.state == DirectChat::ACTIVE)
        {
            active = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    assert!(active, "the direct chat became active on alice's side");
    let scope = rsocialbox::objects::direct_chat(&chat.chat_uuid);

    // alice rings, and bob's own stream carries it
    let call = alice
        .p2p()
        .ring(&chat.chat_uuid, vec![P2pMediaType::Audio])
        .await
        .unwrap();
    let ring = await_signal(&bob, &scope, |s| {
        s.kind == Some(P2pSignalType::Ring) && s.call_uuid == call
    })
    .await;
    assert_eq!(ring.from, alice_id.address);
    assert!(ring.payload.call_key.is_some());

    // bob answers, and alice hears it with the key to seal to
    bob.p2p()
        .accept(&chat.chat_uuid, call, vec![P2pMediaType::Audio])
        .await
        .unwrap();
    let accept = await_signal(&alice, &scope, |s| {
        s.kind == Some(P2pSignalType::Accept) && s.call_uuid == call
    })
    .await;
    let bob_call_key = accept
        .payload
        .call_key
        .clone()
        .expect("an accept carries the call key");

    // alice's offer is sealed to bob's device, and only bob opens it
    alice
        .p2p()
        .send_directed(
            &scope,
            call,
            P2pSignalType::Offer,
            &bob_id.address,
            &accept.signer,
            &bob_call_key,
            None,
            offer(),
        )
        .await
        .unwrap();
    let opened = await_signal(&bob, &scope, |s| {
        s.kind == Some(P2pSignalType::Offer) && s.call_uuid == call
    })
    .await;
    assert_eq!(opened.payload.sdp.as_deref(), Some(OFFER_SDP));

    // bob's answer goes back to the device that rang
    bob.p2p()
        .send_directed(
            &scope,
            call,
            P2pSignalType::Answer,
            &alice_id.address,
            &ring.signer,
            ring.payload.call_key.as_ref().unwrap(),
            None,
            offer(),
        )
        .await
        .unwrap();
    await_signal(&alice, &scope, |s| {
        s.kind == Some(P2pSignalType::Answer) && s.call_uuid == call
    })
    .await;
    alice.close();
    bob.close();
}

#[tokio::test]
async fn group_call_signals_reach_both_sessions() {
    use rsocialbox::objects::{
        ChatSettings, P2pCallSettings, P2pCapacity, P2pControl, P2pControlType, P2pMediaType,
        P2pPayload, P2pPolicy, P2pSignalType,
    };
    let resolver = require_servers!();
    let (alice_id, alice) = register_at(&resolver, COFFEE, TransportType::Tcp).await;
    let (bob_id, bob) = register_at(&resolver, COFFEE, TransportType::Tcp).await;
    let name = format!("calls_{}", &uuid_v7().simple().to_string()[20..]);
    let space = alice
        .chats()
        .create_group(&name, ChatSettings::group("Call test", None))
        .await
        .unwrap()
        .chat;
    bob.chats().join(&space).await.unwrap();
    let scope = space.to_string();
    let capacity = Some(P2pCapacity {
        send: true,
        direct_slots: 8,
        forward_slots: 0,
    });
    let settings = P2pCallSettings {
        title: Some("Standup".into()),
        video: Some(P2pPolicy::Everyone),
        screen: Some(P2pPolicy::Everyone),
        speak: Some(P2pPolicy::Everyone),
    };

    // alice starts the call; bob sees it running before he joins
    let call = uuid_v7();
    alice
        .p2p()
        .join(
            &space,
            call,
            vec![P2pMediaType::Audio],
            capacity,
            Some(settings),
        )
        .await
        .unwrap();
    let seen = bob
        .p2p()
        .get_call(&space)
        .await
        .unwrap()
        .expect("bob sees the call");
    assert_eq!(seen.call_uuid, call);
    assert!(
        seen.participants
            .iter()
            .any(|p| p.account == alice_id.address),
        "{:?}",
        seen.participants
    );

    // bob joins; both see both, and alice's stream carries bob's join
    bob.p2p()
        .join(&space, call, vec![P2pMediaType::Audio], capacity, None)
        .await
        .unwrap();
    for viewer in [&alice, &bob] {
        let view = viewer.p2p().get_call(&space).await.unwrap().unwrap();
        assert_eq!(view.participants.len(), 2, "{:?}", view.participants);
    }
    await_signal(&alice, &scope, |s| {
        s.kind == Some(P2pSignalType::Join) && s.from == bob_id.address
    })
    .await;

    // alice runs the group: she may moderate bob and change the settings, and bob neither
    let hers = alice.p2p().get_call(&space).await.unwrap().unwrap();
    assert!(hers.may_change_settings && hers.moderated == [bob_id.address.clone()].into());
    let his = bob.p2p().get_call(&space).await.unwrap().unwrap();
    assert!(!his.may_change_settings && his.moderated.is_empty());
    assert_eq!(his.may_send[&bob_id.address].len(), 3);
    let admins_only = P2pCallSettings {
        title: Some("Standup".into()),
        video: Some(P2pPolicy::Off),
        screen: Some(P2pPolicy::Admins),
        speak: Some(P2pPolicy::Everyone),
    };
    let payload = P2pPayload {
        settings: Some(admins_only),
        ..Default::default()
    };
    alice
        .p2p()
        .signal_group(&space, call, P2pSignalType::Settings, payload)
        .await
        .unwrap();
    let quieter = P2pPayload {
        control: Some(P2pControl {
            kind: Some(P2pControlType::Volume),
            target: Some(bob_id.address.clone()),
            target_key: None,
            volume: 50,
        }),
        ..Default::default()
    };
    alice
        .p2p()
        .signal_group(&space, call, P2pSignalType::Control, quieter)
        .await
        .unwrap();
    let his = bob.p2p().get_call(&space).await.unwrap().unwrap();
    assert_eq!(his.may_send[&bob_id.address], [P2pMediaType::Audio]);
    assert_eq!(
        his.may_send[&alice_id.address],
        [P2pMediaType::Audio, P2pMediaType::Screen]
    );
    assert_eq!(his.volumes[&bob_id.address], 50);
    // bob turns listener, and is still in the call once
    let listener = Some(P2pCapacity {
        send: false,
        direct_slots: 8,
        forward_slots: 0,
    });
    bob.p2p()
        .join(&space, call, vec![], listener, None)
        .await
        .unwrap();
    let view = alice.p2p().get_call(&space).await.unwrap().unwrap();
    assert_eq!(view.participants.len(), 2);

    // bob's offer routes to alice's session and opens only there
    let view = bob.p2p().get_call(&space).await.unwrap().unwrap();
    let alice_there = view
        .participants
        .iter()
        .find(|p| p.account == alice_id.address)
        .unwrap();
    bob.p2p()
        .send_directed(
            &scope,
            call,
            P2pSignalType::Offer,
            &alice_id.address,
            &alice_there.device_key,
            alice_there.call_key.as_ref().unwrap(),
            alice_there.route,
            offer(),
        )
        .await
        .unwrap();
    let opened = await_signal(&alice, &scope, |s| {
        s.kind == Some(P2pSignalType::Offer) && s.from == bob_id.address
    })
    .await;
    assert_eq!(opened.payload.sdp.as_deref(), Some(OFFER_SDP));
    alice.close();
    bob.close();
}
