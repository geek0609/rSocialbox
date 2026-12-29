//! Chats: messages and what is done to them, moderation, files, live updates and what devices share.

use crate::support::{
    COFFEE, TEAPOT, await_message, eventually, register, register_at, require_servers, resolver,
    sign_in, space_name,
};
use rsocialbox::SocialboxClient;
use rsocialbox::client::{ChatChange, ChatLiveEvent, SpaceMethods};
use rsocialbox::crypto::random_bytes;
use rsocialbox::objects::{
    ChatContent, ChatEntryType, ChatSettings, InboxMessageType, PeerAddress, Shareable,
    SpaceAddress, SpacePermission, SpaceRole, direct_chat,
};
use rsocialbox::protocol::TransportType;
use rsocialbox::verify::space_roles::SpaceState;
use uuid::Uuid;

async fn group(owner: &SocialboxClient) -> SpaceAddress {
    let settings = ChatSettings::group("Test chat", None);
    let created = owner.chats().create_group(&space_name(), settings).await;
    created.unwrap().chat
}

async fn say(client: &SocialboxClient, chat: &SpaceAddress, text: &str) -> Uuid {
    let content = ChatContent::text(text);
    let sent = client.chats().send(chat, content, None).await;
    sent.unwrap().message_uuid
}

/// A private chat whose guests accepted their invitations.
async fn private_group(
    owner: &SocialboxClient,
    guests: &[(&PeerAddress, &SocialboxClient)],
) -> SpaceAddress {
    let settings = ChatSettings::private_group("Private", None);
    let chat = owner.chats().create_private(COFFEE, settings).await;
    let chat = chat.unwrap();
    for (address, guest) in guests {
        let invited = owner.chats().invite(&chat, address, None, vec![]).await;
        invited.unwrap();
        let invite = await_message(guest, InboxMessageType::ChatInvite).await;
        guest.chats().accept_invite(&invite).await.unwrap();
    }
    chat
}

#[tokio::test]
async fn messages_are_answered_edited_and_deleted() {
    let resolver = require_servers!();
    let (_, alice) = register(&resolver, TransportType::Tcp).await;
    let (_, bob) = register_at(&resolver, TEAPOT, TransportType::Tcp).await;
    let chat = group(&alice).await;
    bob.chats().join(&chat).await.unwrap();
    let hello = say(&alice, &chat, "Hello").await;
    let content = ChatContent::text("Hi");
    let answer = bob.chats().send(&chat, content, Some(hello)).await;
    assert_eq!(answer.unwrap().reply_to_uuid, Some(hello));

    let edited = ChatContent::text("Hello there");
    alice.chats().edit(&chat, hello, edited).await.unwrap();
    let foreign = ChatContent::text("Forged");
    assert!(bob.chats().edit(&chat, hello, foreign).await.is_err());
    bob.chats().react(&chat, hello, "👍").await.unwrap();

    let views = bob.chats().get_messages(&chat, &[hello]).await.unwrap();
    let text = views[0].content.as_ref().unwrap().plain_text();
    assert_eq!(text.as_deref(), Some("Hello there"));
    assert_eq!(views[0].reactions.get("👍"), Some(&1));
    assert!(bob.chats().verify(&views[0]).await.unwrap());

    alice.chats().delete_message(&chat, hello).await.unwrap();
    let views = bob.chats().get_messages(&chat, &[hello]).await.unwrap();
    assert!(views.iter().all(|v| v.deleted && v.content.is_none()));
    alice.close();
    bob.close();
}

#[tokio::test]
async fn administrators_act_within_their_permissions() {
    let resolver = require_servers!();
    let (_, alice) = register(&resolver, TransportType::Tcp).await;
    let (bob_id, bob) = register(&resolver, TransportType::Tcp).await;
    let (carol_id, carol) = register(&resolver, TransportType::Tcp).await;
    let chat = group(&alice).await;
    bob.chats().join(&chat).await.unwrap();
    carol.chats().join(&chat).await.unwrap();
    let message = say(&carol, &chat, "Spam").await;
    let remove = ChatChange {
        message: Some(message),
        ..ChatChange::of(ChatEntryType::RemoveMessage, None)
    };

    assert!(bob.chats().append(&chat, remove.clone()).await.is_err());
    let permissions = vec![SpacePermission::Moderate];
    alice
        .chats()
        .set_role(&chat, &bob_id.address, SpaceRole::Admin, permissions)
        .await
        .unwrap();
    bob.chats().append(&chat, remove).await.unwrap();
    let views = alice.chats().get_messages(&chat, &[message]).await;
    assert!(views.unwrap().iter().all(|v| v.removed));
    let banned = bob.chats().ban(&chat, &carol_id.address, 0).await;
    assert!(banned.is_err(), "moderating does not include banning");

    alice
        .chats()
        .ban(&chat, &carol_id.address, 0)
        .await
        .unwrap();
    let state = alice.chats().get_state(&chat).await.unwrap();
    assert_eq!(state.role_of(Some(&carol_id.address)), SpaceRole::Banned);
    let content = ChatContent::text("More");
    assert!(carol.chats().send(&chat, content, None).await.is_err());
    for client in [alice, bob, carol] {
        client.close();
    }
}

#[tokio::test]
async fn private_chats_keep_files_and_members_to_themselves() {
    let resolver = require_servers!();
    let (_, alice) = register(&resolver, TransportType::Tcp).await;
    let (bob_id, bob) = register(&resolver, TransportType::Tcp).await;
    let (carol_id, carol) = register(&resolver, TransportType::Tcp).await;
    let chat = private_group(&alice, &[(&bob_id.address, &bob)]).await;
    let data = random_bytes(200_000);
    let kind = "application/octet-stream";
    let file = bob
        .chats()
        .upload_file(&chat, &data, "data.bin", kind)
        .await;
    let file = file.unwrap();
    let content = ChatContent {
        items: vec![Shareable::file(file.clone())],
        ..ChatContent::text("The data")
    };
    bob.chats().send(&chat, content, None).await.unwrap();

    let view = alice.chats().read_private(&chat).await.unwrap();
    let received = view.messages.iter().find_map(|m| m.content.as_ref());
    assert_eq!(received.unwrap().files(), [&file]);
    let opened = alice.chats().download_file(Some(&chat), &file).await;
    assert_eq!(opened.unwrap(), data);
    let stranger = carol.chats().download_file(Some(&chat), &file).await;
    assert!(stranger.is_err());

    // members neither invite others nor promote themselves
    let invited = bob
        .chats()
        .invite(&chat, &carol_id.address, None, vec![])
        .await;
    assert!(invited.is_err());
    let promoted = bob
        .chats()
        .set_role(&chat, &bob_id.address, SpaceRole::Admin, vec![])
        .await;
    assert!(promoted.is_err());
    for client in [alice, bob, carol] {
        client.close();
    }
}

#[tokio::test]
async fn live_streams_deliver_messages_and_typing() {
    let resolver = require_servers!();
    let (_, alice) = register(&resolver, TransportType::Tcp).await;
    let (bob_id, bob) = register(&resolver, TransportType::Tcp).await;
    let chat = group(&alice).await;
    bob.chats().join(&chat).await.unwrap();
    let chats = std::slice::from_ref(&chat);
    let mut live = alice.chats().subscribe_live(chats, false).await.unwrap();
    let sent = say(&bob, &chat, "Live").await;

    let (mut typed, mut arrived) = (false, false);
    let both = async {
        while !(typed && arrived) {
            match live.next().await.expect("the stream goes on") {
                ChatLiveEvent::Signal(signal) => {
                    typed |= signal.from.as_ref() == Some(&bob_id.address);
                }
                ChatLiveEvent::Live(page) => {
                    let mut messages = page.messages.iter().filter_map(|v| v.message.as_ref());
                    arrived |= messages.any(|m| m.message_uuid == sent);
                }
                _ => {}
            }
        }
    };
    let limit = std::time::Duration::from_secs(30);
    // nothing keeps a typing signal for a stream that is still opening, so bob goes on typing
    let typing = async {
        loop {
            bob.chats().typing(&chat).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    };
    let both = async {
        tokio::select! {
            () = both => {}
            () = typing => {}
        }
    };
    let done = tokio::time::timeout(limit, both).await;
    assert!(done.is_ok(), "typed: {typed}, arrived: {arrived}");
    alice.close();
    bob.close();
}

#[tokio::test]
async fn direct_messages_reach_every_device() {
    let resolver = require_servers!();
    let (_, alice) = register(&resolver, TransportType::Tcp).await;
    let (bob_id, bob) = register_at(&resolver, TEAPOT, TransportType::Tcp).await;
    let tablet = sign_in(&resolver, &bob_id).await;
    let started = alice.chats().start_direct(&bob_id.address, None).await;
    let chat = started.unwrap().chat_uuid;
    let invite = await_message(&bob, InboxMessageType::ChatInvite).await;
    bob.chats().accept_invite(&invite).await.unwrap();
    let content = ChatContent::text("Hello");
    let sent = alice.chats().send_direct(&chat, content, None).await;
    let sent = sent.unwrap().message_uuid;
    let edited = ChatContent::text("Hello Bob");
    alice
        .chats()
        .edit_direct(&chat, sent, edited)
        .await
        .unwrap();

    for device in [&bob, &tablet] {
        eventually("the edited message", async || {
            // a device learns of the chat from the sync store before it can open its messages
            device.sync().pull().await.unwrap();
            let _ = device.chats().sync_direct().await;
            let view = device.chats().direct(&chat).await.unwrap()?;
            let mut texts = view.messages.iter().filter_map(|m| m.content.as_ref());
            texts
                .any(|c| c.plain_text().as_deref() == Some("Hello Bob"))
                .then_some(())
        })
        .await;
    }
    bob.chats().react_direct(&chat, sent, "👋").await.unwrap();
    bob.chats().mark_read_direct(&chat, sent).await.unwrap();
    eventually("the reaction and the read marker", async || {
        let _ = alice.chats().sync_direct().await;
        let view = alice.chats().direct(&chat).await.unwrap()?;
        let read = view.read_markers.get(&bob_id.address) == Some(&sent);
        let reacted = view.messages.iter().any(|m| m.reactions.contains_key("👋"));
        (read && reacted).then_some(())
    })
    .await;
    for client in [alice, bob, tablet] {
        client.close();
    }
}

#[tokio::test]
async fn drafts_pins_and_read_positions_follow_the_account() {
    let resolver = require_servers!();
    let (identity, alice) = register(&resolver, TransportType::Tcp).await;
    let tablet = sign_in(&resolver, &identity).await;
    let chat = group(&alice).await.to_string();
    let direct = direct_chat(&rsocialbox::crypto::uuid_v7());
    alice
        .chats()
        .save_draft(&chat, "Later", None)
        .await
        .unwrap();
    alice.chats().pin_chat(&direct).await.unwrap();
    alice.chats().mark_read(&chat, 7).await.unwrap();

    tablet.sync().pull().await.unwrap();
    let chats = tablet.chats();
    let draft = chats.get_draft(&chat).await.unwrap().unwrap();
    assert_eq!(draft.text.as_deref(), Some("Later"));
    assert!(chats.list_pinned().await.unwrap().contains_key(&direct));
    assert_eq!(chats.get_read(&chat).await.unwrap(), 7);

    assert!(chats.delete_draft(&chat).await.unwrap());
    assert!(chats.unpin_chat(&direct).await.unwrap());
    alice.sync().pull().await.unwrap();
    assert!(alice.chats().list_drafts().await.unwrap().is_empty());
    assert!(alice.chats().list_pinned().await.unwrap().is_empty());
    alice.close();
    tablet.close();
}
