//! Chats and boards, with their pictures and links.

use crate::support::{
    COFFEE, ForwardMail, TEAPOT, await_message, register, register_at, require_servers, resolver,
};
use rsocialbox::client::SpaceMethods;
use rsocialbox::crypto::uuid_v7;
use rsocialbox::objects::ChatSettings;
use rsocialbox::protocol::TransportType;

#[tokio::test]
async fn a_bot_joins_the_group_it_is_invited_to_administer() {
    use rsocialbox::objects::{BotRequirements, SpacePermission, SpaceRole};
    use rsocialbox::verify::space_roles::SpaceState;
    let resolver = require_servers!();
    let (_, owner) = register(&resolver, TransportType::Tcp).await;
    let suffix = uuid_v7().simple().to_string()[20..].to_owned();
    let created = owner
        .bots()
        .create(&format!("rs_{suffix}_bot"), Some("Helper"))
        .await
        .unwrap();
    let requirements = BotRequirements {
        permissions: vec![SpacePermission::Moderate, SpacePermission::Pin],
        scopes: vec!["chats".into()],
    };
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let bot = rsocialbox::SocialboxBot::builder(created.key.clone(), ForwardMail(tx))
        .resolver(resolver.clone())
        .start()
        .await
        .unwrap();
    let profile = owner
        .bots()
        .set_requirements(bot.address(), &requirements)
        .await
        .unwrap();
    assert_eq!(profile.requirements, requirements);

    let chat = owner
        .chats()
        .create_group(&format!("rs_{suffix}"), ChatSettings::group("Helped", None))
        .await
        .unwrap()
        .chat;
    let chats = owner.chats();
    let plain = chats.invite(&chat, bot.address(), None, vec![]).await;
    assert!(plain.is_err(), "never a plain member");
    let permissions = vec![SpacePermission::Moderate];
    chats
        .invite(&chat, bot.address(), Some(SpaceRole::Admin), permissions)
        .await
        .unwrap();

    let mut role = SpaceRole::Visitor;
    for _ in 0..120 {
        let state = owner.chats().get_state(&chat).await.unwrap();
        role = state.role_of(Some(bot.address()));
        if role == SpaceRole::Admin {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    assert_eq!(role, SpaceRole::Admin);
    let access = bot.access_to_space(&chat).await.unwrap();
    assert_eq!(access.missing, [SpacePermission::Pin]);
    let access = bot.access_to_peer(owner.address().unwrap()).await.unwrap();
    assert_eq!(access.missing, ["chats"]);

    bot.close().await;
    owner.close();
}

#[tokio::test]
async fn resolves_hotlinks_of_every_type() {
    use rsocialbox::objects::{BoardSettings, Hotlink};
    let resolver = require_servers!();
    let (alice_identity, alice) = register(&resolver, TransportType::Http).await;
    let (_, bob) = register(&resolver, TransportType::Http).await;
    let alice_address = alice_identity.address.clone();

    let account = bob
        .links()
        .resolve_str(&alice_address.to_string())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(account.peer.unwrap().address, alice_address);

    let name = format!("rs{}", &uuid_v7().simple().to_string()[20..]);
    let board = alice
        .boards()
        .create(&name, BoardSettings::community("Hotlinks", None))
        .await
        .unwrap()
        .board;
    let resolved = bob
        .links()
        .resolve(&Hotlink::of(board.clone()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        resolved.board.unwrap().settings.unwrap().title(),
        Some("Hotlinks")
    );

    let bytes = rsocialbox::crypto::random_bytes(5000);
    let post = alice
        .boards()
        .post(
            &board,
            "With a file",
            None,
            vec![("diagram.png".into(), "image/png".into(), bytes.clone())],
        )
        .await
        .unwrap();
    let item = bob
        .links()
        .resolve(&Hotlink::item(board.clone(), post.item.item_uuid))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(item.board_item.unwrap().item.item_uuid, post.item.item_uuid);

    // a public board's file resolves through the post that carries it, key included
    let media = post.content.as_ref().unwrap().media()[0].clone();
    let link = media.hotlink().unwrap();
    assert_eq!(link.to_string(), format!("{board}/{}", media.file_uuid));
    let file = bob.links().resolve(&link).await.unwrap().unwrap();
    assert_eq!(file.file.as_ref().unwrap().file_uuid, media.file_uuid);
    assert_eq!(
        bob.files()
            .download_bytes(file.file.as_ref().unwrap())
            .await
            .unwrap(),
        bytes
    );

    // the same file named at another location is not that file
    assert!(
        bob.links()
            .resolve(&Hotlink::file(alice_address, media.file_uuid))
            .await
            .unwrap()
            .is_none()
    );
}

// Display pictures, space properties, service messages and contact requests

/// A small PNG of one colour, which clients convert to the server's picture rules.
fn image() -> Vec<u8> {
    let pixels = image::RgbaImage::from_pixel(96, 96, image::Rgba([200, 90, 30, 255]));
    let mut bytes = std::io::Cursor::new(vec![]);
    image::DynamicImage::ImageRgba8(pixels)
        .write_to(&mut bytes, image::ImageFormat::Png)
        .unwrap();
    bytes.into_inner()
}

#[tokio::test]
async fn pictures_reach_viewers_of_accounts_and_spaces() {
    use rsocialbox::objects::ChatSettings;
    let resolver = require_servers!();
    let (_, alice) = register(&resolver, TransportType::Tcp).await;
    let (_, bob) = register(&resolver, TransportType::Tcp).await;
    let file = std::env::temp_dir().join(format!("rsocialbox-it-{}.png", uuid_v7().simple()));
    std::fs::write(&file, image()).unwrap();
    let own = alice.pictures().set(&file).await.unwrap();
    let _ = std::fs::remove_file(&file);
    assert!(own.matches(&bob.pictures().download(&own, COFFEE).await.unwrap()));
    assert!(alice.pictures().delete().await.unwrap());

    let name = format!("rs_{}", &uuid_v7().simple().to_string()[20..]);
    let public = alice
        .chats()
        .create_group(&name, ChatSettings::group("Pictures", None))
        .await
        .unwrap()
        .chat;
    let private = alice
        .chats()
        .create_private(COFFEE, ChatSettings::group("Private pictures", None))
        .await
        .unwrap();
    for chat in [public, private] {
        let picture = alice.chats().set_picture(&chat, &image()).await.unwrap();
        assert_eq!(picture.key.is_some(), chat.is_private());
        let state = if chat.is_private() {
            alice.chats().read_private(&chat).await.unwrap().state
        } else {
            alice.chats().get_state(&chat).await.unwrap()
        };
        assert_eq!(state.settings.unwrap().picture, Some(picture.clone()));
        assert!(picture.matches(&alice.pictures().of_space(&chat, &picture).await.unwrap()));
        // settings that keep the picture change without sending it again
        use rsocialbox::objects::SpacePropertyName::Topic;
        let state = alice
            .chats()
            .set_property(&chat, Topic, Some("Colours"))
            .await
            .unwrap();
        let settings = state.settings.unwrap();
        assert_eq!(
            (settings.property(Topic), settings.picture.as_ref()),
            (Some("Colours"), Some(&picture))
        );
    }
    alice.close();
    bob.close();
}

#[tokio::test]
async fn service_messages_are_part_of_the_history() {
    use rsocialbox::objects::{ChatServiceType, ChatSettings, SpacePropertyName};
    let resolver = require_servers!();
    let (_, alice) = register(&resolver, TransportType::Tcp).await;
    let (_, bob) = register(&resolver, TransportType::Tcp).await;
    let name = format!("rs_{}", &uuid_v7().simple().to_string()[20..]);
    let chat = alice
        .chats()
        .create_group(&name, ChatSettings::group("Service", None))
        .await
        .unwrap()
        .chat;
    alice
        .chats()
        .set_property(&chat, SpacePropertyName::Description, Some("Beans"))
        .await
        .unwrap();
    bob.chats().join(&chat).await.unwrap();
    let mut kinds = vec![];
    for _ in 0..40 {
        // the host signs joins in batches, so they arrive a little later
        let views = bob.chats().list_history(&chat, None, 100).await.unwrap();
        let says = bob
            .chats()
            .read_service_messages(&chat, &views)
            .await
            .unwrap();
        kinds = says.into_values().flatten().map(|s| s.kind).collect();
        if kinds.contains(&ChatServiceType::Joined) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    for kind in [
        ChatServiceType::Created,
        ChatServiceType::SettingsChanged,
        ChatServiceType::Joined,
    ] {
        assert!(kinds.contains(&kind), "{kind:?} in {kinds:?}");
    }
    alice.close();
    bob.close();
}

#[tokio::test]
async fn direct_messages_sent_before_accepting_arrive_at_once() {
    use rsocialbox::objects::{ChatContent, InboxMessageType};
    let resolver = require_servers!();
    let (_, alice) = register_at(&resolver, COFFEE, TransportType::Tcp).await;
    let (bob_id, bob) = register_at(&resolver, TEAPOT, TransportType::Tcp).await;
    let chat = alice
        .chats()
        .start_direct(&bob_id.address, None)
        .await
        .unwrap()
        .chat_uuid;
    alice
        .chats()
        .send_direct(&chat, ChatContent::text("Are you there?"), None)
        .await
        .unwrap();
    assert!(
        alice
            .chats()
            .mark_read_direct(&chat, uuid_v7())
            .await
            .is_err(),
        "only the initiator's own messages go out early"
    );
    bob.chats()
        .accept_invite(&await_message(&bob, InboxMessageType::ChatInvite).await)
        .await
        .unwrap();
    let mut arrived = false;
    // a refused event's first backoff is at least 24 s
    for _ in 0..40 {
        let _ = bob.chats().sync_direct().await;
        arrived = bob
            .chats()
            .direct(&chat)
            .await
            .unwrap()
            .is_some_and(|view| view.messages.len() == 1);
        if arrived {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    assert!(arrived, "the held message arrived when bob joined");
    alice.close();
    bob.close();
}

#[tokio::test]
async fn a_member_that_was_away_reads_through_a_rekey() {
    use rsocialbox::objects::{ChatContent, InboxMessageType};
    let resolver = require_servers!();
    let (_, alice) = register(&resolver, TransportType::Tcp).await;
    let (bob_id, bob) = register(&resolver, TransportType::Tcp).await;
    let (carol_id, carol) = register(&resolver, TransportType::Tcp).await;
    let chat = alice
        .chats()
        .create_private(COFFEE, ChatSettings::private_group("Away", None))
        .await
        .unwrap();
    for (id, client) in [(&bob_id, &bob), (&carol_id, &carol)] {
        alice
            .chats()
            .invite(&chat, &id.address, None, vec![])
            .await
            .unwrap();
        let invite = await_message(client, InboxMessageType::ChatInvite).await;
        client.chats().accept_invite(&invite).await.unwrap();
    }
    let say = async |text: &str| {
        let content = ChatContent::text(text);
        alice.chats().send(&chat, content, None).await.unwrap();
    };
    say("Before").await;
    // carol's removal changes the keys while bob reads nothing
    alice
        .chats()
        .ban(&chat, &carol_id.address, 0)
        .await
        .unwrap();
    say("After").await;

    let view = bob.chats().read_private(&chat).await.unwrap();
    let texts: Vec<_> = view
        .messages
        .iter()
        .filter_map(|m| m.content.as_ref()?.plain_text())
        .collect();
    assert_eq!(texts, ["Before", "After"]);
    let left = carol.chats().read_private(&chat).await;
    assert!(
        left.is_err()
            || left.unwrap().messages.iter().all(|m| {
                m.content
                    .as_ref()
                    .and_then(ChatContent::plain_text)
                    .as_deref()
                    != Some("After")
            }),
        "a removed member read on"
    );
    for client in [alice, bob, carol] {
        client.close();
    }
}
