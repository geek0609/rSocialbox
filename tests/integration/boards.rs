//! Boards: posts and comments, moderation, the timeline and private boards.

use crate::support::{
    COFFEE, await_message, eventually, register, require_servers, resolver, scratch_dir, space_name,
};
use rsocialbox::SocialboxClient;
use rsocialbox::client::{BoardLiveEvent, MediaFile, SpaceMethods};
use rsocialbox::crypto::random_bytes;
use rsocialbox::objects::{
    BoardContent, BoardEntryType, BoardSettings, BoardSort, InboxMessageType, SpaceAddress,
    SpaceRole,
};
use rsocialbox::protocol::TransportType;
use rsocialbox::verify::space_roles::SpaceState;

async fn community(owner: &SocialboxClient) -> SpaceAddress {
    let settings = BoardSettings::community("Test board", None);
    let created = owner.boards().create(&space_name(), settings).await;
    created.unwrap().board
}

#[tokio::test]
async fn posts_collect_comments_and_votes() {
    let resolver = require_servers!();
    let (_, alice) = register(&resolver, TransportType::Tcp).await;
    let (_, bob) = register(&resolver, TransportType::Tcp).await;
    let board = community(&alice).await;
    let boards = alice.boards();
    let post = boards.post(&board, "Tea", Some("Green"), vec![]).await;
    let post = post.unwrap();
    let id = post.item.item_uuid;

    let comment = bob.boards().comment(&board, &post, "Black").await.unwrap();
    let reply = boards.comment(&board, &comment, "White").await.unwrap();
    bob.boards().vote(&board, id, 1).await.unwrap();
    let voted = boards.vote(&board, id, 1).await.unwrap();
    assert_eq!((voted.score, voted.upvotes), (2, 2));
    let withdrawn = boards.vote(&board, id, 0).await.unwrap();
    assert_eq!((withdrawn.score, withdrawn.upvotes), (1, 1));

    let comments = bob.boards().list_comments(&board, &id).await.unwrap();
    let mut found: Vec<_> = comments.iter().map(|c| c.item.item_uuid).collect();
    let mut written = vec![comment.item.item_uuid, reply.item.item_uuid];
    found.sort();
    written.sort();
    assert_eq!(found, written);
    for view in &comments {
        assert!(bob.boards().verify(view).await.unwrap());
    }

    let content = BoardContent::of(Some("Tea"), Some("Oolong"), vec![]);
    boards.edit(&board, &post, content.clone()).await.unwrap();
    assert!(bob.boards().edit(&board, &post, content).await.is_err());
    let listed = bob.boards().list_posts(&board, BoardSort::New, 1).await;
    let listed = listed.unwrap().items;
    assert_eq!(listed.len(), 1);
    let text = listed[0].content.as_ref().unwrap().plain_text();
    assert_eq!(text.as_deref(), Some("Oolong"));

    boards.delete_item(&board, &post).await.unwrap();
    let items = bob.boards().get_items(&board, &[id]).await.unwrap();
    assert!(items.iter().all(|v| v.deleted && v.content.is_none()));
    alice.close();
    bob.close();
}

#[tokio::test]
async fn moderators_lock_remove_and_ban() {
    let resolver = require_servers!();
    let (_, alice) = register(&resolver, TransportType::Tcp).await;
    let (bob_id, bob) = register(&resolver, TransportType::Tcp).await;
    let board = community(&alice).await;
    let boards = alice.boards();
    let post = bob.boards().post(&board, "Coffee", None, vec![]).await;
    let post = post.unwrap();
    let id = post.item.item_uuid;
    let act = async |kind| boards.act(&board, kind, None, id).await.unwrap();
    let view = async || {
        let items = boards.get_items(&board, &[id]).await.unwrap();
        items.into_iter().next().unwrap()
    };

    assert!(
        bob.boards()
            .act(&board, BoardEntryType::Lock, None, id)
            .await
            .is_err()
    );
    act(BoardEntryType::Lock).await;
    act(BoardEntryType::Pin).await;
    let locked = view().await;
    assert!(locked.locked && locked.pinned);
    assert!(bob.boards().comment(&board, &post, "Late").await.is_err());
    act(BoardEntryType::Unlock).await;
    bob.boards().comment(&board, &post, "Now").await.unwrap();

    act(BoardEntryType::RemoveItem).await;
    assert!(view().await.removed);
    act(BoardEntryType::RestoreItem).await;
    assert!(!view().await.removed);

    boards.ban(&board, &bob_id.address, 0).await.unwrap();
    let state = boards.get_state(&board).await.unwrap();
    assert_eq!(state.role_of(Some(&bob_id.address)), SpaceRole::Banned);
    let banned = bob.boards().post(&board, "Again", None, vec![]).await;
    assert!(banned.is_err());
    boards.unban(&board, &bob_id.address).await.unwrap();
    let allowed = bob.boards().post(&board, "Again", None, vec![]).await;
    allowed.unwrap();
    alice.close();
    bob.close();
}

#[tokio::test]
async fn followed_boards_reach_the_timeline_and_live_streams() {
    let resolver = require_servers!();
    let (_, alice) = register(&resolver, TransportType::Tcp).await;
    let (_, bob) = register(&resolver, TransportType::Tcp).await;
    let board = community(&alice).await;
    let other = community(&alice).await;
    bob.boards().subscribe(&board).await.unwrap();
    let followed = std::slice::from_ref(&board);
    let mut live = bob.boards().subscribe_live(followed).await.unwrap();
    let post = alice.boards().post(&board, "Seen", None, vec![]).await;
    let id = post.unwrap().item.item_uuid;
    let unseen = alice.boards().post(&other, "Unseen", None, vec![]).await;
    unseen.unwrap();

    let arrived = async {
        while let Some(event) = live.next().await {
            if let BoardLiveEvent::Changes(changes) = event
                && changes.items.iter().any(|v| v.item.item_uuid == id)
            {
                return;
            }
        }
        panic!("the live stream ended");
    };
    let limit = std::time::Duration::from_secs(30);
    tokio::time::timeout(limit, arrived)
        .await
        .expect("the post arrives");

    let timeline = eventually("the timeline shows the post", async || {
        let timeline = bob.boards().get_timeline(10).await.unwrap();
        (!timeline.is_empty()).then_some(timeline)
    })
    .await;
    assert_eq!(timeline.len(), 1);
    assert!(timeline[0].verified);
    assert_eq!(timeline[0].view.item.item_uuid, id);
    assert!(bob.boards().unsubscribe(&board).await.unwrap());
    assert!(bob.boards().get_timeline(10).await.unwrap().is_empty());
    alice.close();
    bob.close();
}

#[tokio::test]
async fn private_boards_open_for_members_only() {
    let resolver = require_servers!();
    let (_, alice) = register(&resolver, TransportType::Tcp).await;
    let (bob_id, bob) = register(&resolver, TransportType::Tcp).await;
    let (_, carol) = register(&resolver, TransportType::Tcp).await;
    let settings = BoardSettings::community("Private", None);
    let boards = alice.boards();
    let board = boards.create_private(COFFEE, settings).await.unwrap();
    let post = async |title: &str, media: Vec<MediaFile>| {
        let posted = boards.post_private(&board, title, None, media).await;
        posted.unwrap();
    };
    let data = random_bytes(5000);
    let diagram = ("diagram.png".into(), "image/png".into(), data.clone());
    post("First", vec![diagram]).await;
    boards
        .invite_private(&board, &bob_id.address, None, vec![])
        .await
        .unwrap();
    let invite = await_message(&bob, InboxMessageType::BoardInvite).await;
    assert_eq!(bob.boards().accept_invite(&invite).await.unwrap(), board);

    let titles = async |client: &SocialboxClient| -> Vec<String> {
        let Ok(view) = client.boards().read_private(&board).await else {
            return vec![];
        };
        let contents = view.items.into_iter().filter_map(|v| v.content);
        contents.filter_map(|c| c.title).collect()
    };
    assert_eq!(titles(&bob).await, ["First"]);
    assert!(titles(&carol).await.is_empty());
    let view = bob.boards().read_private(&board).await.unwrap();
    let media = view.items[0].content.as_ref().unwrap().media()[0].clone();
    let target = scratch_dir("media");
    bob.boards()
        .download_private_media(&board, &media, &target)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), data);
    let _ = std::fs::remove_file(target);

    // a member that was removed keeps what it read, and gets no new keys
    boards.ban(&board, &bob_id.address, 0).await.unwrap();
    post("Second", vec![]).await;
    assert!(!titles(&bob).await.contains(&"Second".to_owned()));
    let mut own = titles(&alice).await;
    own.sort();
    assert_eq!(own, ["First", "Second"]);
    for client in [alice, bob, carol] {
        client.close();
    }
}
