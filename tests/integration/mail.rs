//! Mail, notifications and the local history.

use crate::support::{
    ForwardMail, TEAPOT, eventually, register, register_at, require_servers, resolver, scratch_dir,
};
use rsocialbox::SocialboxClient;
use rsocialbox::crypto::uuid_v7;
use rsocialbox::objects::ChatSettings;
use rsocialbox::protocol::TransportType;

#[tokio::test]
async fn keeps_mail_in_the_history_and_exports_it() {
    let resolver = require_servers!();
    let (_, alice) = register(&resolver, TransportType::Tcp).await;
    let (bob_identity, bob) = register(&resolver, TransportType::Tcp).await;
    let draft = rsocialbox::client::inbox::MailDraft::mail(
        vec![bob_identity.address.clone()],
        "kept",
        "hello",
    );
    alice.inbox().send(&draft).await.unwrap();

    let directory = scratch_dir("history");
    let history = bob.open_history(&directory).await.unwrap();
    assert!(history.keep_mail(true).await.unwrap() >= 1);
    assert!(history.list().unwrap().contains(&"mail".to_owned()));
    let entry = bob
        .inbox()
        .list_entries()
        .await
        .into_iter()
        .find(|e| {
            e.summary
                .as_ref()
                .is_some_and(|s| s.subject.as_deref() == Some("kept"))
        })
        .unwrap();
    assert!(
        history
            .mail(&entry.item.delivery_uuid)
            .unwrap()
            .is_some_and(|f| f.check())
    );

    let bytes = bob
        .inbox()
        .export_message(&entry, true, Some("secret"))
        .await
        .unwrap();
    assert!(matches!(
        rsocialbox::files::portable::PortableFile::read(&bytes, Some("secret")).unwrap(),
        rsocialbox::files::portable::PortableFile::Mail(_)
    ));
    assert!(rsocialbox::files::portable::PortableFile::read(&bytes, Some("wrong")).is_err());

    history.close().await.unwrap();
    assert!(rsocialbox::LocalHistory::has_history(&directory));
    let _ = std::fs::remove_dir_all(directory);
    alice.close();
    bob.close();
}

#[tokio::test]
async fn bots_with_a_history_receive_mail() {
    let resolver = require_servers!();
    let (_, owner) = register(&resolver, TransportType::Tcp).await;
    let created = owner
        .bots()
        .create(
            &format!("rs_{}_bot", &uuid_v7().simple().to_string()[20..]),
            Some("Test Bot"),
        )
        .await
        .unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let directory = scratch_dir("bot");
    let bot = rsocialbox::SocialboxBot::builder(created.key.clone(), ForwardMail(tx))
        .resolver(resolver.clone())
        .history(&directory)
        .start()
        .await
        .unwrap();

    let draft =
        rsocialbox::client::inbox::MailDraft::mail(vec![bot.address().clone()], "hi bot", "hello");
    owner.inbox().send(&draft).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(30), rx.recv())
        .await
        .expect("the bot gets the mail")
        .unwrap();

    bot.close().await;
    assert!(directory.join("cursors.sbx").exists());
    let _ = std::fs::remove_dir_all(directory);
    owner.close();
}

#[tokio::test]
async fn a_mention_alerts_until_one_device_dismisses_it() {
    use rsocialbox::objects::ChatContent;
    let resolver = require_servers!();
    let (_, alice) = register(&resolver, TransportType::Tcp).await;
    let (bob_id, bob) = register_at(&resolver, TEAPOT, TransportType::Tcp).await;
    let name = format!("rs_{}", &uuid_v7().simple().to_string()[20..]);
    let settings = ChatSettings::group("Alerts", None);
    let chat = alice
        .chats()
        .create_group(&name, settings)
        .await
        .unwrap()
        .chat;
    bob.chats().join(&chat).await.unwrap();
    let tablet = SocialboxClient::builder()
        .identity(bob_id.clone())
        .resolver(resolver)
        .connect()
        .await
        .unwrap();
    let text = ChatContent::text(&format!("Look, {}", bob_id.address));
    alice.chats().send(&chat, text, None).await.unwrap();
    let alerts = eventually("the alert", async || {
        let alerts = bob.notifications().sync_alerts().await.unwrap();
        (!alerts.is_empty()).then_some(alerts)
    })
    .await;
    let content = alerts[0].content.as_ref().unwrap();
    assert_eq!(content.category, "chats.mention");
    tablet.notifications().sync_alerts().await.unwrap();
    assert_eq!(tablet.notifications().list_alerts().len(), 1);
    bob.notifications().dismiss_alerts(&alerts).await.unwrap();
    assert!(bob.notifications().list_alerts().is_empty());
    tablet.notifications().sync_alerts().await.unwrap();
    assert!(tablet.notifications().list_alerts().is_empty());
    for client in [alice, bob, tablet] {
        client.close();
    }
}
