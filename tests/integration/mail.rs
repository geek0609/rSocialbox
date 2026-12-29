//! Mail, notifications and the local history.

use crate::support::{
    ForwardMail, TEAPOT, eventually, register, register_at, require_servers, resolver, scratch_dir,
    sign_in,
};
use rsocialbox::SocialboxClient;
use rsocialbox::client::inbox::{
    MailDraft, MailLabel, MailRule, MailboxEntry, RuleCondition, RuleField, RuleMatch, mail_folder,
};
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

/// The mail entry with a subject, once it arrives.
async fn await_subject(client: &SocialboxClient, subject: &str) -> MailboxEntry {
    eventually(subject, async || {
        client.inbox().sync().await.unwrap();
        let entries = client.inbox().list_entries().await;
        entries.into_iter().find(|e| {
            let summary = e.summary.as_ref();
            summary.is_some_and(|s| s.subject.as_deref() == Some(subject))
                && e.stamp.as_ref().map(|s| &s.sender) != client.address()
        })
    })
    .await
}

#[tokio::test]
async fn rules_file_mail_on_every_device() {
    let resolver = require_servers!();
    let (alice_id, alice) = register(&resolver, TransportType::Tcp).await;
    let (bob_id, bob) = register(&resolver, TransportType::Tcp).await;
    let folder = bob.inbox().create_folder("Invoices", None).await.unwrap();
    let label = MailLabel {
        label_uuid: uuid_v7(),
        name: "Money".into(),
        color: None,
    };
    bob.inbox().save_label(&label).await.unwrap();
    let rule = MailRule {
        rule_uuid: uuid_v7(),
        name: "Invoices".into(),
        position: 0,
        enabled: true,
        matching: RuleMatch::All,
        conditions: vec![
            RuleCondition {
                field: RuleField::Sender,
                value: alice_id.address.to_string(),
            },
            RuleCondition {
                field: RuleField::Subject,
                value: "invoice".into(),
            },
        ],
        folder_uuid: Some(folder.folder_uuid),
        labels: vec![label.label_uuid.to_string()],
        flags: vec![],
        stop: false,
    };
    bob.inbox().save_rule(&rule).await.unwrap();
    for subject in ["Invoice 7", "Lunch"] {
        let draft = MailDraft::mail(vec![bob_id.address.clone()], subject, "hello");
        alice.inbox().send(&draft).await.unwrap();
    }

    let tablet = sign_in(&resolver, &bob_id).await;
    for device in [&bob, &tablet] {
        let filed = await_subject(device, "Invoice 7").await;
        let lunch = await_subject(device, "Lunch").await;
        let inbox = device.inbox();
        let entries = inbox.list_entries_in(&folder.folder_uuid).await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].item.delivery_uuid, filed.item.delivery_uuid);
        let state = inbox.get_state(&filed).await.unwrap();
        assert_eq!(state.labels, [label.label_uuid.to_string()]);
        let entries = inbox.list_entries_in(&mail_folder::inbox()).await.unwrap();
        let mut ids = entries.iter().map(|e| e.item.delivery_uuid);
        assert!(ids.any(|id| id == lunch.item.delivery_uuid));
    }

    // what one device does to a message shows on the other
    let lunch = await_subject(&bob, "Lunch").await;
    let flag = mail_folder::FLAG_FLAGGED;
    bob.inbox().set_flag(&lunch, flag, true).await.unwrap();
    let archive = mail_folder::archive();
    bob.inbox().move_to(&lunch, Some(archive)).await.unwrap();
    tablet.sync().pull().await.unwrap();
    let state = tablet.inbox().get_state(&lunch).await.unwrap();
    assert!(state.has_flag(flag));
    assert_eq!(state.folder_uuid, Some(archive));
    for client in [alice, bob, tablet] {
        client.close();
    }
}

#[tokio::test]
async fn read_receipts_reach_the_sender() {
    let resolver = require_servers!();
    let (_, alice) = register(&resolver, TransportType::Tcp).await;
    let (bob_id, bob) = register_at(&resolver, TEAPOT, TransportType::Tcp).await;
    let draft = MailDraft {
        read_receipt: true,
        ..MailDraft::mail(vec![bob_id.address.clone()], "Read me", "please")
    };
    let sent = alice.inbox().send(&draft).await.unwrap();
    let entry = await_subject(&bob, "Read me").await;
    let opened = bob.inbox().open(&entry).await.unwrap();
    assert!(bob.inbox().send_read_receipt(&opened).await.unwrap());
    assert!(
        !bob.inbox().send_read_receipt(&opened).await.unwrap(),
        "a receipt is sent once"
    );

    let receipts = eventually("the receipt", async || {
        alice.inbox().sync().await.unwrap();
        let entries = alice.inbox().list_entries().await;
        let own = entries
            .iter()
            .find(|e| e.item.delivery_uuid == sent.sent_delivery_uuid)?;
        let receipts = alice.inbox().get_read_receipts(own).await.unwrap()?;
        (!receipts.read.is_empty()).then_some(receipts)
    })
    .await;
    assert_eq!(receipts.recipients, std::slice::from_ref(&bob_id.address));
    assert!(receipts.read.contains_key(&bob_id.address.to_string()));
    alice.close();
    bob.close();
}

#[tokio::test]
async fn blind_copies_stay_hidden() {
    let resolver = require_servers!();
    let (alice_id, alice) = register(&resolver, TransportType::Tcp).await;
    let (bob_id, bob) = register(&resolver, TransportType::Tcp).await;
    let (carol_id, carol) = register(&resolver, TransportType::Tcp).await;
    let draft = MailDraft {
        bcc: vec![carol_id.address.clone()],
        ..MailDraft::mail(vec![bob_id.address.clone()], "Plans", "hello")
    };
    alice.inbox().send(&draft).await.unwrap();

    let entry = await_subject(&bob, "Plans").await;
    let opened = bob.inbox().open(&entry).await.unwrap();
    assert!(opened.entry.verification.is_verified());
    assert!(opened.message.bcc.is_empty());
    let reply = MailDraft::reply_to(&opened.message, &bob_id.address, true, Some("Re: "), "ok");
    assert_eq!(reply.to, std::slice::from_ref(&alice_id.address));
    assert!(!reply.cc.contains(&carol_id.address));
    bob.inbox().send(&reply).await.unwrap();
    let answer = await_subject(&alice, "Re: Plans").await;
    let thread = answer.summary.as_ref().unwrap().thread_uuid;
    assert_eq!(thread, opened.message.thread_uuid);

    let entry = await_subject(&carol, "Plans").await;
    let copy = carol.inbox().open(&entry).await.unwrap();
    assert_eq!(copy.message.bcc, std::slice::from_ref(&carol_id.address));
    for client in [alice, bob, carol] {
        client.close();
    }
}

#[tokio::test]
async fn blocked_senders_do_not_arrive() {
    let resolver = require_servers!();
    let (alice_id, alice) = register(&resolver, TransportType::Tcp).await;
    let (bob_id, bob) = register(&resolver, TransportType::Tcp).await;
    let (_, carol) = register(&resolver, TransportType::Tcp).await;
    bob.contacts().block(&alice_id.address).await.unwrap();
    let to = vec![bob_id.address.clone()];
    // whether the server tells the sender is up to it
    let _ = alice
        .inbox()
        .send(&MailDraft::mail(to.clone(), "Blocked", "hello"))
        .await;
    carol
        .inbox()
        .send(&MailDraft::mail(to.clone(), "Welcome", "hello"))
        .await
        .unwrap();
    await_subject(&bob, "Welcome").await;
    let entries = bob.inbox().list_entries().await;
    let mut subjects = entries
        .iter()
        .filter_map(|e| e.summary.as_ref()?.subject.as_deref());
    assert!(!subjects.any(|s| s == "Blocked"));

    bob.contacts().unblock(&alice_id.address).await.unwrap();
    alice
        .inbox()
        .send(&MailDraft::mail(to, "Unblocked", "hello"))
        .await
        .unwrap();
    await_subject(&bob, "Unblocked").await;
    for client in [alice, bob, carol] {
        client.close();
    }
}
