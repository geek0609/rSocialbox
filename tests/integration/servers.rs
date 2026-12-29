//! Signing in at servers, on every transport, and administering them.

use crate::support::{
    Answers, COFFEE, MALLORY, SERVERS, TEAPOT, TRANSPORTS, administrator, eventually, failed_with,
    random_address, random_address_at, register, register_at, require_servers, resolver,
    scratch_dir,
};
use rsocialbox::client::RecoveryCode;
use rsocialbox::crypto::SigningKeyPair;
use rsocialbox::error::VerificationReason;
use rsocialbox::files::IdentityFile;
use rsocialbox::objects::{ChatSettings, InformationFieldName, PeerAddress};
use rsocialbox::protocol::TransportType;
use rsocialbox::{Error, SocialboxClient, StandardError};
use std::sync::Arc;

#[tokio::test]
async fn anonymous_sessions_on_every_transport() {
    let resolver = require_servers!();
    for transport in TRANSPORTS {
        let client = SocialboxClient::builder()
            .server(COFFEE)
            .transport(transport)
            .resolver(resolver.clone())
            .connect()
            .await
            .unwrap();
        assert!(client.ping().await.unwrap(), "{transport:?}");
        assert_eq!(client.get_server_info().await.unwrap().domain, COFFEE);
        assert!(!client.get_session_state().await.unwrap().authenticated);
        client.close();
    }
}

#[tokio::test]
async fn every_server_answers_many_clients_at_once() {
    let resolver = require_servers!();
    // one anonymous client per server and transport, all talking at the same time
    let tasks: Vec<_> = SERVERS
        .iter()
        .flat_map(|domain| TRANSPORTS.map(move |transport| (*domain, transport)))
        .map(|(domain, transport)| {
            let resolver = resolver.clone();
            tokio::spawn(async move {
                let client = SocialboxClient::builder()
                    .server(domain)
                    .transport(transport)
                    .resolver(resolver)
                    .connect()
                    .await
                    .unwrap();
                for _ in 0..5 {
                    assert!(client.ping().await.unwrap(), "{domain} {transport:?}");
                }
                assert_eq!(client.get_server_info().await.unwrap().domain, domain);
                client.close();
            })
        })
        .collect();
    for task in tasks {
        task.await.unwrap();
    }
}

#[tokio::test]
async fn registers_on_every_server_concurrently() {
    let resolver = require_servers!();
    let tasks: Vec<_> = SERVERS
        .iter()
        .flat_map(|domain| (0..3).map(move |_| *domain))
        .map(|domain| {
            let resolver = resolver.clone();
            tokio::spawn(async move {
                let (identity, client) = register_at(&resolver, domain, TransportType::Tcp).await;
                assert_eq!(client.get_self().await.unwrap().address, identity.address);
                assert_eq!(client.require_key_ring().await.unwrap().generation(), 1);
                client.close();
            })
        })
        .collect();
    for task in tasks {
        task.await.unwrap();
    }
}

#[tokio::test]
async fn refuses_a_server_whose_dns_record_does_not_match() {
    let resolver = require_servers!();
    let result = SocialboxClient::builder()
        .server(MALLORY)
        .resolver(resolver)
        .connect()
        .await;
    assert!(
        matches!(
            result,
            Err(Error::Verification {
                reason: VerificationReason::DnsMismatch,
                ..
            })
        ),
        "{result:?}"
    );
}

#[tokio::test]
async fn probes_existing_and_new_addresses() {
    let resolver = require_servers!();
    let (identity, client) = register(&resolver, TransportType::Tcp).await;
    client.close();
    let found = SocialboxClient::builder()
        .resolver(resolver.clone())
        .probe(&identity.address)
        .await
        .unwrap();
    assert_eq!(found.server.domain, COFFEE);
    assert!(found.peer.is_some_and(|p| p.address == identity.address));
    let missing = SocialboxClient::builder()
        .resolver(resolver)
        .probe(&random_address("nobody"))
        .await
        .unwrap();
    assert!(missing.peer.is_none());
    assert!(missing.registration_open);
}

#[tokio::test]
async fn servers_introduce_themselves() {
    let resolver = require_servers!();
    let probed = SocialboxClient::builder()
        .resolver(resolver)
        .probe(&PeerAddress::host(TEAPOT).unwrap())
        .await
        .unwrap();
    assert!(!probed.registration_open && probed.registration_invitation);
    let host = probed.host.unwrap();
    assert_eq!(host.address, PeerAddress::host(TEAPOT).unwrap());
    assert_eq!(host.display_name(), Some("Teapot"));
    assert_eq!(host.field(InformationFieldName::AccentColor), Some("TEAL"));
}

#[tokio::test]
async fn the_operator_signs_in_with_the_host_key() {
    let resolver = require_servers!();
    // the key of tests/servers/teapot.yml
    let key = SigningKeyPair::from_private_string(
        "ml-dsa-65:aOmsuPeVNFCSIHhuH6bHZZODfZ4mjMFMd71tqGpdl8k",
    )
    .unwrap();
    let operator = SocialboxClient::builder()
        .host(TEAPOT, key)
        .unwrap()
        .resolver(resolver.clone())
        .connect()
        .await
        .unwrap();
    assert!(operator.management().is_available().await.unwrap());
    let created = operator.invitations().create(None, None).await.unwrap();
    let uuid = created.invitation.invitation_uuid;
    assert!(operator.invitations().delete(uuid).await.unwrap());
    // the host key never signs in to another server from here
    assert!(operator.for_domain(COFFEE).await.is_err());

    // a session without a kex key resumes like any other
    let session = operator.export_session(false).unwrap();
    operator.close();
    let resumed = SocialboxClient::restore(session, Some(resolver.clone()))
        .await
        .unwrap();
    assert!(resumed.management().is_available().await.unwrap());
    resumed.close();

    let other = SocialboxClient::builder()
        .host(TEAPOT, SigningKeyPair::generate())
        .unwrap()
        .resolver(resolver)
        .connect()
        .await;
    assert!(other.is_err(), "another key operated the server");
}

#[tokio::test]
async fn closed_servers_admit_invited_accounts_only() {
    let resolver = require_servers!();
    let uninvited = SocialboxClient::builder()
        .identity(IdentityFile::generate(random_address_at("rs", TEAPOT)))
        .recovery_key(RecoveryCode::generate().public_key())
        .resolver(resolver.clone())
        .challenge_handler(Arc::new(Answers {
            password: None.into(),
            invitation: None,
        }))
        .connect()
        .await;
    assert!(failed_with(
        uninvited,
        StandardError::AuthenticationRequired
    ));

    let (_, member) = register_at(&resolver, TEAPOT, TransportType::Tcp).await;
    assert!(failed_with(
        member.invitations().create(None, None).await,
        StandardError::Forbidden
    ));
    let settings: ChatSettings = ChatSettings::private_group("Hidden", None);
    assert!(failed_with(
        member.chats().create_private(TEAPOT, settings).await,
        StandardError::FeatureDisabled
    ));

    let keeper = administrator(&resolver, TEAPOT).await;
    let created = keeper.invitations().create(None, None).await.unwrap();
    let listed = keeper.invitations().list().await.unwrap();
    assert!(listed.contains(&created.invitation));
    assert_eq!(created.invitation.max_uses, 1);
    let uuid = created.invitation.invitation_uuid;
    assert!(keeper.invitations().delete(uuid).await.unwrap());
    member.close();
    keeper.close();
}

#[tokio::test]
async fn administrators_block_accounts_of_other_domains() {
    let resolver = require_servers!();
    let keeper = administrator(&resolver, "milk.com").await;
    let (identity, alice) = register(&resolver, TransportType::Tcp).await;
    let subject = &identity.address;
    let management = keeper.management();
    assert!(management.block(subject, Some("Spam")).await.unwrap());
    let blocks = management.list_blocks(1).await.unwrap();
    let refused = alice.for_domain("milk.com").await;
    assert!(management.unblock(subject).await.unwrap());

    let entry = blocks.items.iter().find(|b| &b.subject == subject).unwrap();
    assert_eq!(entry.note.as_deref(), Some("Spam"));
    assert!(refused.is_err(), "a blocked account opened a session");
    let session = alice.for_domain("milk.com").await.unwrap();
    assert!(session.ping().await.unwrap());
    alice.close();
    keeper.close();
}

#[tokio::test]
async fn a_promoted_account_opens_its_notification_and_administers() {
    use rsocialbox::objects::{InboxMessageType, ManagementPermission, NotificationContent};
    let resolver = require_servers!();
    let keeper = administrator(&resolver, TEAPOT).await;
    let (identity, member) = register_at(&resolver, TEAPOT, TransportType::Tcp).await;
    let address = &identity.address;
    let promoted = keeper
        .management()
        .promote(address, &[ManagementPermission::Accounts])
        .await;
    assert!(promoted.unwrap());
    let entry = eventually("the notification", async || {
        let entries = member.inbox().sync().await.unwrap();
        entries.into_iter().find(|e| {
            e.summary
                .as_ref()
                .is_some_and(|s| s.kind == InboxMessageType::Notification)
        })
    })
    .await;
    let opened = member.inbox().open(&entry).await;
    // a device that keeps its mail reads the kept file back
    let directory = scratch_dir("promoted");
    let history = member.open_history(&directory).await.unwrap();
    history.keep_mail(true).await.unwrap();
    let kept = member.inbox().open(&entry).await;
    let all = history.all_mail();
    let exported = member.inbox().export_message(&entry, false, None).await;
    assert!(keeper.management().demote(address).await.unwrap());
    for opened in [opened, kept] {
        let content: NotificationContent = opened.unwrap().message.content_as().unwrap();
        assert_eq!(content.category, "account.administrator");
    }
    assert_eq!(all.unwrap().len(), 1);
    // anyone could sign a file in a host's name, so one from elsewhere is still refused
    assert!(rsocialbox::client::Inbox::import_message(&exported.unwrap(), None).is_err());
    history.close().await.unwrap();
    let _ = std::fs::remove_dir_all(directory);
    member.close();
    keeper.close();
}

#[tokio::test]
async fn a_reopened_session_uses_the_transport_asked_for() {
    let resolver = require_servers!();
    let (_, alice) = register(&resolver, TransportType::Tcp).await;
    let session = alice.export_session(true).unwrap();
    alice.close();
    let restored = SocialboxClient::builder()
        .resolver(resolver)
        .transports(vec![TransportType::WebSocket])
        .restore(session)
        .await
        .unwrap();
    assert!(restored.ping().await.unwrap());
    assert_eq!(restored.transport_type(), TransportType::WebSocket);
    restored.close();
}

#[tokio::test]
async fn a_live_client_changes_its_route_and_counts_its_traffic() {
    let resolver = require_servers!();
    let (_, alice) = register(&resolver, TransportType::Tcp).await;
    let teapot = alice.for_domain("teapot.com").await.unwrap();
    assert_eq!(teapot.transport_type(), TransportType::Tcp);
    assert!(teapot.tunnel().is_none());

    let wait = std::time::Duration::from_secs(20);
    alice
        .reroute(vec![TransportType::WebSocket], wait, true)
        .await;
    assert_eq!(alice.transport_type(), TransportType::WebSocket);
    assert_eq!(alice.timeout(), wait);
    assert!(alice.ping().await.unwrap());
    // the same client goes on, through the proxy where the home server runs one
    assert!(teapot.ping().await.unwrap());
    assert_eq!(teapot.tunnel().is_some(), alice.proxies("teapot.com"));

    alice.reroute(vec![TransportType::Http], wait, false).await;
    assert!(alice.ping().await.unwrap());
    assert!(teapot.ping().await.unwrap());
    assert_eq!(teapot.transport_type(), TransportType::Http);
    assert!(teapot.tunnel().is_none());

    let parts = alice.traffic().parts();
    let moved = |domain: &str, kind| {
        parts
            .iter()
            .any(|p| p.domain == domain && p.transport == kind && p.sent > 0 && p.received > 0)
    };
    for kind in [
        TransportType::Tcp,
        TransportType::WebSocket,
        TransportType::Http,
    ] {
        assert!(moved(alice.domain(), kind), "{kind:?}: {parts:?}");
    }
    assert!(moved("teapot.com", TransportType::Tcp));

    // a file of known size counts what is stored of it: 300 kB pad to 512 KiB
    let before: u64 = parts.iter().map(|p| p.sent).sum();
    let data = rsocialbox::crypto::random_bytes(300_000);
    alice
        .files()
        .upload_bytes(&data, "random.bin", "application/octet-stream", None)
        .await
        .unwrap();
    let sent = alice.traffic().parts().iter().map(|p| p.sent).sum::<u64>() - before;
    assert!((524_288..560_000).contains(&sent), "{sent}");
    alice.close();
}
