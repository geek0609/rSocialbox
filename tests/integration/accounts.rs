//! Accounts: registering, resolving, moving, recovering and linking devices.

use crate::support::{
    Answers, COFFEE, SERVERS, TEAPOT, TRANSPORTS, admission, await_message, eventually,
    failed_with, password, random_address_at, register, register_at, register_hidden,
    register_with, require_servers, resolver, scratch_dir,
};
use rsocialbox::client::{DeviceLink, RecoveryCode};
use rsocialbox::files::{IdentityFile, SessionFile};
use rsocialbox::objects::InformationFieldName;
use rsocialbox::protocol::TransportType;
use rsocialbox::resolver::{MemoryHostKeyStore, ServerResolver};
use rsocialbox::{SocialboxClient, StandardError};
use std::sync::Arc;

#[tokio::test]
async fn resolves_accounts_across_servers() {
    let resolver = require_servers!();
    let mut accounts = Vec::new();
    for domain in SERVERS {
        accounts.push(register_at(&resolver, domain, TransportType::Http).await);
    }
    // every account is found from every other server's client, which reaches the other domains as itself
    for (_, client) in &accounts {
        for (identity, _) in &accounts {
            assert_eq!(
                client
                    .resolve_peer(&identity.address)
                    .await
                    .unwrap()
                    .address,
                identity.address
            );
            assert_eq!(
                client
                    .contacts()
                    .resolve(&identity.address)
                    .await
                    .unwrap()
                    .active_sessions()
                    .count(),
                1
            );
        }
    }
    accounts.iter().for_each(|(_, c)| c.close());
}

#[tokio::test]
async fn registers_and_signs_in_again() {
    let resolver = require_servers!();
    for transport in TRANSPORTS {
        let (identity, client) = register(&resolver, transport).await;
        assert!(
            client.session_info().unwrap().authenticated,
            "{transport:?}"
        );
        assert_eq!(client.get_self().await.unwrap().address, identity.address);
        let state = client.resolve_own_state().await.unwrap();
        assert_eq!(state.active_sessions().count(), 1);
        assert_eq!(client.require_key_ring().await.unwrap().generation(), 1);
        client.close();

        let again = SocialboxClient::builder()
            .identity(identity.clone())
            .transport(transport)
            .resolver(resolver.clone())
            .connect()
            .await
            .unwrap();
        assert!(again.session_info().unwrap().authenticated);
        // the new session was left out of generation 1 until another one includes it, or the account key opens its box
        assert_eq!(again.require_key_ring().await.unwrap().generation(), 1);
        again.close();
    }
}

#[tokio::test]
async fn passwords_and_profile_fields() {
    let resolver = require_servers!();
    let (identity, client) = register(&resolver, TransportType::Tcp).await;
    assert!(client.set_password("correct horse").await.unwrap());
    assert!(
        client
            .list_information_fields()
            .await
            .unwrap()
            .iter()
            .any(|f| f.name == InformationFieldName::DisplayName)
    );
    client.close();

    let wrong = SocialboxClient::builder()
        .identity(identity.clone())
        .resolver(resolver.clone())
        .challenge_handler(Arc::new(Answers {
            password: Some("wrong".into()).into(),
            invitation: None,
        }))
        .connect()
        .await;
    assert!(wrong.is_err() || !wrong.unwrap().session_info().unwrap().authenticated);
    let right = SocialboxClient::builder()
        .identity(identity)
        .resolver(resolver.clone())
        .challenge_handler(Arc::new(Answers {
            password: Some("correct horse".into()).into(),
            invitation: None,
        }))
        .connect()
        .await
        .unwrap();
    assert!(right.get_self().await.is_ok());
    right.close();
}

#[tokio::test]
async fn a_replaced_account_key_signs_in_with_the_same_password() {
    let resolver = require_servers!();
    let (identity, client) = register(&resolver, TransportType::Tcp).await;
    assert!(client.set_password("correct horse").await.unwrap());
    let next = identity.next();
    client.rotate_account_key(&identity, &next).await.unwrap();
    assert!(
        client
            .renew_password("correct horse", &identity)
            .await
            .unwrap()
    );
    let state = client.fetch_own_state().await.unwrap();
    assert_eq!(state.account_key(), Some(next.account_key.public_key()));
    client.close();

    let sign_in = |identity: IdentityFile| {
        SocialboxClient::builder()
            .identity(identity)
            .resolver(resolver.clone())
            .challenge_handler(Arc::new(Answers {
                password: Some("correct horse".into()).into(),
                invitation: None,
            }))
            .connect()
    };
    let right = sign_in(next).await.unwrap();
    assert!(right.get_self().await.is_ok());
    right.close();
    assert!(sign_in(identity).await.is_err(), "the old key signed in");
}

#[tokio::test]
async fn exported_sessions_resume() {
    let resolver = require_servers!();
    for transport in TRANSPORTS {
        let (_, client) = register(&resolver, transport).await;
        client.ping().await.unwrap();
        let bytes = client
            .export_session(true)
            .unwrap()
            .export(Some("pw"))
            .unwrap();
        client.close();
        let file = SessionFile::from_bytes(&bytes, Some("pw")).unwrap();
        let restored = SocialboxClient::restore(file, Some(resolver.clone()))
            .await
            .unwrap();
        assert!(
            restored.get_session_state().await.unwrap().authenticated,
            "{transport:?}"
        );
        restored.close();
    }
}

#[tokio::test]
async fn contact_requests_let_both_write() {
    let resolver = require_servers!();
    let (alice_id, alice) = register_hidden(&resolver, COFFEE, TransportType::Tcp).await;
    let (bob_id, bob) = register_hidden(&resolver, TEAPOT, TransportType::Tcp).await;
    alice
        .contacts()
        .request(&bob_id.address, Some("We met at the fair"))
        .await
        .unwrap();
    let mut requests = vec![];
    for _ in 0..40 {
        bob.inbox().sync().await.unwrap();
        requests = bob.contacts().list_requests().await;
        if !requests.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    let request = bob
        .contacts()
        .open_request(&requests[0])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(request.note.as_deref(), Some("We met at the fair"));
    assert_eq!(
        bob.contacts().accept_request(&requests[0]).await.unwrap(),
        Some(alice_id.address.clone())
    );
    assert!(bob.contacts().list_requests().await.is_empty());
    for _ in 0..40 {
        alice.inbox().sync().await.unwrap();
        if alice
            .contacts()
            .held(&bob_id.address)
            .await
            .unwrap()
            .is_some()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    assert!(
        alice
            .contacts()
            .held(&bob_id.address)
            .await
            .unwrap()
            .is_some(),
        "accepting hands a pass back"
    );
    let draft =
        rsocialbox::client::inbox::MailDraft::mail(vec![bob_id.address.clone()], "hi", "hello");
    alice.inbox().send(&draft).await.unwrap();
    await_message(&bob, rsocialbox::objects::InboxMessageType::Mail).await;

    // replacing every pass stops the link, while a contact gets a new pass by itself
    let link = bob.contacts().create_link().await.unwrap();
    let old = alice.contacts().held(&bob_id.address).await.unwrap();
    bob.contacts().void_passes().await.unwrap();
    assert!(bob.contacts().links().await.unwrap().is_empty());
    let (_, stranger) = register_hidden(&resolver, COFFEE, TransportType::Tcp).await;
    assert!(stranger.contacts().open_link(&link).await.is_err());
    let mut held = old.clone();
    for _ in 0..40 {
        alice.inbox().sync().await.unwrap();
        held = alice.contacts().held(&bob_id.address).await.unwrap();
        if held.is_some() && held != old {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    assert!(
        held.is_some() && held != old,
        "the contact holds a new pass"
    );
    let again =
        rsocialbox::client::inbox::MailDraft::mail(vec![bob_id.address.clone()], "still", "here");
    alice.inbox().send(&again).await.unwrap();
    stranger.close();
    alice.close();
    bob.close();
}

#[tokio::test]
async fn a_new_device_is_linked_by_its_code() {
    let resolver = require_servers!();
    let (identity, alice) = register(&resolver, TransportType::Tcp).await;
    alice.set_password("correct horse").await.unwrap();
    alice
        .sync()
        .put("test.notes", "note", vec![1, 2, 3])
        .await
        .unwrap();

    let link = DeviceLink::new(COFFEE, Some(resolver.clone()))
        .await
        .unwrap();
    assert!(link.poll().await.unwrap().is_none());
    let typed = link.code().to_string();
    let code = rsocialbox::objects::LinkCode::parse(&typed).unwrap();
    let request = alice.read_link(&code).await.unwrap();
    assert!(
        failed_with(alice.read_link(&code).await, StandardError::NotFound),
        "a code is read once"
    );
    alice.link_device(&identity, &code, &request).await.unwrap();
    let account = link.poll().await.unwrap().expect("the answer arrived");
    assert_eq!(account.session.address, identity.address);
    let phone = SocialboxClient::builder()
        .linked(account)
        .resolver(resolver)
        .challenge_handler(password("correct horse"))
        .connect()
        .await
        .unwrap();
    assert!(phone.session_info().unwrap().authenticated);
    assert_eq!(
        phone.sync().get("test.notes", "note").await.unwrap(),
        Some(vec![1, 2, 3])
    );
    phone.close();
    alice.close();
}

#[tokio::test]
async fn the_recovery_code_takes_the_account_back() {
    let resolver = require_servers!();
    let code = RecoveryCode::generate();
    let (identity, alice) = register_with(&resolver, COFFEE, TransportType::Tcp, &code).await;
    let diary = b"dear diary".to_vec();
    alice
        .sync()
        .put("test.notes", "diary", diary.clone())
        .await
        .unwrap();
    alice.sync().pull().await.unwrap();
    assert!(alice.set_password("forgotten").await.unwrap());

    let recovered = alice
        .moving()
        .recover_here(&code.to_string(), &identity, None, &[], None)
        .await
        .unwrap();
    let owner = &recovered.client;
    let state = owner.resolve_own_state().await.unwrap();
    assert_eq!(state.address(), &identity.address);
    assert_eq!(
        state.account_key(),
        Some(recovered.identity.account_key.public_key())
    );
    assert_eq!(
        owner.sync().get("test.notes", "diary").await.unwrap(),
        Some(diary)
    );
    assert!(
        owner.set_password("a new one").await.unwrap(),
        "the password nobody could answer for is gone"
    );
    let old = SocialboxClient::builder()
        .identity(identity)
        .resolver(resolver)
        .connect()
        .await;
    assert!(old.is_err(), "the old account key still signed in");
    owner.close();
    alice.close();
}

#[tokio::test]
async fn an_account_moves_with_what_it_holds() {
    let resolver = require_servers!();
    let (identity, alice) = register(&resolver, TransportType::Tcp).await;
    let (mallory, blocked) = register(&resolver, TransportType::Tcp).await;
    alice
        .sync()
        .put("test.notes", "note", vec![7])
        .await
        .unwrap();
    alice.contacts().block(&mallory.address).await.unwrap();
    let next = random_address_at("moved", TEAPOT);
    let handler = admission(&resolver, TEAPOT).await;
    let moved = alice
        .moving()
        .move_to(&identity, next.clone(), handler)
        .await
        .unwrap();
    assert_eq!(moved.resolve_own_state().await.unwrap().address(), &next);
    assert_eq!(
        moved.sync().get("test.notes", "note").await.unwrap(),
        Some(vec![7])
    );
    assert!(moved.contacts().is_blocked(&mallory.address).await.unwrap());
    moved.contacts().check_relationships(true).await.unwrap();
    moved.close();
    alice.close();
    blocked.close();
}

#[tokio::test]
async fn a_saved_session_opens_without_its_server() {
    let resolver = require_servers!();
    let (_, alice) = register(&resolver, TransportType::Tcp).await;
    let directory = scratch_dir("offline");
    let history = alice.open_history(&directory).await.unwrap();
    alice
        .sync()
        .put("test.notes", "note", vec![1])
        .await
        .unwrap();
    alice.sync().pull().await.unwrap();
    let session = alice.export_session(true).unwrap();
    history.close().await.unwrap();
    alice.close();

    // a resolver that knows no server at all
    let nowhere = ServerResolver::new(None, Arc::new(MemoryHostKeyStore::default()));
    let offline = SocialboxClient::open(session.clone(), &directory, Some(Arc::new(nowhere)))
        .await
        .unwrap();
    assert_eq!(
        offline.sync().get("test.notes", "note").await.unwrap(),
        Some(vec![1])
    );
    assert!(offline.is_offline());
    assert!(failed_with(
        offline.sync().put("test.notes", "note", vec![2]).await,
        StandardError::ServerUnavailable
    ));
    offline.close();

    let online = SocialboxClient::open(session, &directory, Some(resolver))
        .await
        .unwrap();
    eventually("writing after the server is back", async || {
        online.sync().put("test.notes", "note", vec![2]).await.ok()
    })
    .await;
    online.close();
    let _ = std::fs::remove_dir_all(directory);
}
