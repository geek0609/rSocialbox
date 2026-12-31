//! The engine in its JSON form, as the C API uses it.

use crate::support::{COFFEE, random_address_at, require_servers, resolver, scratch_dir, sign_in};
use rsocialbox::encoding::{Encoding, b64, encode_typed, unb64};
use rsocialbox::engine::{ClientId, ClientManager};
use rsocialbox::files::IdentityFile;
use serde_json::{Value, json};
use std::time::Duration;

struct App {
    manager: ClientManager,
    client: ClientId,
    last_request: u64,
}

impl App {
    fn new() -> Self {
        let manager = ClientManager::new(tokio::runtime::Handle::current());
        let client = manager.create_client_id();
        Self {
            manager,
            client,
            last_request: 0,
        }
    }

    async fn next(&self) -> Value {
        let response = tokio::time::timeout(Duration::from_secs(30), self.manager.next())
            .await
            .expect("a response in time")
            .unwrap();
        serde_json::from_slice(&encode_typed(Encoding::Json, &response).unwrap()).unwrap()
    }

    /// Sends a request and returns its answer, skipping challenges and updates.
    async fn ask(&mut self, request: Value) -> Value {
        self.last_request += 1;
        let id = self.last_request;
        self.manager
            .send_json(self.client, id, request.to_string().as_bytes());
        loop {
            let response = self.next().await;
            if response["request_id"] == id {
                return response["object"].clone();
            }
            let state = &response["object"]["state"];
            if state["@type"] == "waitChallenge" {
                let challenge = &state["challenge"];
                let answer = if challenge["input"]["type"] == "none" {
                    Some("")
                } else {
                    (challenge["parameters"]["field"] == "display_name").then_some("Test User")
                };
                let answer = json!({"@type": "answerChallenge", "answer": answer});
                self.last_request += 1;
                self.manager.send_json(
                    self.client,
                    self.last_request,
                    answer.to_string().as_bytes(),
                );
            }
        }
    }

    async fn update(&self, kind: &str) -> Value {
        loop {
            let object = self.next().await["object"].take();
            if object["@type"] == kind {
                return object;
            }
        }
    }
}

#[tokio::test]
async fn an_app_signs_up_calls_methods_and_follows_updates() {
    let resolver = require_servers!();
    let mocks = std::env::var("SOCIALBOX_DNS_MOCKS").unwrap();
    let ok = json!({"@type": "ok"});
    let directory = scratch_dir("engine");
    let mut app = App::new();
    let parameters = json!({
        "@type": "setParameters",
        "data_directory": directory,
        "device_key": {"@type": "secret", "key": b64(&[7; 32])},
        "client_name": "engine-test",
        "client_version": "1",
    });
    assert_eq!(app.ask(parameters).await, ok);
    let settings = json!({"@type": "setConnectionSettings", "settings": {"dns_overrides": mocks}});
    assert_eq!(app.ask(settings).await, ok);

    let code = app.ask(json!({"@type": "newRecoveryCode"})).await["code"].take();
    let address = random_address_at("rs", COFFEE).to_string();
    let create = json!({"@type": "createAccount", "address": address, "recovery_code": code});
    assert_eq!(app.ask(create).await, ok);
    let me = app.ask(json!({"@type": "getMe"})).await;
    assert_eq!(me["address"], address, "{me}");

    let ping = json!({"@type": "callMethod", "method": "ping"});
    assert_eq!(
        app.ask(ping.clone()).await,
        json!({"@type": "methodResult", "value": true})
    );
    let unknown = json!({"@type": "callMethod", "method": "noSuchMethod", "arguments": {}});
    assert_eq!(app.ask(unknown).await["@type"], "error");

    // from the start of a stream: signing up is in the account's
    let follow = json!({"@type": "followUpdates", "streams": [{"stream": "account", "after": 0}]});
    assert_eq!(app.ask(follow).await, ok);
    app.update("updateEvent").await;

    // pages of what another device writes
    let follow = json!({"@type": "followUpdates", "streams": [{"stream": "sync", "after": 0}]});
    assert_eq!(app.ask(follow).await, ok);
    let file = app
        .ask(json!({"@type": "exportIdentity", "passphrase": null}))
        .await;
    let identity = unb64(file["data"].as_str().unwrap()).unwrap();
    let identity = IdentityFile::from_bytes(&identity, None).unwrap();
    let tablet = sign_in(&resolver, &identity).await;
    tablet.sync().put("test.notes", "a", vec![1]).await.unwrap();
    let page = app.update("updatePage").await;
    assert_eq!(page["stream"], "sync");
    assert!(page["cursor"].as_i64() > Some(0), "{page}");

    assert_eq!(app.ask(json!({"@type": "logOut"})).await, ok);
    assert_eq!(app.ask(ping).await["@type"], "error");
    // logging out ended the stream
    tablet.sync().put("test.notes", "a", vec![2]).await.unwrap();
    tablet.close();
    let late = tokio::time::timeout(Duration::from_secs(2), app.manager.next()).await;
    assert!(late.is_err(), "{late:?}");
    assert_eq!(app.ask(json!({"@type": "close"})).await, ok);
    let _ = std::fs::remove_dir_all(&directory);
}

/// An app signed in to a new account, whose data directory `directory` holds.
async fn signed_up(directory: &std::path::Path) -> (App, String) {
    let mut app = App::new();
    app.open(directory).await;
    let code = app.ask(json!({"@type": "newRecoveryCode"})).await["code"].take();
    let address = random_address_at("rs", COFFEE).to_string();
    let create = json!({"@type": "createAccount", "address": address, "recovery_code": code});
    assert_eq!(app.ask(create).await, json!({"@type": "ok"}));
    // nobody finds a new account without a reach pass
    let found = json!({"@type": "callMethod", "method": "settingsSetReach", "arguments": {"discoverable": true}});
    assert_eq!(app.ask(found).await["@type"], "methodResult");
    (app, address)
}

impl App {
    async fn open(&mut self, directory: &std::path::Path) {
        let parameters = json!({
            "@type": "setParameters",
            "data_directory": directory,
            "device_key": {"@type": "secret", "key": b64(&[7; 32])},
            "client_name": "engine-test",
            "client_version": "1",
        });
        assert_eq!(self.ask(parameters).await, json!({"@type": "ok"}));
        let mocks = std::env::var("SOCIALBOX_DNS_MOCKS").unwrap();
        let settings =
            json!({"@type": "setConnectionSettings", "settings": {"dns_overrides": mocks}});
        assert_eq!(self.ask(settings).await, json!({"@type": "ok"}));
    }

    /// Syncs until a list of the answer holds an element that fits.
    async fn sync_until(
        &mut self,
        request: &str,
        list: &str,
        fits: impl Fn(&Value) -> bool,
    ) -> Value {
        for _ in 0..60 {
            let answer = self.ask(json!({"@type": request})).await;
            assert_ne!(answer["@type"], "error", "{answer}");
            let found = answer[list].as_array().unwrap().iter().find(|e| fits(e));
            if let Some(found) = found {
                return found.clone();
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        panic!("{request} never brought what was expected")
    }
}

#[tokio::test]
async fn apps_write_each_other_mail_and_direct_messages() {
    if resolver().is_none() {
        eprintln!("skipped: SOCIALBOX_DNS_MOCKS is not set");
        return;
    }
    let ok = json!({"@type": "ok"});
    let (alices, bobs) = (scratch_dir("engine-alice"), scratch_dir("engine-bob"));
    let ((mut alice, alice_at), (mut bob, bob_at)) =
        tokio::join!(signed_up(&alices), signed_up(&bobs));

    let draft = json!({"type": "inbox.mail", "to": [bob_at], "subject": "Hello", "text": "Hi Bob"});
    let sent = alice
        .ask(json!({"@type": "sendMail", "draft": draft}))
        .await;
    assert_eq!(sent["@type"], "mailSent", "{sent}");
    assert_eq!(sent["results"][0]["recipient"], bob_at, "{sent}");
    let entry = bob
        .sync_until("syncMail", "entries", |e| {
            e["summary"]["subject"] == "Hello"
        })
        .await;
    assert_eq!(entry["status"], "verified", "{entry}");
    assert!(entry.get("message_key").is_none());
    let open = json!({"@type": "openMail", "delivery_uuid": entry["delivery_uuid"]});
    let opened = bob.ask(open).await;
    assert_eq!(opened["message"]["from"], alice_at, "{opened}");
    assert_eq!(opened["mail"]["text"], "Hi Bob", "{opened}");
    let unknown = json!({"@type": "openMail", "delivery_uuid": sent["message_uuid"]});
    assert_eq!(bob.ask(unknown).await["@type"], "error");

    // the chat waits for the peer to accept its invitation
    let chat = alice
        .ask(json!({"@type": "startDirectChat", "peer": bob_at}))
        .await;
    assert_eq!(chat["state"], "pending", "{chat}");
    assert!(chat.get("keys").is_none());
    let uuid = chat["chat_uuid"].clone();
    let invitation = bob
        .sync_until("syncMail", "entries", |e| {
            e["summary"]["type"] == "chats.invite"
        })
        .await;
    let accept = json!({"@type": "answerChatInvitation", "delivery_uuid": invitation["delivery_uuid"], "accept": true});
    let joined = bob.ask(accept).await;
    assert!(joined["chat"].is_string(), "{joined}");

    let say = |text: &str| json!({"@type": "sendDirectMessage", "chat_uuid": uuid, "content": {"text": text}});
    let said = |text: &'static str| move |m: &Value| m["content"]["text"] == text;
    let sent = alice.ask(say("one")).await;
    assert_eq!(sent["@type"], "chatMessage", "{sent}");
    let got = bob
        .sync_until("syncDirectChats", "messages", said("one"))
        .await;
    assert_eq!(got["author"], "verified", "{got}");
    assert_eq!(got["message"]["author"], alice_at, "{got}");
    assert_eq!(bob.ask(say("two")).await["@type"], "chatMessage");
    alice
        .sync_until("syncDirectChats", "messages", said("two"))
        .await;

    // the server was told that it may forget what bob received, so the data directory has to hold it. Logging in again
    // also shows that closing let go of the history
    assert_eq!(bob.ask(json!({"@type": "close"})).await, ok);
    let mut bob = App::new();
    bob.open(&bobs).await;
    let again = json!({"@type": "useAccount", "address": bob_at});
    assert_eq!(bob.ask(again).await, ok);
    let view = bob
        .ask(json!({"@type": "getDirectChat", "chat_uuid": uuid}))
        .await;
    assert_eq!(view["chat"]["state"], "active", "{view}");
    let texts: Vec<_> = view["messages"].as_array().unwrap().iter().collect();
    let texts: Vec<_> = texts.iter().map(|m| &m["content"]["text"]).collect();
    assert!(texts.contains(&&json!("one")), "{view}");
    // and the chat goes on
    assert_eq!(alice.ask(say("three")).await["@type"], "chatMessage");
    bob.sync_until("syncDirectChats", "messages", said("three"))
        .await;

    assert_eq!(bob.ask(json!({"@type": "logOut"})).await, ok);
    assert_eq!(
        bob.ask(json!({"@type": "syncMail"})).await["@type"],
        "error"
    );
    for app in [&mut alice, &mut bob] {
        assert_eq!(app.ask(json!({"@type": "close"})).await, ok);
    }
    for directory in [alices, bobs] {
        let _ = std::fs::remove_dir_all(directory);
    }
}
