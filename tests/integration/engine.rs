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
