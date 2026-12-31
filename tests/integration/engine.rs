//! The engine in its JSON form, as the C API uses it.

use crate::support::{COFFEE, random_address_at, scratch_dir};
use rsocialbox::encoding::{Encoding, b64, encode_typed};
use rsocialbox::engine::{ClientId, ClientManager};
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
                let named = state["challenge"]["parameters"]["field"] == "display_name";
                let answer =
                    json!({"@type": "answerChallenge", "answer": named.then_some("Test User")});
                self.last_request += 1;
                self.manager.send_json(
                    self.client,
                    self.last_request,
                    answer.to_string().as_bytes(),
                );
            }
        }
    }

    async fn page_of(&self, stream: &str) -> Value {
        loop {
            let object = self.next().await["object"].take();
            if object["@type"] == "updatePage" && object["stream"] == stream {
                return object;
            }
        }
    }
}

#[tokio::test]
async fn an_app_signs_up_calls_methods_and_follows_updates() {
    let Ok(mocks) = std::env::var("SOCIALBOX_DNS_MOCKS") else {
        eprintln!("skipped: SOCIALBOX_DNS_MOCKS is not set");
        return;
    };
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

    // from the start of the stream, which holds what signing up wrote
    let follow = json!({"@type": "followUpdates", "streams": [{"stream": "sync", "after": 0}]});
    assert_eq!(app.ask(follow).await, ok);
    let page = app.page_of("sync").await;
    assert!(page["cursor"].as_i64() > Some(0), "{page}");

    assert_eq!(app.ask(json!({"@type": "logOut"})).await, ok);
    assert_eq!(app.ask(ping).await["@type"], "error");
    assert_eq!(app.ask(json!({"@type": "close"})).await, ok);
    let _ = std::fs::remove_dir_all(&directory);
}
