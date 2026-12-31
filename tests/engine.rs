//! The engine without a server: the sign-in state machine, the sealed data directory and the JSON form of requests.

use rsocialbox::encoding::Bytes;
use rsocialbox::engine::{
    AccountState, ClientId, ClientManager, ConnectionSettings, DeviceKey, Object, Parameters,
    Request, Response,
};
use rsocialbox::objects::PeerAddress;
use std::path::{Path, PathBuf};
use std::time::Duration;

fn scratch(name: &str) -> PathBuf {
    let directory =
        std::env::temp_dir().join(format!("rsocialbox-engine-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    directory
}

fn parameters(directory: &Path, key: &[u8]) -> Request {
    Request::SetParameters(Parameters {
        data_directory: directory.to_owned(),
        device_key: DeviceKey::Secret {
            key: Bytes(key.to_vec()),
        },
        client_name: "engine-test".into(),
        client_version: "1".into(),
    })
}

async fn next(manager: &ClientManager) -> Response {
    tokio::time::timeout(Duration::from_secs(5), manager.next())
        .await
        .expect("a response in time")
        .expect("the manager is open")
}

async fn answer(
    manager: &ClientManager,
    client: ClientId,
    request_id: u64,
    request: Request,
) -> Object {
    manager.send(client, request_id, request);
    loop {
        let response = next(manager).await;
        if response.client_id == client && response.request_id == request_id {
            return response.object;
        }
    }
}

fn state(object: &Object) -> Option<&AccountState> {
    match object {
        Object::UpdateAccountState { state } => Some(state),
        _ => None,
    }
}

#[tokio::test]
async fn sign_in_states_and_sealed_data_directory() {
    let directory = scratch("states");
    let manager = ClientManager::new(tokio::runtime::Handle::current());
    let client = manager.create_client_id();
    assert_eq!(
        state(&next(&manager).await.object),
        Some(&AccountState::WaitParameters)
    );

    // nothing but parameters before the parameters
    assert!(matches!(
        answer(&manager, client, 1, Request::ListAccounts).await,
        Object::Error { .. }
    ));
    assert!(matches!(
        answer(&manager, client, 2, parameters(&directory, &[7; 32])).await,
        Object::Ok
    ));
    assert_eq!(
        state(&next(&manager).await.object),
        Some(&AccountState::WaitAccount)
    );
    assert!(matches!(
        answer(&manager, client, 3, parameters(&directory, &[7; 32])).await,
        Object::Error { .. }
    ));

    let Object::Accounts { accounts } = answer(&manager, client, 4, Request::ListAccounts).await
    else {
        panic!("expected the account list")
    };
    assert!(accounts.is_empty());
    assert!(matches!(
        answer(&manager, client, 5, Request::GetMe).await,
        Object::Error { .. }
    ));
    let alice = PeerAddress::parse("alice@coffee.com").unwrap();
    // a new account needs the recovery code its user wrote down
    let Object::RecoveryCode { code } =
        answer(&manager, client, 10, Request::NewRecoveryCode).await
    else {
        panic!("expected a recovery code")
    };
    assert!(rsocialbox::client::RecoveryCode::parse(&code).is_ok());
    let unreadable = Request::CreateAccount {
        address: alice.clone(),
        recovery_code: "nothing".into(),
    };
    assert!(matches!(
        answer(&manager, client, 11, unreadable).await,
        Object::Error { .. }
    ));
    assert!(matches!(
        answer(&manager, client, 6, Request::UseAccount { address: alice }).await,
        Object::Error { .. }
    ));

    let settings = ConnectionSettings {
        timeout_seconds: 12,
        ..Default::default()
    };
    assert!(matches!(
        answer(
            &manager,
            client,
            7,
            Request::SetConnectionSettings {
                settings: settings.clone()
            }
        )
        .await,
        Object::Ok
    ));

    // a second client shares the directory; a wrong key doesn't open it
    let other = manager.create_client_id();
    let wrong = manager.create_client_id();
    assert!(matches!(
        answer(&manager, other, 1, parameters(&directory, &[7; 32])).await,
        Object::Ok
    ));
    let Object::ConnectionSettings { settings: shared } =
        answer(&manager, other, 2, Request::GetConnectionSettings).await
    else {
        panic!("expected settings")
    };
    assert_eq!(shared, settings);
    assert!(matches!(
        answer(&manager, wrong, 1, parameters(&directory, &[8; 32])).await,
        Object::Error { .. }
    ));
    let registry = std::fs::read(directory.join("accounts.sbx")).unwrap();
    assert!(!String::from_utf8_lossy(&registry).contains("timeout_seconds"));

    assert!(matches!(
        answer(&manager, client, 8, Request::Close).await,
        Object::Ok
    ));
    // the Closed update, then nothing more for the client
    loop {
        let response = next(&manager).await;
        if response.client_id == client && state(&response.object) == Some(&AccountState::Closed) {
            break;
        }
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(matches!(
        answer(&manager, client, 9, Request::ListAccounts).await,
        Object::Error { .. }
    ));
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn requests_and_objects_have_a_tagged_json_form() {
    let request: Request =
        serde_json::from_str(r#"{"@type":"useAccount","address":"alice@coffee.com"}"#).unwrap();
    assert!(
        matches!(request, Request::UseAccount { address } if address.to_string() == "alice@coffee.com")
    );
    let json = serde_json::to_value(Object::UpdateAccountState {
        state: AccountState::WaitAccount,
    })
    .unwrap();
    assert_eq!(
        json,
        serde_json::json!({"@type": "updateAccountState", "state": {"@type": "waitAccount"}})
    );
    let key: DeviceKey = serde_json::from_str(r#"{"@type":"secret","key":"BwcH"}"#).unwrap();
    assert!(matches!(key, DeviceKey::Secret { key } if key.0 == vec![7, 7, 7]));
}

#[tokio::test]
async fn json_requests_are_read_or_answered_with_an_error() {
    let directory = scratch("json");
    let manager = ClientManager::new(tokio::runtime::Handle::current());
    let client = manager.create_client_id();
    next(&manager).await;

    let refused = [
        "not JSON",
        r#"{"@type":"noSuchRequest"}"#,
        r#"{"@type":"listAccounts"} trailing"#,
        // read, but nobody is signed in
        r#"{"@type":"callMethod","method":"ping"}"#,
        r#"{"@type":"followUpdates"}"#,
        r#"{"@type":"syncMail"}"#,
        r#"{"@type":"sendMail","draft":{"type":"inbox.mail","to":["bob@coffee.com"],"text":"Hi"}}"#,
        r#"{"@type":"syncDirectChats"}"#,
    ];
    for (id, request) in (1..).zip(refused) {
        manager.send_json(client, id, request.as_bytes());
        let response = next(&manager).await;
        assert_eq!((response.client_id, response.request_id), (client, id));
        assert!(matches!(response.object, Object::Error { .. }), "{request}");
    }

    let parameters = serde_json::json!({
        "@type": "setParameters",
        "data_directory": directory,
        "device_key": {"@type": "secret", "key": rsocialbox::encoding::b64(&[7; 32])},
        "client_name": "engine-test",
        "client_version": "1",
    });
    manager.send_json(client, 9, parameters.to_string().as_bytes());
    assert!(matches!(next(&manager).await.object, Object::Ok));
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn objects_with_bytes_have_a_base64url_json_form() {
    use rsocialbox::encoding::{Encoding, Value, encode_typed};

    let response = Response {
        client_id: 1,
        request_id: 2,
        object: Object::MethodResult {
            value: Value::Map(vec![("key".into(), Value::Binary(vec![251, 255]))]),
        },
    };
    assert_eq!(
        String::from_utf8(encode_typed(Encoding::Json, &response).unwrap()).unwrap(),
        r#"{"client_id":1,"request_id":2,"object":{"@type":"methodResult","value":{"key":"-_8"}}}"#
    );
}

#[test]
fn messages_stay_out_of_the_debug_form() {
    let request: Request = serde_json::from_str(
        r#"{"@type":"sendMail","draft":{"type":"inbox.mail","to":["bob@coffee.com"],"text":"private"}}"#,
    )
    .unwrap();
    assert_eq!(format!("{request:?}"), "SendMail(..)");
}
