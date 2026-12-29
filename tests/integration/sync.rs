//! The sync store and the keys it is sealed under, across the devices of an account.

use crate::support::{register, require_servers, resolver, sign_in};
use rsocialbox::SocialboxClient;
use rsocialbox::protocol::TransportType;

const NOTES: &str = "test.notes";

/// Adds to a counter that several devices write.
async fn count(client: &SocialboxClient, times: usize) {
    for _ in 0..times {
        client
            .sync()
            .update(NOTES, "counter", |value| {
                Some(vec![value.map_or(0, |v| v[0]) + 1])
            })
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn devices_share_collections() {
    let resolver = require_servers!();
    let (identity, phone) = register(&resolver, TransportType::Tcp).await;
    let tablet = sign_in(&resolver, &identity).await;
    phone.sync().put(NOTES, "a", vec![1]).await.unwrap();
    phone.sync().put(NOTES, "b", vec![2]).await.unwrap();
    tablet.sync().pull().await.unwrap();
    assert_eq!(tablet.sync().list(NOTES).await.unwrap(), ["a", "b"]);

    assert!(tablet.sync().delete(NOTES, "a").await.unwrap());
    tablet.sync().put(NOTES, "b", vec![3]).await.unwrap();
    phone.sync().pull().await.unwrap();
    assert_eq!(phone.sync().get(NOTES, "a").await.unwrap(), None);
    assert_eq!(phone.sync().get(NOTES, "b").await.unwrap(), Some(vec![3]));

    phone.sync().put(NOTES, "a", vec![4]).await.unwrap();
    tablet.sync().pull().await.unwrap();
    assert_eq!(tablet.sync().get(NOTES, "a").await.unwrap(), Some(vec![4]));
    phone.close();
    tablet.close();
}

#[tokio::test]
async fn concurrent_updates_are_all_kept() {
    let resolver = require_servers!();
    let (identity, phone) = register(&resolver, TransportType::Tcp).await;
    let tablet = sign_in(&resolver, &identity).await;
    tokio::join!(count(&phone, 5), count(&tablet, 5));
    for client in [phone, tablet] {
        client.sync().pull().await.unwrap();
        assert_eq!(
            client.sync().get(NOTES, "counter").await.unwrap(),
            Some(vec![10])
        );
        client.close();
    }
}

#[tokio::test]
async fn a_revoked_device_loses_access() {
    let resolver = require_servers!();
    let (identity, phone) = register(&resolver, TransportType::Tcp).await;
    let lost = sign_in(&resolver, &identity).await;
    phone.sync().put(NOTES, "before", vec![1]).await.unwrap();
    lost.sync().pull().await.unwrap();
    let key = lost.identity_key().unwrap().public_key().clone();

    phone.revoke_session(&identity, &key, false).await.unwrap();
    phone.sync().put(NOTES, "after", vec![2]).await.unwrap();
    assert!(lost.sync().put(NOTES, "before", vec![9]).await.is_err());
    let state = phone.fetch_own_state().await.unwrap();
    assert!(state.active_sessions().all(|s| s.signing_key != key));

    // a new device reads what was written under the old and the new keys
    let tablet = sign_in(&resolver, &identity).await;
    for (name, value) in [("before", 1), ("after", 2)] {
        assert_eq!(
            tablet.sync().get(NOTES, name).await.unwrap(),
            Some(vec![value])
        );
    }
    for client in [phone, lost, tablet] {
        client.close();
    }
}
