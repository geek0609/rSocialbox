//! The drive: transfers, folders, the trash and files shared with others.

use crate::support::{
    TEAPOT, await_message, register, register_at, require_servers, resolver, scratch_dir, sign_in,
};
use rsocialbox::SocialboxClient;
use rsocialbox::client::files::ENTRIES;
use rsocialbox::crypto::random_bytes;
use rsocialbox::objects::{FileEntry, InboxMessageType, Shareable};
use rsocialbox::protocol::TransportType;
use std::io::SeekFrom;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use uuid::Uuid;

const BINARY: &str = "application/octet-stream";

async fn upload(
    client: &SocialboxClient,
    data: &[u8],
    name: &str,
    folder_uuid: Option<Uuid>,
) -> FileEntry {
    client
        .files()
        .upload_bytes(data, name, BINARY, folder_uuid)
        .await
        .unwrap()
}

#[tokio::test]
async fn files_download_and_stream_as_uploaded() {
    let resolver = require_servers!();
    for transport in [TransportType::Tcp, TransportType::Http] {
        let (_, alice) = register(&resolver, transport).await;
        let data = random_bytes(3_000_000);
        let entry = alice
            .files()
            .upload_bytes(&data, "data.bin", BINARY, None)
            .await
            .unwrap();
        assert_eq!(entry.reference.size, 3_000_000);

        let directory = scratch_dir("download");
        std::fs::create_dir_all(&directory).unwrap();
        let target = directory.join("data.bin");
        alice
            .files()
            .download(&entry.reference, &target)
            .await
            .unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), data);
        let _ = std::fs::remove_dir_all(directory);

        let mut stream = alice.files().stream(&entry.reference).await.unwrap();
        for start in [2_500_000, 0, 1_234_567] {
            let mut part = vec![0; 100_000];
            stream.seek(SeekFrom::Start(start)).await.unwrap();
            stream.read_exact(&mut part).await.unwrap();
            let start = usize::try_from(start).unwrap();
            assert!(part == data[start..start + part.len()], "at {start}");
        }
        alice.close();
    }
}

#[tokio::test]
async fn deleting_a_folder_trashes_its_files() {
    let resolver = require_servers!();
    let (identity, alice) = register(&resolver, TransportType::Tcp).await;
    let files = alice.files();
    let outer = files.create_folder("Outer", None).await.unwrap();
    let inner = files
        .create_folder("Inner", Some(outer.folder_uuid))
        .await
        .unwrap();
    let top = upload(&alice, b"top", "top", None).await;
    let nested = upload(&alice, b"nested", "nested", Some(inner.folder_uuid)).await;
    files.delete_folder(&outer).await.unwrap();

    let tablet = sign_in(&resolver, &identity).await;
    let files = tablet.files();
    assert!(files.list_folders().await.unwrap().is_empty());
    let listed = files.list_entries_in(None).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].reference.file_uuid, top.reference.file_uuid);
    let trash = files.list_trash().await.unwrap();
    assert_eq!(trash.len(), 1);
    assert_eq!(trash[0].reference.file_uuid, nested.reference.file_uuid);
    assert_eq!(trash[0].folder_uuid, None);
    alice.close();
    tablet.close();
}

#[tokio::test]
async fn emptying_the_trash_keeps_restored_files() {
    let resolver = require_servers!();
    let (identity, alice) = register(&resolver, TransportType::Tcp).await;
    let tablet = sign_in(&resolver, &identity).await;
    let kept = upload(&alice, b"kept", "kept", None).await;
    let gone = upload(&alice, b"gone", "gone", None).await;
    let kept = alice.files().set_trashed(&kept, true).await.unwrap();
    alice.files().set_trashed(&gone, true).await.unwrap();

    tablet.sync().pull().await.unwrap();
    tablet.files().set_trashed(&kept, false).await.unwrap();
    assert_eq!(alice.files().empty_trash().await.unwrap(), 1);
    assert_eq!(
        alice.files().download_bytes(&kept.reference).await.unwrap(),
        b"kept"
    );
    assert!(alice.files().download_bytes(&gone.reference).await.is_err());
    alice.close();
    tablet.close();
}

#[tokio::test]
async fn reconciling_finds_missing_and_unnamed_files() {
    let resolver = require_servers!();
    let (identity, alice) = register(&resolver, TransportType::Tcp).await;
    let files = alice.files();
    upload(&alice, b"kept", "kept", None).await;
    let deleted = upload(&alice, b"deleted", "deleted", None)
        .await
        .reference
        .file_uuid;
    files.delete(&[deleted]).await.unwrap();
    let unnamed = upload(&alice, b"unnamed", "unnamed", None)
        .await
        .reference
        .file_uuid;
    let name = format!("{}/{unnamed}", identity.address.domain());
    assert!(alice.sync().delete(ENTRIES, &name).await.unwrap());

    let found = files.reconcile().await.unwrap();
    let missing: Vec<_> = found
        .missing
        .iter()
        .map(|e| e.reference.file_uuid)
        .collect();
    let stray: Vec<_> = found.unnamed.iter().map(|f| f.file_uuid).collect();
    assert_eq!((missing, stray), (vec![deleted], vec![unnamed]));
    alice.close();
}

#[tokio::test]
async fn shared_files_open_for_their_recipients_only() {
    let resolver = require_servers!();
    let (_, alice) = register(&resolver, TransportType::Tcp).await;
    let (bob_id, bob) = register_at(&resolver, TEAPOT, TransportType::Tcp).await;
    let (_, carol) = register(&resolver, TransportType::Tcp).await;
    let reference = upload(&alice, b"shared", "note", None).await.reference;
    alice
        .inbox()
        .share(
            vec![bob_id.address.clone()],
            vec![Shareable::file(reference.clone())],
            Some("Have a look"),
        )
        .await
        .unwrap();

    let share = await_message(&bob, InboxMessageType::Share).await;
    assert_eq!(share.attachments, std::slice::from_ref(&reference));
    assert_eq!(
        bob.files().download_bytes(&reference).await.unwrap(),
        b"shared"
    );
    assert!(carol.files().download_bytes(&reference).await.is_err());

    // a copy outlives the access to the original
    let copy = bob.files().save_copy(&reference, None).await.unwrap();
    let bob_address = std::slice::from_ref(&bob_id.address);
    alice
        .files()
        .revoke(&reference.file_uuid, bob_address)
        .await
        .unwrap();
    assert!(bob.files().download_bytes(&reference).await.is_err());
    assert_eq!(
        bob.files().download_bytes(&copy.reference).await.unwrap(),
        b"shared"
    );
    for client in [alice, bob, carol] {
        client.close();
    }
}
