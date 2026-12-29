//! Stored files: chunked, sealed uploads and downloads over the `/data` plane, and the account's drive (entries and
//! folders in the sync store).

mod download;
mod entries;
mod folders;
mod keeper;
mod store;
mod stream;
mod transfer;
mod upload;

pub use folders::*;
pub use keeper::Reconciliation;
pub use store::ChunkStore;
pub use stream::FileStream;
pub use transfer::*;

use super::retries;
use crate::crypto::files as fc;
use crate::encoding::Bytes;
use crate::error::{Error, Result, StandardError};
use crate::objects::{
    FileDownload, FileGrant, FileInfo, FileReference, FileUpload, Page, PeerAddress, Transfer,
};
use crate::protocol::{method, now_ms};
use crate::{SocialboxClient, params};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;
use uuid::Uuid;

/// Files larger than this are downloaded to a path.
pub const MAX_IN_MEMORY: i64 = 64 * 1024 * 1024;
/// The sync collection of drive entries.
pub const ENTRIES: &str = "files.entries";
/// The sync collection of drive folders.
pub const FOLDERS: &str = "files.folders";
/// Most chunks one transfer keeps in flight, within `max_transfers`: at 4 MiB each this bounds the sealed bytes held in
/// memory, sending and received, to about 64 MiB.
const PARALLEL_CHUNKS: usize = 8;
const MAX_ATTEMPTS: u32 = 5;
const CHUNK_TIMEOUT: Duration = Duration::from_secs(600);

/// State of the files methods.
#[derive(Default)]
pub(crate) struct FilesState {
    data: Mutex<Option<DataTransferClient>>,
    kept: Mutex<Option<keeper::Kept>>,
    /// Whether the copies are being updated in the background.
    keeping: std::sync::atomic::AtomicBool,
    updating: tokio::sync::Mutex<()>,
    transfers: Mutex<std::collections::BTreeMap<Uuid, TransferProgress>>,
}

impl std::fmt::Debug for FilesState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesState")
            .field("data", &self.data)
            .field("transfers", &self.transfers)
            .finish_non_exhaustive()
    }
}

/// The files methods of a client.
#[derive(Debug, Clone, Copy)]
pub struct Files<'a> {
    pub(crate) client: &'a SocialboxClient,
}

/// Makes a proof for a private space's file container, a new one for every ticket, since a proof is good for its moment
/// only ([`PrivateSpaceSession::container_prover`](crate::client::PrivateSpaceSession::container_prover)).
pub type ContainerProver =
    std::sync::Arc<dyn Fn() -> crate::BoxFuture<'static, Result<Vec<u8>>> + Send + Sync>;

/// A temporary file or directory, removed when dropped, so also when a transfer is cancelled.
pub(super) struct Scratch(pub(super) PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0).or_else(|_| std::fs::remove_dir_all(&self.0));
    }
}

fn entry_name(reference: &FileReference) -> String {
    format!("{}/{}", reference.host(), reference.file_uuid)
}

fn require_shape(reference: &FileReference, file: &FileInfo) -> Result<i64> {
    // a reference is its sender's word
    if !fc::is_allowed_chunk_size(reference.chunk_size)
        || !fc::index_fits(reference.size, reference.chunk_size)
    {
        return Err(Error::invalid(
            "the reference names a size or chunk size no file has",
        ));
    }
    let count = fc::chunk_count(reference.size, reference.chunk_size);
    if reference.file_uuid != file.file_uuid
        || file.chunk_size != reference.chunk_size
        || file.chunk_count != count
        || file.final_size != fc::final_chunk_sealed_size(reference.size, reference.chunk_size)
    {
        return Err(Error::crypto(
            "the server's file does not have the shape of the referenced file",
        ));
    }
    Ok(count)
}

/// A transfer ticket shared by parallel chunks, renewed when it runs out.
struct Ticket<'a> {
    current: tokio::sync::Mutex<Transfer>,
    renew: Box<dyn Fn() -> crate::BoxFuture<'a, Result<Transfer>> + Send + std::marker::Sync + 'a>,
}

impl Ticket<'_> {
    // A plain closure returning a future rather than an AsyncFn, because a higher-ranked async closure makes every future
    // that awaits this one fail rustc's Send check (rust-lang/rust#110338)
    async fn with_retries<T, F: Future<Output = Result<T>>>(
        &self,
        action: impl Fn(Transfer) -> F,
    ) -> Result<T> {
        let mut refused = false;
        for attempt in 1.. {
            let done = async {
                let current = {
                    let mut ticket = self.current.lock().await;
                    if refused || ticket.expires - now_ms() < 5_000 {
                        // fails with NOT_FOUND if the file is gone or access ended
                        *ticket = (self.renew)().await?;
                    }
                    ticket.clone()
                };
                action(current).await
            }
            .await;
            refused = false;
            match done {
                Ok(v) => return Ok(v),
                Err(e) if attempt >= MAX_ATTEMPTS => return Err(e),
                Err(e) if e.is(StandardError::TransferInvalid) => refused = true,
                Err(e)
                    if e.is(StandardError::RateLimited)
                        || e.is(StandardError::ServerUnavailable)
                        || e.is_transport_failure() =>
                {
                    // the server's retry_after when it gave one, a growing wait with jitter otherwise
                    let wait =
                        retries::delay(&e, attempt + 1).map_or(250 << attempt, |w| w.min(60_000));
                    tokio::time::sleep(Duration::from_millis(wait as u64)).await;
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!()
    }
}

impl<'a> Files<'a> {
    /// `filesCreate`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn create(
        &self,
        chunk_size: i64,
        chunk_count: i64,
        final_size: i64,
        container: Option<&str>,
        container_proof: Option<&[u8]>,
    ) -> Result<FileUpload> {
        let proof = container_proof.map(|p| Bytes(p.to_vec()));
        self.client
            .call(
                method::FILES_CREATE,
                params! {"chunk_size" => chunk_size, "chunk_count" => chunk_count, "final_size" => final_size, "container" => container, "container_proof" => proof},
            )
            .await
    }

    /// `filesRehost`: hosts a moved account's file again under its existing uuid.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn rehost_create(
        &self,
        file_uuid: &Uuid,
        chunk_size: i64,
        chunk_count: i64,
        final_size: i64,
    ) -> Result<FileUpload> {
        self.client
            .call(
                method::FILES_REHOST,
                params! {"file_uuid" => file_uuid, "chunk_size" => chunk_size, "chunk_count" => chunk_count, "final_size" => final_size},
            )
            .await
    }

    /// `filesGetUpload`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn get_upload(&self, file_uuid: &Uuid) -> Result<FileUpload> {
        self.client
            .call(method::FILES_GET_UPLOAD, params! {"file_uuid" => file_uuid})
            .await
    }

    /// `filesComplete`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn complete(&self, file_uuid: &Uuid) -> Result<FileInfo> {
        self.client
            .call(method::FILES_COMPLETE, params! {"file_uuid" => file_uuid})
            .await
    }

    /// `filesGetInfo`: a file this session may read, described without opening it; a file of a public space's container
    /// comes with the items that reference it.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn get_info(&self, file_uuid: &Uuid) -> Result<FileInfo> {
        self.client
            .call(method::FILES_GET_INFO, params! {"file_uuid" => file_uuid})
            .await
    }

    /// `filesOpen`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn open(
        &self,
        file_uuid: &Uuid,
        container_proof: Option<&[u8]>,
    ) -> Result<FileDownload> {
        let proof = container_proof.map(|p| Bytes(p.to_vec()));
        self.client
            .call(
                method::FILES_OPEN,
                params! {"file_uuid" => file_uuid, "container_proof" => proof},
            )
            .await
    }

    /// Opens a file, with a new proof of its container where it needs one.
    async fn open_with(
        &self,
        file_uuid: &Uuid,
        prover: Option<&ContainerProver>,
    ) -> Result<FileDownload> {
        let proof = match prover {
            Some(prover) => Some(prover().await?),
            None => None,
        };
        self.open(file_uuid, proof.as_deref()).await
    }

    /// `filesDelete`: returns the files deleted.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn delete(&self, file_uuids: &[Uuid]) -> Result<Vec<Uuid>> {
        self.client
            .call(method::FILES_DELETE, params! {"file_uuids" => file_uuids})
            .await
    }

    /// `filesList`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn list(
        &self,
        container: Option<&str>,
        page: i64,
        limit: Option<i64>,
    ) -> Result<Page<FileInfo>> {
        self.client
            .call(
                method::FILES_LIST,
                params! {"page" => page, "limit" => limit, "container" => container},
            )
            .await
    }

    /// `filesGrant`, after which this account's devices no longer refuse the grantees the file.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn grant(&self, file_uuid: &Uuid, grantees: &[PeerAddress]) -> Result<bool> {
        self.refuse(file_uuid, grantees, false).await?;
        self.client
            .call_bool(
                method::FILES_GRANT,
                params! {"file_uuid" => file_uuid, "grantees" => grantees},
            )
            .await
    }

    /// `filesRevoke`. The refusal is noted first, so no keeper grants the file again meanwhile.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn revoke(&self, file_uuid: &Uuid, grantees: &[PeerAddress]) -> Result<bool> {
        self.refuse(file_uuid, grantees, true).await?;
        self.client
            .call_bool(
                method::FILES_REVOKE,
                params! {"file_uuid" => file_uuid, "grantees" => grantees},
            )
            .await
    }

    /// `filesListGrants`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn list_grants(&self, file_uuid: &Uuid) -> Result<Vec<FileGrant>> {
        self.client
            .call(
                method::FILES_LIST_GRANTS,
                params! {"file_uuid" => file_uuid},
            )
            .await
    }
}

/// Runs futures at most `width` at a time, stopping at the first failure.
async fn run_parallel<F: std::future::Future<Output = Result<T>>, T>(
    width: usize,
    parts: impl IntoIterator<Item = F>,
) -> Result<()> {
    use futures_util::stream::{self, StreamExt, TryStreamExt};
    stream::iter(parts)
        .buffer_unordered(width)
        .try_for_each(|_| async { Ok(()) })
        .await
}

/// The digest of a file (its last chunk and the reference's hash), read once on the blocking pool.
async fn digest_file(source: &Path, chunk_size: i64) -> Result<fc::Digest> {
    let source = source.to_owned();
    blocking(move || fc::digest_file(&source, chunk_size)).await
}

/// Checks a local copy is the file a reference names, returning the last chunk to seal.
async fn require_source(reference: &FileReference, source: &Path) -> Result<Vec<u8>> {
    let digest = digest_file(source, reference.chunk_size).await?;
    if reference.hash[..] == digest.hash[..] {
        Ok(digest.last)
    } else {
        Err(Error::invalid(
            "the source is not the file its reference names",
        ))
    }
}

/// Runs CPU-heavy or blocking work (sealing, opening or writing a chunk) on the blocking pool, so it never stalls the
/// async workers.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| Error::invalid(format!("a chunk task failed: {e}")))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::FileStatus;

    #[test]
    fn references_of_impossible_files_are_refused() {
        let chunk_size = fc::CHUNK_SIZES[0];
        let shape = |size: i64, chunk_size: i64| {
            let reference = FileReference {
                location: "alice@coffee.com".into(),
                file_uuid: Uuid::nil(),
                key: Bytes(vec![1; 32]),
                name: "file".into(),
                content_type: "text/plain".into(),
                size,
                chunk_size,
                hash: Bytes(vec![2; 32]),
            };
            let file = FileInfo {
                file_uuid: Uuid::nil(),
                owner: PeerAddress::parse("alice@coffee.com").unwrap(),
                container: None,
                chunk_size,
                chunk_count: 1,
                final_size: fc::final_chunk_sealed_size(10, fc::CHUNK_SIZES[0]),
                sealed_size: 0,
                status: FileStatus::Complete,
                created: 0,
                completed: 0,
                items: None,
            };
            require_shape(&reference, &file)
        };
        assert_eq!(shape(10, chunk_size).unwrap(), 1);
        for (size, chunk_size) in [
            (10, 0),
            (10, -1),
            (10, 1000),
            (-1, chunk_size),
            (i64::MAX, chunk_size),
        ] {
            assert!(shape(size, chunk_size).is_err(), "{size} in {chunk_size}");
        }
    }

    #[test]
    fn folder_tree_refuses_cycles_and_depth() {
        let folder = |n: u128, parent: Option<u128>| Folder {
            folder_uuid: Uuid::from_u128(n),
            name: format!("f{n}"),
            parent_uuid: parent.map(Uuid::from_u128),
            created: 1,
            modified: 1,
        };
        let tree = FolderTree::new([
            folder(1, None),
            folder(2, Some(1)),
            folder(3, Some(2)),
            folder(4, Some(5)),
            folder(5, Some(4)),
        ]);
        assert_eq!(tree.path(Some(Uuid::from_u128(3))), "f1/f2/f3");
        assert!(!tree.can_move(Uuid::from_u128(1), Some(Uuid::from_u128(3))));
        assert!(tree.can_move(Uuid::from_u128(3), None));
        assert_eq!(tree.descendants(Uuid::from_u128(1)).len(), 2);
        // a cycle does not hang and its folders stay reachable
        let _ = tree.path(Some(Uuid::from_u128(4)));
    }
}
