//! Downloading files and answering requests for them.

use super::{
    ContainerProver, DataTransferClient, Files, MAX_IN_MEMORY, Ticket, blocking, require_shape,
    run_parallel,
};
use crate::SocialboxClient;
use crate::client::inbox::MailDraft;
use crate::crypto::files as fc;
use crate::error::{Error, Result, StandardError};
use crate::locks::Lock;
use crate::objects::{Address, FileEntry, FileReference, InboxMessageType};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use uuid::Uuid;

impl<'a> Files<'a> {
    /// Downloads a file (from whichever server holds it) to a path, atomically.
    ///
    /// # Errors
    ///
    /// Fails when no server holds the file, a chunk does not open or check, or the target cannot be written.
    pub async fn download(&self, reference: &FileReference, target: &Path) -> Result<()> {
        let host = self.current_host(reference).await?;
        let result = self
            .client
            .for_domain(&host)
            .await?
            .files()
            .download_here(reference, target, None)
            .await;
        if let Err(e) = &result
            && e.is(StandardError::NotFound)
            && host != reference.host()
        {
            // the owner moved and the new home does not hold it yet: ask a keeper to host it again
            let _ = self.request(reference).await;
        }
        result
    }

    /// The domain that hosts a file now: the domain of the current address of the account its location names. Spaces
    /// are hosted at their origin.
    ///
    /// # Errors
    ///
    /// Fails when the owner's current address cannot be resolved.
    pub async fn current_host(&self, reference: &FileReference) -> Result<String> {
        Ok(match reference.address() {
            Some(Address::Peer(owner)) => self
                .client
                .contacts()
                .current_address(&owner)
                .await?
                .domain()
                .to_owned(),
            _ => reference.host().to_owned(),
        })
    }

    /// Asks a file's owner (at their current address) to host it again, with a `files.request` message.
    ///
    /// # Errors
    ///
    /// Fails as [`Inbox::send`](crate::client::Inbox::send) does.
    pub async fn request(&self, reference: &FileReference) -> Result<()> {
        let Some(Address::Peer(owner)) = reference.address() else {
            return Ok(());
        };
        let owner = self.client.contacts().current_address(&owner).await?;
        let content = crate::client::inbox::to_map(&std::collections::BTreeMap::from([(
            "file_uuid",
            reference.file_uuid.to_string(),
        )]))?;
        self.client
            .inbox()
            .send(&MailDraft::of(
                InboxMessageType::FileRequest,
                vec![owner],
                content,
            ))
            .await?;
        Ok(())
    }

    /// Downloads a file held by this client's server, with proofs of its container.
    ///
    /// # Errors
    ///
    /// Fails when a proof is refused, a chunk does not open or check, or the target cannot be written.
    pub async fn download_here(
        &self,
        reference: &FileReference,
        target: &Path,
        prover: Option<&ContainerProver>,
    ) -> Result<()> {
        let file_name = target
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let temporary: PathBuf =
            target.with_file_name(format!("{file_name}.part-{}", crate::crypto::uuid_v7()));
        let result = async {
            let file = std::sync::Arc::new(
                tokio::fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open(&temporary)
                    .await?
                    .into_std()
                    .await,
            );
            self.fetch_all(reference, prover, |index, plaintext| {
                // each chunk writes at its own offset, so parallel chunks never wait on a shared cursor
                let (file, offset) = (file.clone(), (index * reference.chunk_size) as u64);
                blocking(move || Ok(write_at(&file, &plaintext, offset)?))
            })
            .await?;
            let file = std::sync::Arc::try_unwrap(file)
                .map_err(|_| Error::invalid("a chunk write outlived its download"))?;
            blocking(move || Ok(file.sync_all()?)).await
        }
        .await;
        if let Err(e) = result {
            let _ = tokio::fs::remove_file(&temporary).await;
            return Err(e);
        }
        tokio::fs::rename(&temporary, target).await?;
        Ok(())
    }

    /// Downloads a file of at most 64 MiB into memory.
    ///
    /// # Errors
    ///
    /// Fails when the file is larger than 64 MiB, or as [`Self::download`] does.
    pub async fn download_bytes(&self, reference: &FileReference) -> Result<Vec<u8>> {
        let host = self
            .client
            .for_domain(&self.current_host(reference).await?)
            .await?;
        host.files().download_bytes_here(reference, None).await
    }

    /// Downloads a file of at most 64 MiB held by this client's server, with proofs of its container.
    ///
    /// # Errors
    ///
    /// Fails when the file is larger than 64 MiB, or as [`Self::download_here`] does.
    pub async fn download_bytes_here(
        &self,
        reference: &FileReference,
        prover: Option<&ContainerProver>,
    ) -> Result<Vec<u8>> {
        if !(0..=MAX_IN_MEMORY).contains(&reference.size) {
            return Err(Error::invalid(
                "files larger than 64 MiB are downloaded to a path",
            ));
        }
        let buffer = Mutex::new(vec![0u8; reference.size as usize]);
        self.fetch_all(reference, prover, |index, plaintext| {
            let start = (index * reference.chunk_size) as usize;
            buffer.locked()[start..start + plaintext.len()].copy_from_slice(&plaintext);
            std::future::ready(Ok(()))
        })
        .await?;
        Ok(buffer
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner))
    }

    /// Copies a file into the drive (downloading and uploading it again under a new key).
    ///
    /// # Errors
    ///
    /// Fails as [`Self::download`] and [`Self::upload`] do.
    pub async fn save_copy(
        &self,
        reference: &FileReference,
        folder_uuid: Option<Uuid>,
    ) -> Result<FileEntry> {
        self.save_copy_from(None, reference, folder_uuid).await
    }

    /// [`Self::save_copy`] from a private space's origin, or from whichever server holds the file.
    pub(crate) async fn save_copy_from(
        &self,
        origin: Option<(SocialboxClient, ContainerProver)>,
        reference: &FileReference,
        folder_uuid: Option<Uuid>,
    ) -> Result<FileEntry> {
        let directory =
            std::env::temp_dir().join(format!("socialbox-copy-{}", crate::crypto::uuid_v7()));
        tokio::fs::create_dir_all(&directory).await?;
        let copy = directory.join("file");
        let result = async {
            match &origin {
                Some((origin, prover)) => {
                    let files = origin.files();
                    files.download_here(reference, &copy, Some(prover)).await?;
                }
                None => self.download(reference, &copy).await?,
            }
            self.upload(&copy, &reference.name, &reference.content_type, folder_uuid)
                .await
        }
        .await;
        let _ = tokio::fs::remove_dir_all(&directory).await;
        result
    }

    /// Fetches every chunk, verified, and hands each to `write` with its index: the last chunk first, whose index
    /// checks every other chunk as it arrives, then the others in parallel. The tail goes at the last index.
    async fn fetch_all<F: Future<Output = Result<()>>>(
        &self,
        reference: &FileReference,
        prover: Option<&ContainerProver>,
        write: impl Fn(i64, Vec<u8>) -> F,
    ) -> Result<()> {
        let download = self.open_with(&reference.file_uuid, prover).await?;
        let count = require_shape(reference, &download.file)?;
        let data = self.data()?;
        let file_uuid = reference.file_uuid;
        let ticket = Ticket {
            current: tokio::sync::Mutex::new(download.transfer.clone()),
            renew: Box::new(move || {
                Box::pin(async move { Ok(self.open_with(&file_uuid, prover).await?.transfer) })
            }),
        };
        let final_size = download.file.final_size;
        let tracked = self.track(reference, false, 0);
        let tracked = &tracked;
        let last = fetch_chunk(&data, &ticket, reference, final_size, count - 1, None).await?;
        let tail = fc::tail(&last, reference.size, reference.chunk_size).to_vec();
        tracked.advance(tail.len() as i64);
        write(count - 1, tail).await?;
        let (write, last) = (&write, &last);
        let parts = (0..count - 1).map(|index| {
            let (data, ticket) = (&data, &ticket);
            async move {
                let plaintext =
                    fetch_chunk(data, ticket, reference, final_size, index, Some(last)).await?;
                let length = plaintext.len() as i64;
                write(index, plaintext).await?;
                tracked.advance(length);
                Ok(())
            }
        });
        run_parallel(data.width(), parts).await
    }
}

/// Fetches and opens one chunk. The last one (`last` is `None`) is checked against the reference's hash, any other
/// against the index of the opened `last` chunk.
pub(super) async fn fetch_chunk(
    data: &DataTransferClient,
    ticket: &Ticket<'_>,
    reference: &FileReference,
    final_size: i64,
    index: i64,
    last: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let count = fc::chunk_count(reference.size, reference.chunk_size);
    let expected = fc::sealed_chunk_size(index, count, reference.chunk_size, final_size);
    // what is kept is checked as a fetched chunk is, so a damaged one is simply fetched
    if let Some(store) = data.store.clone() {
        let file_uuid = reference.file_uuid;
        let kept = blocking(move || Ok(store.get(file_uuid, index))).await?;
        if let Some(sealed) = kept {
            match open_sealed(reference, index, last, sealed).await {
                Ok((plaintext, _)) => return Ok(plaintext),
                Err(_) => data.store.iter().for_each(|s| s.forget(file_uuid, index)),
            }
        }
    }
    let sealed = ticket
        .with_retries(|t| async move { data.get(&t, index, expected).await })
        .await?;
    if sealed.len() as i64 != expected {
        return Err(Error::crypto(
            "a chunk does not have the size its position requires",
        ));
    }
    let (plaintext, sealed) = open_sealed(reference, index, last, sealed).await?;
    if let Some(store) = data.store.clone() {
        let file_uuid = reference.file_uuid;
        blocking(move || {
            store.put(file_uuid, index, &sealed);
            Ok(())
        })
        .await?;
    }
    Ok(plaintext)
}

/// Opens and checks a chunk, giving the sealed bytes back.
async fn open_sealed(
    reference: &FileReference,
    index: i64,
    last: Option<&[u8]>,
    sealed: Vec<u8>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let (key, file_uuid, size, chunk_size) = (
        reference.key.0.clone(),
        reference.file_uuid,
        reference.size,
        reference.chunk_size,
    );
    match last {
        None => {
            let hash = reference.hash.0.clone();
            blocking(move || {
                fc::open_last(&key, &file_uuid, size, chunk_size, &hash, &sealed)
                    .map(|plaintext| (plaintext, sealed))
            })
            .await
        }
        Some(last) => {
            let last = last.to_vec();
            blocking(move || {
                let plaintext =
                    fc::open_chunk(&key, &file_uuid, index, false, chunk_size, &sealed)?;
                fc::require_chunk(&last, size, chunk_size, index, &plaintext)?;
                Ok((plaintext, sealed))
            })
            .await
        }
    }
}

/// Writes all of `data` at `offset` without moving the file's cursor.
pub(super) fn write_at(file: &std::fs::File, data: &[u8], offset: u64) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::FileExt::write_all_at(file, data, offset)
    }
    #[cfg(windows)]
    {
        let mut done = 0;
        while done < data.len() {
            done += std::os::windows::fs::FileExt::seek_write(
                file,
                &data[done..],
                offset + done as u64,
            )?;
        }
        Ok(())
    }
}
