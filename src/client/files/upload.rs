//! Uploading files, resuming uploads and rehosting files on the own server.

use super::{Files, Ticket, blocking, digest_file, require_source, run_parallel};
use crate::crypto::{HASH_LENGTH, files as fc};
use crate::encoding::Bytes;
use crate::error::{Error, Result};
use crate::objects::{FileEntry, FileReference, FileUpload, MediaInfo, MediaType};
use crate::protocol::now_ms;
use std::path::Path;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use uuid::Uuid;

impl<'a> Files<'a> {
    /// Uploads a file into the drive.
    ///
    /// # Errors
    ///
    /// Fails when the source cannot be read, the drive entry cannot be written, or a call or chunk upload fails.
    pub async fn upload(
        &self,
        source: &Path,
        name: &str,
        content_type: &str,
        folder_uuid: Option<Uuid>,
    ) -> Result<FileEntry> {
        let size = tokio::fs::metadata(source).await?.len() as i64;
        let chunk = fc::choose_chunk_size(size, fc::media_type(content_type))?;
        // indexed first, so a source that cannot be read leaves no upload behind
        let digest = digest_file(source, chunk).await?;
        let upload = self
            .create(
                chunk,
                fc::chunk_count(size, chunk),
                fc::final_chunk_sealed_size(size, chunk),
                None,
                None,
            )
            .await?;
        let reference = self.reference(
            &upload,
            self.client.require_address()?.to_string(),
            name,
            content_type,
            size,
            chunk,
            digest.hash,
        );
        let mut entry = FileEntry::of(reference.clone(), folder_uuid, now_ms());
        // a picture carries its size and placeholder wherever it is shared from the drive
        if content_type.starts_with("image/") && size <= 64 << 20 {
            entry.media = MediaInfo::describe(&tokio::fs::read(source).await?, content_type);
        }
        // the entry comes first so an interrupted upload can be resumed
        self.put_entry(&entry).await?;
        self.transfer_chunks(&reference, Source::Path(source), digest.last, upload)
            .await?;
        self.complete(&reference.file_uuid).await?;
        Ok(entry)
    }

    /// Uploads bytes into the drive.
    ///
    /// # Errors
    ///
    /// Fails when a call or chunk upload fails.
    pub async fn upload_bytes(
        &self,
        data: &[u8],
        name: &str,
        content_type: &str,
        folder_uuid: Option<Uuid>,
    ) -> Result<FileEntry> {
        let size = data.len() as i64;
        let chunk = fc::choose_chunk_size(size, fc::media_type(content_type))?;
        let digest = fc::digest(data, chunk)?;
        let upload = self
            .create(
                chunk,
                fc::chunk_count(size, chunk),
                fc::final_chunk_sealed_size(size, chunk),
                None,
                None,
            )
            .await?;
        let reference = self.reference(
            &upload,
            self.client.require_address()?.to_string(),
            name,
            content_type,
            size,
            chunk,
            digest.hash,
        );
        let entry = FileEntry {
            media: MediaInfo::describe(data, content_type),
            ..FileEntry::of(reference.clone(), folder_uuid, now_ms())
        };
        self.put_entry(&entry).await?;
        self.transfer_chunks(&reference, Source::Bytes(data), digest.last, upload)
            .await?;
        self.complete(&reference.file_uuid).await?;
        Ok(entry)
    }

    /// Uploads bytes into a container (a board or chat), outside the drive.
    ///
    /// # Errors
    ///
    /// Fails when the proof is refused, or a call or chunk upload fails.
    pub async fn upload_to_container(
        &self,
        data: &[u8],
        name: &str,
        content_type: &str,
        container: &str,
        proof: Option<&[u8]>,
    ) -> Result<FileReference> {
        self.upload_to_container_as(
            data,
            name,
            content_type,
            fc::media_type(content_type),
            container,
            proof,
        )
        .await
    }

    /// Uploads bytes into a container as [`Self::upload_to_container`] does, with chunks sized for `media` rather than
    /// for what the content type says: a voice note (`audio/ogg` like any audio) gets the smallest chunks, so it
    /// starts playing after the first.
    ///
    /// # Errors
    ///
    /// Fails when the proof is refused, or a call or chunk upload fails.
    pub async fn upload_to_container_as(
        &self,
        data: &[u8],
        name: &str,
        content_type: &str,
        media: Option<MediaType>,
        container: &str,
        proof: Option<&[u8]>,
    ) -> Result<FileReference> {
        let size = data.len() as i64;
        let chunk = fc::choose_chunk_size(size, media)?;
        let digest = fc::digest(data, chunk)?;
        let shape = (size, chunk, digest);
        self.upload_into(
            Source::Bytes(data),
            shape,
            name,
            content_type,
            container,
            proof,
        )
        .await
    }

    /// Uploads a file from a path into a container, as [`Self::upload_to_container_as`] does with bytes.
    ///
    /// # Errors
    ///
    /// Fails when the source cannot be read, the proof is refused, or a call or chunk upload fails.
    pub async fn upload_file_to_container(
        &self,
        source: &Path,
        name: &str,
        content_type: &str,
        media: Option<MediaType>,
        container: &str,
        proof: Option<&[u8]>,
    ) -> Result<FileReference> {
        let size = tokio::fs::metadata(source).await?.len() as i64;
        let chunk = fc::choose_chunk_size(size, media)?;
        let shape = (size, chunk, digest_file(source, chunk).await?);
        self.upload_into(
            Source::Path(source),
            shape,
            name,
            content_type,
            container,
            proof,
        )
        .await
    }

    /// Uploads a source of a size, chunk size and digest into a container.
    async fn upload_into(
        &self,
        source: Source<'_>,
        (size, chunk, digest): (i64, i64, fc::Digest),
        name: &str,
        content_type: &str,
        container: &str,
        proof: Option<&[u8]>,
    ) -> Result<FileReference> {
        let upload = self
            .create(
                chunk,
                fc::chunk_count(size, chunk),
                fc::final_chunk_sealed_size(size, chunk),
                Some(container),
                proof,
            )
            .await?;
        // a space's container locates its files; a direct chat's (a bare UUID) holds files its uploader owns
        let location = if container.find('@').is_some_and(|at| at > 0) {
            container.to_owned()
        } else {
            self.client.require_address()?.to_string()
        };
        let reference = self.reference(
            &upload,
            location,
            name,
            content_type,
            size,
            chunk,
            digest.hash,
        );
        self.transfer_chunks(&reference, source, digest.last, upload)
            .await?;
        self.complete(&reference.file_uuid).await?;
        Ok(reference)
    }

    /// Resumes an interrupted upload of a drive entry.
    ///
    /// # Errors
    ///
    /// Fails when the source no longer matches the entry, or a call or chunk upload fails.
    pub async fn resume(&self, entry: &FileEntry, source: &Path) -> Result<()> {
        let last = require_source(&entry.reference, source).await?;
        let upload = self.get_upload(&entry.reference.file_uuid).await?;
        self.transfer_chunks(&entry.reference, Source::Path(source), last, upload)
            .await?;
        self.complete(&entry.reference.file_uuid).await.map(|_| ())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "every part of a reference is its own value"
    )]
    fn reference(
        &self,
        upload: &FileUpload,
        location: String,
        name: &str,
        content_type: &str,
        size: i64,
        chunk_size: i64,
        hash: [u8; HASH_LENGTH],
    ) -> FileReference {
        FileReference {
            location,
            file_uuid: upload.file.file_uuid,
            key: Bytes(fc::generate_key().to_vec()),
            name: name.into(),
            content_type: content_type.into(),
            size,
            chunk_size,
            hash: hash.to_vec().into(),
        }
    }

    async fn transfer_chunks(
        &self,
        reference: &FileReference,
        source: Source<'_>,
        last_chunk: Vec<u8>,
        upload: FileUpload,
    ) -> Result<()> {
        let data = self.data()?;
        let file_uuid = reference.file_uuid;
        let count = fc::chunk_count(reference.size, reference.chunk_size);
        // a resumed upload starts with the chunks the server already has
        let already = (count - upload.missing_count).max(0) * reference.chunk_size;
        let tracked = self.track(reference, true, already);
        let tracked = &tracked;
        let ticket = Ticket {
            current: tokio::sync::Mutex::new(upload.transfer),
            renew: Box::new(move || {
                Box::pin(async move { Ok(self.get_upload(&file_uuid).await?.transfer) })
            }),
        };
        let mut missing = upload.missing;
        while !missing.is_empty() {
            if missing.iter().any(|i| !(0..count).contains(i)) {
                return Err(Error::invalid(
                    "the server asks for chunks the file does not have",
                ));
            }
            let (source, ticket, data, last_chunk) = (&source, &ticket, &data, &last_chunk);
            // by value: a `|&index|` closure makes the future not Send (rust-lang/rust#110338)
            let parts = missing.iter().copied().map(|index| async move {
                let last = index == count - 1;
                let length = if last {
                    reference.size % reference.chunk_size
                } else {
                    reference.chunk_size
                };
                // the last chunk holds the tail and the index of every other chunk
                let plaintext = if last {
                    last_chunk.clone()
                } else {
                    source
                        .read(index * reference.chunk_size, length as usize)
                        .await?
                };
                let (key, chunk_size) = (reference.key.0.clone(), reference.chunk_size);
                let sealed = blocking(move || {
                    fc::seal_chunk(&key, &file_uuid, index, last, chunk_size, &plaintext)
                })
                .await?;
                ticket
                    .with_retries(|t| {
                        let sealed = sealed.clone();
                        async move { data.put(&t, index, sealed).await }
                    })
                    .await?;
                tracked.advance(length);
                Ok(())
            });
            run_parallel(data.width(), parts).await?;
            let refreshed = self.get_upload(&file_uuid).await?;
            *ticket.current.lock().await = refreshed.transfer;
            missing = refreshed.missing;
        }
        Ok(())
    }

    /// Hosts a file again under its uuid and key, sealing the chunks from a local copy.
    ///
    /// # Errors
    ///
    /// Fails when the local copy does not match the file, or a call or chunk upload fails.
    pub async fn rehost(&self, reference: &FileReference, source: &Path) -> Result<()> {
        let last = require_source(reference, source).await?;
        let chunk = reference.chunk_size;
        let upload = self
            .rehost_create(
                &reference.file_uuid,
                chunk,
                fc::chunk_count(reference.size, chunk),
                fc::final_chunk_sealed_size(reference.size, chunk),
            )
            .await?;
        self.transfer_chunks(reference, Source::Path(source), last, upload)
            .await?;
        self.complete(&reference.file_uuid).await.map(|_| ())
    }
}

pub(super) enum Source<'a> {
    Path(&'a Path),
    Bytes(&'a [u8]),
}

impl Source<'_> {
    async fn read(&self, offset: i64, length: usize) -> Result<Vec<u8>> {
        match self {
            Source::Bytes(b) => Ok(b[offset as usize..offset as usize + length].to_vec()),
            Source::Path(p) => {
                let mut file = tokio::fs::File::open(p).await?;
                file.seek(std::io::SeekFrom::Start(offset as u64)).await?;
                let mut buffer = vec![0u8; length];
                file.read_exact(&mut buffer).await?;
                Ok(buffer)
            }
        }
    }
}
