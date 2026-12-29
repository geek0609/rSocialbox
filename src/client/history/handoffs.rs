//! Handing kept mail from one of the account's devices to another.

use super::{LocalHistory, MAIL};
use crate::encoding::{Encoding, Value, decode, encode, from_value, map_get, to_value};
use crate::error::{Error, Result};
use crate::files::ARCHIVE_EXTENSION;
use crate::files::archive::{ArchiveOptions, ArchiveRecord, ArchiveSet, BlobSource};
use crate::objects::{FileEntry, FileReference};
use crate::protocol::now_ms;
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub(crate) const HANDOFF_LIFETIME: i64 = 7 * 24 * 3600 * 1000;

/// The sync collection of history handoffs between an account's devices.
pub const HANDOFF: &str = "inbox.handoff";

impl LocalHistory {
    fn session_id(&self) -> Result<String> {
        Ok(self
            .inner
            .client
            .identity_key()
            .ok_or_else(|| Error::invalid("not signed in"))?
            .public_key()
            .to_string())
    }

    /// Asks the account's other devices for kept mail.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written.
    pub async fn request_mail(&self, delivery_uuids: &[Uuid]) -> Result<()> {
        let request = crate::encoding::map([
            ("session", self.session_id()?.into()),
            ("archive", MAIL.into()),
            (
                "keys",
                Value::Array(
                    delivery_uuids
                        .iter()
                        .map(|u| u.to_string().into())
                        .collect(),
                ),
            ),
            ("created", Value::from(now_ms())),
        ]);
        self.inner
            .client
            .sync()
            .put(
                HANDOFF,
                &crate::crypto::uuid_v7().to_string(),
                encode(Encoding::Msgpack, &request)?,
            )
            .await
    }

    /// Answers other devices' requests with what this one kept; returns how many were answered.
    ///
    /// # Limitations
    ///
    /// Blobs are copied through memory, which suits mail attachments but not very large handoffs.
    ///
    /// # Errors
    ///
    /// Fails when the local history cannot be read. Answering fails as the sync store does.
    pub async fn answer_handoffs(&self) -> Result<usize> {
        let me = self.session_id()?;
        let mut answered = 0;
        for (name, value) in self.inner.client.sync().get_all(HANDOFF).await? {
            let Ok(Value::Map(mut request)) = decode(Encoding::Msgpack, &value) else {
                continue;
            };
            let get = |r: &[(Value, Value)], k: &str| {
                r.iter()
                    .find(|(key, _)| key.as_str() == Some(k))
                    .map(|(_, v)| v.clone())
            };
            if get(&request, "created")
                .and_then(|c| c.as_i64())
                .is_some_and(|c| now_ms() - c > HANDOFF_LIFETIME)
            {
                let files = self.inner.client.files();
                files.drop_handoff(HANDOFF, &name, &value).await?;
                continue;
            }
            if get(&request, "file").is_some_and(|f| !f.is_nil())
                || get(&request, "session")
                    .and_then(|s| s.as_str().map(str::to_owned))
                    .as_deref()
                    == Some(&me)
            {
                continue;
            }
            let archive = get(&request, "archive")
                .map(|a| a.as_str().map_or_else(|| a.to_string(), str::to_owned))
                .unwrap_or_default();
            let Some(Value::Array(keys)) = get(&request, "keys") else {
                continue;
            };
            if !self.exists(&archive) {
                continue;
            }
            let Some(entry) = self.upload_kept(&archive, &keys).await? else {
                continue;
            };
            request.retain(|(k, _)| k.as_str() != Some("file"));
            request.push(("file".into(), to_value(&entry.reference)?));
            let answer = encode(Encoding::Msgpack, &Value::Map(request))?;
            let files = self.inner.client.files();
            let stands = files
                .answer_handoff(HANDOFF, &name, answer, &entry, |current| {
                    decode(Encoding::Msgpack, current).map_or(true, |standing| {
                        map_get(&standing, "file").is_some_and(|f| !f.is_nil())
                    })
                })
                .await?;
            answered += usize::from(stands);
        }
        Ok(answered)
    }

    /// Uploads the records of an archive this device kept under the keys, `None` when it kept none of them.
    async fn upload_kept(&self, archive: &str, keys: &[Value]) -> Result<Option<FileEntry>> {
        let temporary = temporary_dir()?;
        let result = match self.copy_kept(archive, keys, &temporary) {
            Ok(true) => self
                .inner
                .client
                .files()
                .upload(
                    &ArchiveSet::part_path(&temporary, "handoff", 1),
                    &format!("history-handoff{ARCHIVE_EXTENSION}"),
                    "application/octet-stream",
                    None,
                )
                .await
                .map(Some),
            Ok(false) => Ok(None),
            Err(e) => Err(e),
        };
        let _ = std::fs::remove_dir_all(&temporary);
        result
    }

    /// Copies the kept records into an archive of their own; returns whether there were any.
    fn copy_kept(&self, archive: &str, keys: &[Value], directory: &Path) -> Result<bool> {
        let lock = self.lock_key()?;
        self.with_archive(archive, |source| {
            let mut handoff = ArchiveSet::open(
                directory,
                "handoff",
                ArchiveOptions::of(archive, vec![lock]),
                self.chooser(),
            )?;
            let mut found = false;
            for key in keys {
                let key = key.as_str().map_or_else(|| key.to_string(), str::to_owned);
                let Some(kept) = source.get(&key)?.filter(|r| !r.deleted) else {
                    continue;
                };
                let blobs = kept
                    .blobs
                    .iter()
                    .map(|b| {
                        Ok(BlobSource::of_bytes(
                            &b.name,
                            b.content_type.as_deref(),
                            source.read_blob(b)?,
                        ))
                    })
                    .collect::<Result<_>>()?;
                handoff.append(
                    ArchiveRecord::new(
                        &kept.key,
                        &kept.kind,
                        kept.time,
                        false,
                        kept.object.clone(),
                    )?,
                    blobs,
                )?;
                found = true;
            }
            handoff.close()?;
            Ok(found)
        })
    }

    /// Takes in what other devices answered to this one's requests; returns how many records were taken.
    ///
    /// # Errors
    ///
    /// Fails when the local history cannot be read or written.
    pub async fn complete_handoffs(&self) -> Result<usize> {
        let me = self.session_id()?;
        let mut taken = 0;
        for (name, value) in self.inner.client.sync().get_all(HANDOFF).await? {
            let Ok(request) = decode(Encoding::Msgpack, &value) else {
                continue;
            };
            if map_get(&request, "session").and_then(Value::as_str) != Some(me.as_str()) {
                continue;
            }
            let Some(file) = map_get(&request, "file").filter(|f| !f.is_nil()) else {
                continue;
            };
            let reference: FileReference = from_value(file.clone())?;
            let archive = map_get(&request, "archive")
                .map(|a| a.as_str().map_or_else(|| a.to_string(), str::to_owned))
                .unwrap_or_default();
            let asked: std::collections::HashSet<String> = match map_get(&request, "keys") {
                Some(Value::Array(keys)) => keys
                    .iter()
                    .map(|k| k.as_str().map_or_else(|| k.to_string(), str::to_owned))
                    .collect(),
                _ => Default::default(),
            };
            let temporary = temporary_dir()?;
            let result = async {
                self.inner
                    .client
                    .files()
                    .download(&reference, &ArchiveSet::part_path(&temporary, "handoff", 1))
                    .await?;
                let handoff = ArchiveSet::read(&temporary, "handoff", self.chooser())?;
                let mut count = 0;
                for kept in handoff.latest()? {
                    // Only what this device asked for and still lacks, so a handoff never replaces what it kept
                    if !asked.contains(&kept.key)
                        || self.with_archive(&archive, |a| a.get(&kept.key))?.is_some()
                    {
                        continue;
                    }
                    let blobs = kept
                        .blobs
                        .iter()
                        .map(|b| {
                            Ok(BlobSource::of_bytes(
                                &b.name,
                                b.content_type.as_deref(),
                                handoff.read_blob(b)?,
                            ))
                        })
                        .collect::<Result<_>>()?;
                    self.append(
                        &archive,
                        ArchiveRecord::new(
                            &kept.key,
                            &kept.kind,
                            kept.time,
                            false,
                            kept.object.clone(),
                        )?,
                        blobs,
                    )?;
                    count += 1;
                }
                Ok::<_, Error>(count)
            }
            .await;
            let _ = std::fs::remove_dir_all(&temporary);
            taken += result?;
            self.flush()?;
            let files = self.inner.client.files();
            let entry = files
                .get_entry(reference.host(), &reference.file_uuid)
                .await?;
            files.delete(&[reference.file_uuid]).await?;
            if let Some(entry) = entry {
                files.delete_entry(&entry).await?;
            }
            self.inner.client.sync().delete(HANDOFF, &name).await?;
        }
        Ok(taken)
    }
}

fn temporary_dir() -> Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!(
        "socialbox-handoff-{}",
        hex::encode(crate::crypto::random_bytes(8))
    ));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}
