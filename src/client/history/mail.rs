//! Mail kept after its server lets it go.

use super::{ARRIVALS_MARK, LocalHistory, MAIL, MAIL_MARK};
use crate::client::inbox::arrival_day;
use crate::error::{Error, Result, VerificationReason};
use crate::files::archive::{ArchiveRecord, BlobSource};
use crate::files::portable::{MailFile, PortableFile};
use crate::locks::Lock;
use crate::protocol::now_ms;
use uuid::Uuid;

impl LocalHistory {
    /// The kept record of a delivered mail (`None` if not kept or forgotten).
    ///
    /// # Errors
    ///
    /// Fails when the local history cannot be read.
    pub fn kept_mail(&self, delivery_uuid: &Uuid) -> Result<Option<ArchiveRecord>> {
        if !self.exists(MAIL) {
            return Ok(None);
        }
        Ok(self
            .with_archive(MAIL, |a| a.get(&delivery_uuid.to_string()))?
            .filter(|r| !r.deleted))
    }

    /// A kept mail.
    ///
    /// # Errors
    ///
    /// Fails when the local history cannot be read.
    pub fn mail(&self, delivery_uuid: &Uuid) -> Result<Option<MailFile>> {
        self.kept_mail(delivery_uuid)?
            .map(|r| mail_of(&r.object))
            .transpose()
    }

    /// Every kept mail.
    ///
    /// # Errors
    ///
    /// Fails when the local history cannot be read.
    pub fn all_mail(&self) -> Result<Vec<MailFile>> {
        if !self.exists(MAIL) {
            return Ok(vec![]);
        }
        self.with_archive(MAIL, |a| a.latest())?
            .iter()
            .map(|r| mail_of(&r.object))
            .collect()
    }

    /// The plaintext of a kept mail's attachment.
    ///
    /// # Errors
    ///
    /// Fails when the local history cannot be read. or the attachment does not open.
    pub fn mail_attachment(
        &self,
        delivery_uuid: &Uuid,
        file_uuid: &Uuid,
    ) -> Result<Option<Vec<u8>>> {
        let Some(record) = self.kept_mail(delivery_uuid)? else {
            return Ok(None);
        };
        let name = file_uuid.to_string();
        match record.blobs.iter().find(|b| b.name == name) {
            Some(blob) => self.with_archive(MAIL, |a| a.read_blob(blob)).map(Some),
            None => Ok(None),
        }
    }

    /// Keeps every mail that arrived since the last call (with attachments if asked), then acknowledges it to the
    /// server; returns how many were kept.
    ///
    /// # Errors
    ///
    /// Fails as [`Inbox::sync`](crate::client::Inbox::sync) does, or when the history cannot be written; nothing is
    /// acknowledged then.
    pub async fn keep_mail(&self, attachments: bool) -> Result<usize> {
        let inbox = self.inner.client.inbox();
        let mark = self
            .inner
            .state
            .locked()
            .marks
            .get(MAIL_MARK)
            .copied()
            .unwrap_or(0);
        inbox.set_archived(mark).await;
        let kept = inbox
            .archive(
                attachments,
                |file| {
                    let stamp = file
                        .stamp
                        .as_ref()
                        .ok_or_else(|| Error::crypto("The mail file has no stamp"))?;
                    let blobs = file
                        .files
                        .iter()
                        .filter_map(|f| {
                            f.data.as_ref().map(|d| {
                                BlobSource::of_bytes(
                                    &f.reference.file_uuid.to_string(),
                                    Some(&f.reference.content_type),
                                    d.0.clone(),
                                )
                            })
                        })
                        .collect();
                    let object = PortableFile::Mail(MailFile {
                        files: vec![],
                        ..file.clone()
                    })
                    .to_bytes(None)?;
                    self.append(
                        MAIL,
                        ArchiveRecord::new(
                            &stamp.delivery_uuid.to_string(),
                            MAIL,
                            file.received,
                            false,
                            object,
                        )?,
                        blobs,
                    )
                    .map(drop)
                },
                || {
                    self.inner.state.locked().dirty = true;
                    self.flush()
                },
            )
            .await?;
        let archived = inbox.archived().await;
        {
            let mut state = self.inner.state.locked();
            state.marks.insert(MAIL_MARK.into(), archived);
            state.dirty = true;
        }
        self.flush()?;
        Ok(kept)
    }

    /// Forgets a kept mail.
    ///
    /// # Errors
    ///
    /// Fails when the local history cannot be read or written.
    pub fn forget_mail(&self, delivery_uuid: &Uuid) -> Result<()> {
        self.forget(MAIL, &delivery_uuid.to_string())
    }

    /// Keeps the arrived mail, and compares it with what the account's other devices received. What the server hid from
    /// this device is asked of them once.
    ///
    /// # Errors
    ///
    /// Fails with [`VerificationReason::InboxWithheld`] when the server hid messages, or as [`Self::keep_mail`] does.
    pub async fn check_arrivals(&self, attachments: bool) -> Result<()> {
        let now = now_ms();
        let since = self.inner.state.locked().mark(ARRIVALS_MARK, now);
        let inbox = self.inner.client.inbox();
        let retention = inbox.get_settings().await?.retention;
        if retention > 0 {
            inbox.expire_arrivals(now - retention - 86_400_000).await?;
        }
        // this device may have missed what came earlier on its first day
        let first = arrival_day(since) + 1;
        let ledger = inbox.list_arrivals().await?;
        self.keep_mail(attachments).await?;
        let hidden = self.missing(MAIL, first, ledger)?;
        if hidden.is_empty() {
            return Ok(());
        }
        let unasked: Vec<Uuid> = self
            .unasked(&hidden)
            .iter()
            .filter_map(|id| Uuid::parse_str(id).ok())
            .collect();
        if !unasked.is_empty() {
            self.request_mail(&unasked).await?;
        }
        Err(Error::verification(
            VerificationReason::InboxWithheld,
            format!(
                "{} message(s) another device of this account kept were hidden from this device by its server",
                hidden.len()
            ),
        ))
    }
}

fn mail_of(bytes: &[u8]) -> Result<MailFile> {
    let malformed = |why: String| Error::crypto(format!("Malformed mail file: {why}"));
    match PortableFile::parse(bytes, None).map_err(|e| malformed(e.to_string()))? {
        PortableFile::Mail(file) if file.check_kept() => Ok(file),
        PortableFile::Mail(_) => Err(malformed("it does not match what its sender signed".into())),
        _ => Err(malformed("it holds something else".into())),
    }
}
