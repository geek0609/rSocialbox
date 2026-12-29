//! Opening, exporting and archiving messages.

use super::{Inbox, MailboxEntry, OpenedMessage, is_kept};
use crate::crypto::hash;
use crate::crypto::inbox as ic;
use crate::encoding::Bytes;
use crate::error::{Error, Result, StandardError};
use crate::files::portable::{EmbeddedFile, MailFile, PortableFile};
use crate::objects::{FileReference, InboxBody};
use crate::protocol::now_ms;

impl Inbox<'_> {
    /// Reads a message, checking it against what its sender signed.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, with `NOT_FOUND` when
    /// the message is gone, or with a verification error when it does not open or does not match what its sender
    /// signed.
    pub async fn open(&self, entry: &MailboxEntry) -> Result<OpenedMessage> {
        let kept = self.kept_file(entry)?;
        if is_kept(entry) {
            let kept = kept.ok_or_else(|| {
                Error::protocol(
                    StandardError::NotFound,
                    "The message is no longer kept on this device",
                )
            })?;
            return self.open_file(entry, &kept).await;
        }
        let (Some(key), Some(stamp), Some(summary)) =
            (&entry.message_key, &entry.stamp, &entry.summary)
        else {
            return Err(Error::crypto("the message did not open"));
        };
        // an alert brings its body along
        let bodies = match &entry.item.body {
            Some(body) => vec![InboxBody {
                item_uuid: entry.item.item_uuid,
                body: body.clone(),
            }],
            None => self.get(&[entry.item.item_uuid]).await?,
        };
        let Some(body) = bodies.first() else {
            return match kept {
                Some(kept) => self.open_file(entry, &kept).await,
                None => Err(Error::protocol(
                    StandardError::NotFound,
                    "the message was deleted",
                )),
            };
        };
        let (encoded, message) = ic::open_body(key, &entry.item.delivery_uuid, &body.body)?;
        if hash(&encoded).as_slice() != stamp.body_sha256.as_slice() {
            return Err(Error::crypto(
                "the message does not match what its sender signed",
            ));
        }
        self.finish(entry, stamp, summary, message).await
    }

    async fn open_file(&self, entry: &MailboxEntry, file: &MailFile) -> Result<OpenedMessage> {
        let stamp = file
            .stamp
            .as_ref()
            .filter(|s| file.check_kept() && s.delivery_uuid == entry.item.delivery_uuid);
        let stamp = stamp.ok_or_else(|| {
            Error::crypto("The kept message does not match what its sender signed")
        })?;
        self.finish(
            entry,
            stamp,
            &file.decode_summary()?,
            file.decode_message()?,
        )
        .await
    }

    fn kept_file(&self, entry: &MailboxEntry) -> Result<Option<MailFile>> {
        match self.client.history() {
            Some(h) => h.mail(&entry.item.delivery_uuid),
            None => Ok(None),
        }
    }

    /// A message as a self-contained mail file holding the exact bytes its sender signed, optionally with the
    /// attachments' plaintext; [`PortableFile::to_bytes`](crate::files::portable::PortableFile::to_bytes) saves it.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::open`] does, or when an attachment cannot be fetched.
    pub async fn to_mail_file(&self, entry: &MailboxEntry, attachments: bool) -> Result<MailFile> {
        let kept = self.kept_file(entry)?;
        if is_kept(entry)
            && let Some(k) = &kept
            && k.check_kept()
            && (!attachments || !k.files.is_empty() || k.decode_message()?.attachments().is_empty())
        {
            return Ok(k.clone());
        }
        let opened = self.open(entry).await?;
        let files = if attachments {
            self.embed(&opened.attachments).await?
        } else {
            vec![]
        };
        let bodies = if is_kept(entry) {
            vec![]
        } else {
            self.get(&[entry.item.item_uuid]).await?
        };
        let Some(body) = bodies.first() else {
            return match kept {
                Some(k) if attachments => Ok(MailFile { files, ..k }),
                Some(k) => Ok(k),
                None => Err(Error::protocol(
                    StandardError::NotFound,
                    "The message was deleted",
                )),
            };
        };
        let (Some(key), Some(stamp), Some(sealed)) =
            (&entry.message_key, &entry.stamp, &entry.item.summary)
        else {
            return Err(Error::crypto("the message did not open"));
        };
        let summary = ic::open_summary(key, &entry.item.delivery_uuid, sealed)?.encoded;
        let (message, _) = ic::open_body(key, &entry.item.delivery_uuid, &body.body)?;
        Ok(MailFile {
            recipient: self.client.require_address()?.clone(),
            origin: entry.item.origin.clone(),
            received: entry.item.received,
            summary: Bytes(summary),
            stamp: Some(stamp.clone()),
            message: Bytes(message),
            verified: entry.verification.is_verified(),
            exported: now_ms(),
            files,
            authors: self
                .client
                .author_proofs(std::slice::from_ref(&stamp.sender))
                .await?,
        })
    }

    async fn embed(&self, references: &[FileReference]) -> Result<Vec<EmbeddedFile>> {
        let mut files = Vec::new();
        for reference in references {
            match self.client.files().download_bytes(reference).await {
                Ok(data) => files.push(EmbeddedFile {
                    reference: reference.clone(),
                    data: Some(Bytes(data)),
                }),
                // a file that is gone does not keep the message from being kept
                Err(e) if e.is(StandardError::NotFound) || e.is(StandardError::PeerNotFound) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(files)
    }

    /// Saves a message as a mail file, sealed under a passphrase or in the clear.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::to_mail_file`] does, or when the passphrase is empty.
    pub async fn export_message(
        &self,
        entry: &MailboxEntry,
        attachments: bool,
        passphrase: Option<&str>,
    ) -> Result<Vec<u8>> {
        PortableFile::Mail(self.to_mail_file(entry, attachments).await?).to_bytes(passphrase)
    }

    /// Reads and checks a saved mail file.
    ///
    /// # Errors
    ///
    /// Fails when the bytes are not a mail file, do not open with the passphrase, or do not verify.
    pub fn import_message(bytes: &[u8], passphrase: Option<&str>) -> Result<MailFile> {
        match PortableFile::read(bytes, passphrase)? {
            PortableFile::Mail(file) => Ok(file),
            _ => Err(Error::invalid("Not a mail file")),
        }
    }

    /// Hands every message that arrived since the last call to a sink (oldest first), then acknowledges them once
    /// `durable` says the sink's copies are safe; returns how many were handed.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::sync`] does, or with the sink's or `durable`'s error; nothing is acknowledged then.
    pub async fn archive(
        &self,
        attachments: bool,
        mut sink: impl FnMut(MailFile) -> Result<()>,
        durable: impl FnOnce() -> Result<()>,
    ) -> Result<usize> {
        let _archiving = self.client.inner.inbox.archiving.lock().await;
        self.sync().await?;
        self.client.require_key_ring().await?;
        let me = self.client.require_address()?;
        let (mut position, cursor) = {
            let mailbox = self.client.inner.inbox.mailbox.lock().await;
            (mailbox.archived, mailbox.cursor)
        };
        let mut kept = Vec::new();
        let mut stopped = false;
        while !stopped && position < cursor {
            let page = self.list(position, None).await?;
            if page.reset {
                if position == 0 {
                    break;
                }
                position = 0;
                continue;
            }
            for item in page.items {
                if item.modseq > cursor {
                    stopped = true;
                    break;
                }
                let modseq = item.modseq;
                if !item.deleted {
                    let held = {
                        let mailbox = self.client.inner.inbox.mailbox.lock().await;
                        let mut entries = mailbox.entries.iter();
                        entries
                            .find(|(u, _)| *u == item.item_uuid)
                            .map(|(_, e)| e.clone())
                    };
                    let entry = match held {
                        Some(entry) => entry,
                        None => self.open_entry(me, item).await,
                    };
                    if entry.message_key.is_some() {
                        let mut file = self.to_mail_file(&entry, attachments).await;
                        if attachments && matches!(file, Err(Error::Cryptography(_))) {
                            // the message is kept without attachments that do not open
                            file = self.to_mail_file(&entry, false).await;
                        }
                        match file {
                            Ok(file) => {
                                sink(file)?;
                                kept.push(entry.item);
                            }
                            // it never opens, so waiting for it would keep all mail after it from being archived
                            Err(e @ Error::Cryptography(_)) => {
                                tracing::warn!("a message cannot be archived: {e}");
                            }
                            // what cannot be kept now stays on the server for the next time
                            Err(_) => {
                                stopped = true;
                                break;
                            }
                        }
                    }
                }
                position = modseq;
            }
            if !page.more {
                if !stopped {
                    position = position.max(page.cursor.min(cursor));
                }
                break;
            }
        }
        durable()?;
        self.record_arrivals(&kept).await?;
        self.set_archived(position).await;
        self.ack(self.archived().await).await?;
        Ok(kept.len())
    }

    /// Moves the archived position forward.
    pub async fn set_archived(&self, position: i64) {
        let mut mailbox = self.client.inner.inbox.mailbox.lock().await;
        mailbox.archived = mailbox.archived.max(position);
    }

    /// The mailbox position [`Self::archive`] has handed on up to.
    pub async fn archived(&self) -> i64 {
        self.client.inner.inbox.mailbox.lock().await.archived
    }
}
