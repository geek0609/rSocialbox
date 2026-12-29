//! Block and revocation lists: their relationship logs, checks and pins.

use super::{
    BLOCK_SALT, BLOCKS, CHECK_INTERVAL_MS, Contacts, PIN_BLOCKS, PIN_REVOCATIONS, RELATIONSHIPS,
    unpack,
};
use crate::encoding::Bytes;
use crate::error::{Error, Result, VerificationReason};
use crate::locks::Lock;
use crate::objects::{BlockedPeer, RelationshipEntry, RelationshipHead, RelationshipPage, Signed};
use crate::params;
use crate::protocol::{method, now_ms};
use crate::verify::RelationshipLog;
use std::sync::atomic::{AtomicBool, Ordering};

fn archive_of(block_list: bool) -> &'static str {
    if block_list {
        "core.relationships.blocks"
    } else {
        "core.relationships.revocations"
    }
}

/// Marks a running check, until it is dropped, so also when the check was cancelled.
struct Checking<'a>(&'a AtomicBool);

impl Drop for Checking<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

impl<'a> Contacts<'a> {
    /// Replays the block list and checks it holds every block recorded in the sync store.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or with a
    /// verification error when the list does not replay, does not extend its pin, or misses a recorded block.
    pub async fn verify_blocks(&self) -> Result<RelationshipLog> {
        let mut lists = self.state().lists.lock().await;
        let log = self.load_list(&mut lists, true).await?;
        let salt = lists.block_salt.clone().unwrap_or_default();
        for value in self.client.sync().get_all(BLOCKS).await?.values() {
            let peer: BlockedPeer = unpack(value)?;
            if !log.is_blocked(&RelationshipLog::tag(&salt, &peer.address)) {
                return Err(Error::verification(
                    VerificationReason::Integrity,
                    format!("the server's block list lost the block of {}", peer.address),
                ));
            }
        }
        Ok(log)
    }

    /// Replays the revocation list.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or with a
    /// verification error when the list does not replay or does not extend its pin.
    pub async fn verify_revocations(&self) -> Result<RelationshipLog> {
        let mut lists = self.state().lists.lock().await;
        self.load_list(&mut lists, false).await
    }

    /// The verified head of a list (named by session revocations).
    ///
    /// # Errors
    ///
    /// Fails as [`Self::verify_blocks`] and [`Self::verify_revocations`] do.
    pub async fn verified_head(&self, block_list: bool) -> Result<Option<RelationshipHead>> {
        let mut lists = self.state().lists.lock().await;
        Ok(self.load_list(&mut lists, block_list).await?.head())
    }

    /// Checks both lists from their pinned heads (all of it with `force`, otherwise only when due).
    ///
    /// # Errors
    ///
    /// Fails as [`Self::verify_blocks`] and [`Self::verify_revocations`] do.
    pub async fn check_relationships(&self, force: bool) -> Result<()> {
        if self.client.address().is_none()
            || self.client.identity_key().is_none()
            || self.state().checking.swap(true, Ordering::SeqCst)
        {
            return Ok(());
        }
        let _checking = Checking(&self.state().checking);
        let mut result = Ok(());
        for block_list in [true, false] {
            result = self.check_list(block_list, force).await;
            if result.is_ok() {
                result = self.keep_list(block_list).await;
            }
            if result.is_err() {
                break;
            }
        }
        match &result {
            Ok(()) => *self.state().problem.locked() = None,
            Err(e @ Error::Verification { .. }) => {
                *self.state().problem.locked() = Some(e.to_string());
            }
            // the lists were not read, which says nothing about them
            Err(_) => {}
        }
        result
    }

    /// The last failed relationship check, if the lists failed it.
    #[must_use]
    pub fn relationships_problem(&self) -> Option<String> {
        self.state().problem.locked().clone()
    }

    pub(crate) fn on_synced(&self, blocks_pin: Option<Vec<u8>>, revocations_pin: Option<Vec<u8>>) {
        if self.client.address().is_none()
            || self.client.identity_key().is_none()
            || self.state().checking.load(Ordering::SeqCst)
        {
            return;
        }
        let due = [blocks_pin, revocations_pin]
            .iter()
            .enumerate()
            .any(|(i, pin)| {
                pin.as_ref()
                    .and_then(|p| unpack::<RelationshipHead>(p).ok())
                    .is_some_and(|p| self.is_due(i, Some(&p)))
            });
        if due {
            let client = self.client.clone();
            // a failure is kept for relationships_problem(); a failed call is tried again on a later sync
            tokio::spawn(async move { client.contacts().check_relationships(false).await.ok() });
        }
    }

    fn is_due(&self, index: usize, pin: Option<&RelationshipHead>) -> bool {
        let tips = self.state().tips.locked();
        let Some(pin) = pin else { return false };
        tips.logs[index].as_ref().is_none_or(|t| pin.seq > t.seq())
            || now_ms() - tips.checked[index] >= CHECK_INTERVAL_MS
    }

    pub(super) async fn pin_of(&self, block_list: bool) -> Result<Option<RelationshipHead>> {
        let name = if block_list {
            PIN_BLOCKS
        } else {
            PIN_REVOCATIONS
        };
        self.client
            .sync()
            .get(RELATIONSHIPS, name)
            .await?
            .map(|v| unpack(&v))
            .transpose()
    }

    async fn check_list(&self, block_list: bool, force: bool) -> Result<()> {
        let index = if block_list { 0 } else { 1 };
        let pin = self.pin_of(block_list).await?;
        if !force && !self.is_due(index, pin.as_ref()) {
            return Ok(());
        }
        let tip = self.state().tips.locked().logs[index].clone();
        let anchor = match &tip {
            Some(t) if pin.as_ref().is_none_or(|p| t.seq() >= p.seq) => t.head(),
            _ => pin.clone(),
        };
        let Some(anchor) = anchor else {
            self.state().tips.locked().checked[index] = now_ms();
            return Ok(());
        };
        let state = self.client.resolve_own_state().await?;
        let address = self.client.require_account_origin()?;
        let mut log: Option<RelationshipLog> = None;
        let mut after = anchor.seq - 1;
        loop {
            let page = if block_list {
                self.list_blocks(after, None).await?
            } else {
                self.list_grants(after, None).await?
            };
            let mut entries = page.entries.as_slice();
            let current = match log.as_mut() {
                Some(l) => l,
                None => {
                    let resumed = RelationshipLog::resume(
                        address.clone(),
                        block_list,
                        &state,
                        &anchor,
                        entries.first(),
                    )?;
                    entries = &entries[1..];
                    log.insert(resumed)
                }
            };
            current.apply_all(&state, entries)?;
            after = current.seq();
            if !page.more || page.entries.is_empty() {
                break;
            }
        }
        let log = log.unwrap();
        log.require_extends(pin.as_ref().filter(|p| p.seq >= anchor.seq))?;
        if let Some(head) = log.head() {
            self.pin_head(block_list, &head).await?;
        }
        let mut tips = self.state().tips.locked();
        tips.logs[index] = Some(log);
        tips.checked[index] = now_ms();
        Ok(())
    }

    async fn list_page(&self, block_list: bool, after: i64) -> Result<RelationshipPage> {
        if block_list {
            self.list_blocks(after, None).await
        } else {
            self.list_grants(after, None).await
        }
    }

    /// Copies a list into the local history, so a move can bring it along.
    pub(super) async fn keep_list(&self, block_list: bool) -> Result<()> {
        let Some(history) = self.client.history().filter(|h| h.is_unlocked()) else {
            return Ok(());
        };
        let _keeping = self.state().keeping.lock().await;
        let name = archive_of(block_list);
        let origin = self.client.require_account_origin()?;
        let empty = || {
            if block_list {
                RelationshipLog::blocks(origin.clone())
            } else {
                RelationshipLog::revocations(origin.clone())
            }
        };
        let held = self.kept_entries(block_list);
        let state = self.client.resolve_own_state().await?;
        let last = held.last();
        let mut log = last.is_none().then(empty);
        let mut after = last.map_or(-1, |l| l.seq - 1);
        loop {
            let page = self.list_page(block_list, after).await?;
            let mut entries = page.entries.as_slice();
            let current = match (log.as_mut(), last) {
                (Some(log), _) => log,
                (None, Some(last)) => {
                    let anchor = RelationshipHead {
                        seq: last.seq,
                        hash: last.hash().to_vec().into(),
                        time: last.time,
                    };
                    let first = entries
                        .first()
                        .filter(|e| e.seq == last.seq && e.hash() == last.hash());
                    let Some(first) = first else {
                        // the server keeps another list than the copy, which checkList judged; the copy starts over
                        for entry in &held {
                            history.forget(name, &entry.seq.to_string())?;
                        }
                        log = Some(empty());
                        after = -1;
                        continue;
                    };
                    let resumed = RelationshipLog::resume(
                        origin.clone(),
                        block_list,
                        &state,
                        &anchor,
                        Some(first),
                    )?;
                    entries = &entries[1..];
                    log.insert(resumed)
                }
                (None, None) => unreachable!("an empty copy starts with an empty log"),
            };
            for entry in entries {
                current.apply(&state, entry)?;
                history.keep(name, &entry.seq.to_string(), entry.time, entry)?;
            }
            after = current.seq();
            if let Some(salt) = page.salt.filter(|_| block_list) {
                let held = self.client.sync().get(RELATIONSHIPS, BLOCK_SALT).await?;
                if held.as_ref() != Some(&salt.0) {
                    let sync = self.client.sync();
                    sync.put(RELATIONSHIPS, BLOCK_SALT, salt.0).await?;
                }
            }
            if !page.more || page.entries.is_empty() {
                return Ok(());
            }
        }
    }

    /// The entries of a list the local history holds, oldest first.
    #[must_use]
    pub fn kept_entries(&self, block_list: bool) -> Vec<RelationshipEntry> {
        let name = archive_of(block_list);
        let Some(history) = self.client.history().filter(|h| h.is_unlocked()) else {
            return vec![];
        };
        if !history.has(name).unwrap_or(false) {
            return vec![];
        }
        let records = history.with_archive(name, |a| a.latest());
        let mut entries: Vec<RelationshipEntry> = records
            .unwrap_or_default()
            .iter()
            .filter(|r| !r.deleted)
            .filter_map(|r| r.object().ok().flatten())
            .collect();
        entries.sort_by_key(|e| e.seq);
        entries
    }

    /// `relationshipsImport`: brings a part of a list to a new server.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses the entries.
    pub async fn import_relationships(
        &self,
        entries: &[RelationshipEntry],
        salt: Option<&Vec<u8>>,
    ) -> Result<()> {
        let salt = salt.map(|s| Bytes(s.clone()));
        self.client
            .call_bool(
                method::RELATIONSHIPS_IMPORT,
                params! {"entries" => entries, "salt" => salt},
            )
            .await
            .map(drop)
    }

    /// Blocks everybody again whom the sync store names and the server's list lacks, after a move without the list.
    ///
    /// # Errors
    ///
    /// Fails when the list cannot be read or written.
    pub async fn restore_blocks(&self) -> Result<()> {
        let (log, salt) = {
            let mut lists = self.state().lists.lock().await;
            let log = self.load_list(&mut lists, true).await?;
            (log, lists.block_salt.clone().unwrap_or_default())
        };
        for value in self.client.sync().get_all(BLOCKS).await?.values() {
            let peer: BlockedPeer = unpack(value)?;
            if !log.is_blocked(&RelationshipLog::tag(&salt, &peer.address)) {
                self.block(&peer.address).await?;
            }
        }
        Ok(())
    }

    /// Keeps the server's block salt in the synced data. File ids are made under it, so a new server needs it before
    /// the account's files.
    pub(crate) async fn keep_salt(&self) -> Result<()> {
        let sync = self.client.sync();
        if sync.get(RELATIONSHIPS, BLOCK_SALT).await?.is_none()
            && let Some(salt) = self.list_blocks(-1, Some(1)).await?.salt
        {
            sync.put(RELATIONSHIPS, BLOCK_SALT, salt.0).await?;
        }
        Ok(())
    }

    /// `blocksList`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn list_blocks(&self, after: i64, limit: Option<i64>) -> Result<RelationshipPage> {
        self.client
            .call(
                method::BLOCKS_LIST,
                params! {"after" => after, "limit" => limit},
            )
            .await
    }

    /// `blocksPut`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn put_block(&self, entry: &RelationshipEntry) -> Result<RelationshipHead> {
        self.client
            .call(method::BLOCKS_PUT, params! {"entry" => entry})
            .await
    }

    /// `grantsList`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn list_grants(&self, after: i64, limit: Option<i64>) -> Result<RelationshipPage> {
        self.client
            .call(
                method::GRANTS_LIST,
                params! {"after" => after, "limit" => limit},
            )
            .await
    }

    /// `grantsRevoke`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn revoke_grant(&self, entry: &RelationshipEntry) -> Result<RelationshipHead> {
        self.client
            .call(method::GRANTS_REVOKE, params! {"entry" => entry})
            .await
    }
}
