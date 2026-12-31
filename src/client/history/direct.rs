//! The account's direct chat events, and checking that none is missing.

use super::{DIRECT_ARRIVALS_MARK, LocalHistory};
use crate::client::chats::arrival_id;
use crate::client::inbox::arrival_day;
use crate::error::{Error, Result, VerificationReason};
use crate::files::archive::ArchiveRecord;
use crate::locks::Lock;
use crate::objects::{KeptDirectEvent, UpdateCursor, stream};
use crate::protocol::now_ms;
use std::collections::HashMap;

pub(super) const SEALED_DIRECT_MARK: &str = "direct-sealed";

impl LocalHistory {
    /// Compares the direct chat events this device kept with what the account's other devices received. What the server
    /// hid from this device is asked of them once.
    ///
    /// # Errors
    ///
    /// Fails with [`VerificationReason::ChatsWithheld`] when the server hid events, or when they cannot be read.
    pub async fn check_direct_arrivals(&self) -> Result<()> {
        if !self.cursors().contains_key(stream::DIRECT) {
            return Ok(());
        }
        let now = now_ms();
        self.inner.state.locked().mark(DIRECT_ARRIVALS_MARK, now);
        let chats = self.inner.client.chats();
        let ledger = chats.list_arrivals().await?;
        self.keep_direct_pages().await?;
        let since = self.inner.state.locked().mark(DIRECT_ARRIVALS_MARK, now);
        let hidden = self.missing(stream::DIRECT, arrival_day(since) + 1, ledger)?;
        if hidden.is_empty() {
            return Ok(());
        }
        let unasked = self.unasked(&hidden);
        if !unasked.is_empty() {
            chats.request_events(&unasked).await?;
        }
        Err(Error::verification(
            VerificationReason::ChatsWithheld,
            format!(
                "{} direct chat event(s) another device of this account received were hidden from this device by its server",
                hidden.len()
            ),
        ))
    }

    /// Keeps every direct chat event the server holds that is not kept yet.
    ///
    /// # Errors
    ///
    /// Fails when the events cannot be read, or the history cannot be written.
    pub(crate) async fn keep_direct_pages(&self) -> Result<()> {
        loop {
            let cursor = self.cursors().get(stream::DIRECT).copied().unwrap_or(0);
            let from = [UpdateCursor::of(stream::DIRECT, Some(cursor))];
            let batch = self.inner.client.updates().poll(&from, None, None).await?;
            let Some(page) = batch.streams.into_iter().next() else {
                break;
            };
            if page.reset || page.floor.is_some_and(|floor| floor > cursor) {
                let mut state = self.inner.state.locked();
                state.marks.insert(DIRECT_ARRIVALS_MARK.into(), now_ms());
                state.dirty = true;
            }
            self.on_update(&page).await?;
            if !page.more || page.cursor <= cursor {
                break;
            }
        }
        self.flush()
    }

    /// The ids of a ledger, from a day on, that an archive does not hold.
    pub(super) fn missing(
        &self,
        name: &str,
        first: i64,
        ledger: HashMap<i64, Vec<String>>,
    ) -> Result<Vec<String>> {
        self.with_archive(name, |archive| {
            let mut missing = Vec::new();
            for id in ledger
                .into_iter()
                .filter(|(day, _)| *day >= first)
                .flat_map(|(_, ids)| ids)
            {
                if archive.get(&id)?.is_none() {
                    missing.push(id);
                }
            }
            Ok(missing)
        })
    }

    pub(super) fn unasked(&self, ids: &[String]) -> Vec<String> {
        let mut asked = self.inner.asked.locked();
        let new = ids.iter().filter(|id| asked.insert((*id).clone()));
        new.cloned().collect()
    }

    /// Keeps direct events another device handed over.
    pub(crate) fn keep_direct(&self, events: Vec<KeptDirectEvent>) -> Result<()> {
        let mut state = self.inner.state.locked();
        if !state.unlocked {
            return Ok(());
        }
        let mut sealed = false;
        let archive = self.archive_locked(&mut state, stream::DIRECT)?;
        for event in events {
            let record = direct_record(&event)?;
            if archive.get(&record.key)?.is_none() {
                archive.append(record, vec![])?;
                sealed |= event.event.is_none();
            }
        }
        if sealed {
            state.mark(SEALED_DIRECT_MARK, now_ms());
        }
        state.dirty = true;
        Ok(())
    }

    /// Opens the kept direct events that were sealed when they arrived, before their keys are deleted.
    pub(crate) async fn open_sealed_direct(&self) -> Result<()> {
        {
            let mut state = self.inner.state.locked();
            if !state.unlocked || state.marks.remove(SEALED_DIRECT_MARK).is_none() {
                return Ok(());
            }
            state.dirty = true;
        }
        let kept = self.with_archive(stream::DIRECT, |a| a.latest())?;
        let mut opened = Vec::new();
        let mut sealed = false;
        for record in kept.iter().filter(|r| !r.deleted) {
            let Some(event) = record.object::<KeptDirectEvent>()? else {
                continue;
            };
            if event.event.is_none() {
                let event = self.inner.client.chats().open_direct(event.envelope).await;
                match event.event {
                    Some(_) => opened.push(direct_record(&event)?),
                    None => sealed = true,
                }
            }
        }
        let mut state = self.inner.state.locked();
        let archive = self.archive_locked(&mut state, stream::DIRECT)?;
        for record in opened {
            archive.append(record, vec![])?;
        }
        if sealed {
            state.mark(SEALED_DIRECT_MARK, now_ms());
        }
        state.dirty = true;
        Ok(())
    }
}

pub(super) fn direct_record(event: &KeptDirectEvent) -> Result<ArchiveRecord> {
    let key = arrival_id(&event.envelope);
    ArchiveRecord::of(&key, stream::DIRECT, now_ms(), event)
}
