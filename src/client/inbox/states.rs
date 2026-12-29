//! Per-message states: folders, flags, answers and deletion.

use super::{
    DELIVERIES, Inbox, MailboxEntry, MailboxState, RECEIPTS, STATE, answer_in, decode_state,
    is_kept, msgpack, with_answer,
};
use crate::error::{Error, Result, StandardError};
use std::collections::BTreeMap;
use uuid::Uuid;

impl Inbox<'_> {
    /// Every mailbox state, by delivery.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn get_states(&self) -> Result<BTreeMap<String, MailboxState>> {
        self.client
            .sync()
            .get_all(STATE)
            .await?
            .iter()
            .map(|(k, v)| Ok((k.clone(), decode_state(Some(v))?)))
            .collect()
    }

    /// An entry's state.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn get_state(&self, entry: &MailboxEntry) -> Result<MailboxState> {
        match self.client.sync().get(STATE, &entry.state_name()).await? {
            Some(value) => decode_state(Some(&value)),
            None => self.ruled(entry).await,
        }
    }

    /// Sets an entry's state.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written.
    pub async fn set_state(&self, entry: &MailboxEntry, state: &MailboxState) -> Result<()> {
        self.change_state(entry, |_| state.clone()).await
    }

    pub(super) async fn set_state_named(&self, name: &str, state: &MailboxState) -> Result<()> {
        if state == &MailboxState::default() {
            return self.client.sync().delete(STATE, name).await.map(|_| ());
        }
        self.client.sync().put(STATE, name, msgpack(state)?).await
    }

    pub(super) async fn change_state(
        &self,
        entry: &MailboxEntry,
        change: impl Fn(MailboxState) -> MailboxState,
    ) -> Result<()> {
        let ruled = self.ruled(entry).await?;
        let standard = MailboxState::default();
        self.client
            .sync()
            .update(STATE, &entry.state_name(), |current| {
                let held = current.map_or_else(
                    || ruled.clone(),
                    |c| decode_state(Some(c)).unwrap_or_default(),
                );
                let next = change(held);
                // the default is written when the rules would say something else
                if next == standard && ruled == standard {
                    None
                } else {
                    msgpack(&next).ok()
                }
            })
            .await
            .map(drop)
    }

    /// Moves an entry to a folder.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written.
    pub async fn move_to(&self, entry: &MailboxEntry, folder_uuid: Option<Uuid>) -> Result<()> {
        self.change_state(entry, |s| MailboxState { folder_uuid, ..s })
            .await
    }

    /// Sets or clears a flag.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written.
    pub async fn set_flag(&self, entry: &MailboxEntry, flag: &str, set: bool) -> Result<()> {
        self.change_state(entry, |mut s| {
            s.flags.retain(|f| f != flag);
            if set {
                s.flags.push(flag.into());
            }
            s
        })
        .await
    }

    /// The answer recorded for a notification.
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read.
    pub async fn get_answer(&self, entry: &MailboxEntry) -> Result<Option<String>> {
        Ok(answer_in(&self.get_state(entry).await?))
    }

    /// Records a notification's answer (also marking it answered and seen).
    ///
    /// # Errors
    ///
    /// Fails when the account's sync store cannot be read or written.
    pub async fn set_answer(&self, entry: &MailboxEntry, answer: &str) -> Result<()> {
        self.change_state(entry, |s| with_answer(s, Some(answer)))
            .await
    }

    /// Records an answer, then runs what it stands for. When another device answered meanwhile nothing runs
    /// (`Conflict`), and when the action fails the answer is taken back.
    ///
    /// # Errors
    ///
    /// Fails with `CONFLICT` when another device answered first, as the sync store does, or with the action's own
    /// error.
    pub async fn answer_once<T>(
        &self,
        entry: &MailboxEntry,
        answer: &str,
        action: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let before = self.get_answer(entry).await?;
        let ruled = self.ruled(entry).await?;
        let mut conflict = false;
        self.client
            .sync()
            .update(STATE, &entry.state_name(), |current| {
                let state = current.map_or_else(
                    || ruled.clone(),
                    |c| decode_state(Some(c)).unwrap_or_default(),
                );
                conflict = answer_in(&state) != before;
                if conflict {
                    current.map(<[u8]>::to_vec)
                } else {
                    msgpack(&with_answer(state, Some(answer))).ok()
                }
            })
            .await?;
        if conflict {
            return Err(Error::protocol(
                StandardError::Conflict,
                "the message was already answered on another device",
            ));
        }
        let result = Box::pin(action).await;
        if result.is_err() {
            // the action's failure is what the caller needs to see
            let _ = self
                .change_state(entry, |s| with_answer(s, before.as_deref()))
                .await;
        }
        result
    }

    /// Deletes entries from the server and forgets their state.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or as the sync store
    /// does.
    pub async fn delete_for_good(&self, entries: &[MailboxEntry]) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        self.forget_arrivals(entries).await?;
        let listed: Vec<Uuid> = entries
            .iter()
            .filter(|e| !is_kept(e))
            .map(|e| e.item.item_uuid)
            .collect();
        if !listed.is_empty() {
            self.delete(&listed).await?;
        }
        let history = self.client.history();
        for entry in entries {
            if let Some(h) = &history {
                h.forget_mail(&entry.item.delivery_uuid)?;
            }
            self.client
                .sync()
                .delete(STATE, &entry.state_name())
                .await?;
            self.client
                .sync()
                .delete(DELIVERIES, &entry.state_name())
                .await?;
            let own = entry.stamp.as_ref().map(|s| &s.sender) == self.client.address();
            if let Some(id) = entry.summary.as_ref().and_then(|s| s.message_uuid)
                && own
            {
                let receipts = id.to_string();
                self.client.sync().delete(RECEIPTS, &receipts).await?;
            }
        }
        let mut mailbox = self.client.inner.inbox.mailbox.lock().await;
        mailbox
            .entries
            .retain(|(u, _)| !entries.iter().any(|e| &e.item.item_uuid == u));
        Ok(())
    }
}
