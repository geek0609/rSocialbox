//! Chats pinned to the top of the list, on every device of the account.

use super::{Chats, PINNED};
use crate::encoding::{Encoding, decode_typed, encode_typed};
use crate::error::Result;
use crate::objects::{SpaceAddress, is_direct_chat};
use crate::protocol::now_ms;
use std::collections::HashMap;

impl Chats<'_> {
    /// Pins a chat (its address, or `direct:<id>`) for this account.
    ///
    /// # Errors
    ///
    /// Fails when `chat` is no chat, or the pin cannot be stored.
    pub async fn pin_chat(&self, chat: &str) -> Result<()> {
        if !is_direct_chat(chat) {
            SpaceAddress::parse(chat)?;
        }
        let value = encode_typed(Encoding::Msgpack, &now_ms())?;
        self.client.sync().put(PINNED, chat, value).await
    }

    /// Unpins a chat, and whether it was pinned.
    ///
    /// # Errors
    ///
    /// Fails when the pin cannot be deleted.
    pub async fn unpin_chat(&self, chat: &str) -> Result<bool> {
        self.client.sync().delete(PINNED, chat).await
    }

    /// Every pinned chat, with when it was pinned (milliseconds since the Unix epoch).
    ///
    /// # Errors
    ///
    /// Fails when the pins cannot be read.
    pub async fn list_pinned(&self) -> Result<HashMap<String, i64>> {
        let pins = self.client.sync().get_all(PINNED).await?;
        pins.into_iter()
            .map(|(chat, v)| Ok((chat, decode_typed(Encoding::Msgpack, &v)?)))
            .collect()
    }
}
