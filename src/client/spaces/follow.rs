//! The spaces an account follows, and the sessions this device holds of them.

use super::kind::{Space, SpaceSubscription};
use super::logs::merged;
use crate::encoding::{Encoding, decode_typed, encode_typed};
use crate::error::{Error, Result};
use crate::locks::Lock;
use crate::objects::{AccountLogHead, SpaceAddress};
use crate::protocol::now_ms;

const PIN_INTERVAL: i64 = 60 * 60_000;

/// Following spaces.
pub(crate) trait Following: Space {
    /// The followed space, `None` when it is not followed or its server started over since.
    async fn subscription(&self, space: &SpaceAddress) -> Result<Option<Self::Subscription>> {
        let stored = self
            .owner()
            .sync()
            .get(Self::FOLLOWED, &space.to_string())
            .await?;
        let stored: Option<Self::Subscription> = stored
            .map(|v| decode_typed(Encoding::Msgpack, &v))
            .transpose()?;
        Ok(stored.filter(|s| !self.is_gone(s)))
    }

    async fn require_subscription(&self, space: &SpaceAddress) -> Result<Self::Subscription> {
        self.subscription(space)
            .await?
            .ok_or_else(|| Error::not_found(format!("This account does not follow {space}")))
    }

    fn is_gone(&self, subscription: &Self::Subscription) -> bool {
        subscription.added() < self.owner().started_over(subscription.space().domain())
    }

    async fn put_subscription(
        &self,
        subscription: &Self::Subscription,
        drop_owner: bool,
    ) -> Result<()> {
        self.owner()
            .sync()
            .update(
                Self::FOLLOWED,
                &subscription.space().to_string(),
                |current| {
                    let stored = current
                        .and_then(|v| decode_typed::<Self::Subscription>(Encoding::Msgpack, v).ok())
                        .filter(|s| !self.is_gone(s));
                    let merged = match stored {
                        Some(stored) => merged(&stored, subscription.clone(), drop_owner),
                        None => subscription.clone(),
                    };
                    encode_typed(Encoding::Msgpack, &merged).ok()
                },
            )
            .await
            .map(drop)
    }

    async fn stored_subscriptions(&self) -> Result<Vec<Self::Subscription>> {
        let stored = self.owner().sync().get_all(Self::FOLLOWED).await?;
        stored
            .values()
            .map(|v| decode_typed(Encoding::Msgpack, v))
            .collect()
    }

    /// Stops following a space, and whether it was followed.
    async fn forget(&self, space: &SpaceAddress) -> Result<bool> {
        self.close_space(&space.to_string()).await;
        if space.is_private() {
            self.owner().contacts().revoke_space_pass(space).await?;
        }
        self.owner()
            .sync()
            .delete(Self::FOLLOWED, &space.to_string())
            .await
    }

    async fn close_space(&self, space: &str) {
        let session = self.spaces().sessions.lock().await.remove(space);
        {
            let mut replays = self.spaces().replays.locked();
            replays.0.remove(space);
            replays.1.retain(|k| k != space);
        }
        if let Some(session) = session {
            session.close().await;
        }
    }

    /// Drops what is held of the private spaces of a server that lost its data.
    async fn close_spaces_of(&self, domain: &str) {
        let suffix = format!("@{domain}");
        let open: Vec<String> = self
            .spaces()
            .sessions
            .lock()
            .await
            .keys()
            .cloned()
            .collect();
        for space in open.iter().filter(|s| s.ends_with(&suffix)) {
            self.close_space(space).await;
        }
    }

    async fn close_sessions(&self) {
        let sessions = std::mem::take(&mut *self.spaces().sessions.lock().await);
        for session in sessions.into_values() {
            session.close().await;
        }
    }

    /// Moves the pinned head to a newer one, at most once an hour.
    async fn move_pin(
        &self,
        space: &SpaceAddress,
        pin: Option<&AccountLogHead>,
        head: Option<AccountLogHead>,
    ) {
        let (Some(pin), Some(head)) = (pin, head) else {
            return;
        };
        let now = now_ms();
        {
            let mut pinned = self.spaces().pinned.locked();
            let moved = pinned.get(&space.to_string());
            if head.seq <= pin.seq || moved.is_some_and(|at| now - at < PIN_INTERVAL) {
                return;
            }
            pinned.insert(space.to_string(), now);
        }
        // a later read moves it when this one cannot
        let _ = self
            .owner()
            .sync()
            .update(Self::FOLLOWED, &space.to_string(), |current| {
                let stored = current
                    .and_then(|v| decode_typed::<Self::Subscription>(Encoding::Msgpack, v).ok())
                    .filter(|s| s.log_head().is_none_or(|h| h.seq < head.seq));
                let Some(stored) = stored else {
                    return current.map(<[u8]>::to_vec);
                };
                let (secrets, owner) = (stored.secrets().to_vec(), stored.owner_secret().cloned());
                let moved = stored.with_keys(Some(head.clone()), secrets, owner);
                encode_typed(Encoding::Msgpack, &moved).ok()
            })
            .await;
    }
}

impl<T: Space> Following for T {}
