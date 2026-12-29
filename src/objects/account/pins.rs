//! What a verifier keeps of an account log between fetches.

use super::log::AccountLogHead;
use super::state::AccountState;
use crate::crypto::{TypedKey, hash};
use crate::encoding::Bytes;
use crate::protocol::constant;
use serde::{Deserialize, Deserializer, Serialize, de::Error};
use serde_with::skip_serializing_none;

/// Heads held closer together than this are one.
const SPACING_MS: i64 = 86_400_000;

/// A head a verifier holds, since when by its own clock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldHead {
    /// The head's seq.
    pub seq: i64,
    /// The head's hash.
    pub hash: Bytes,
    /// When the verifier first held it, in milliseconds since the Unix epoch.
    pub since: i64,
}

/// The heads of one account's log a verifier holds, oldest first and never empty, and the hash of its recovery key.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountPins {
    /// The heads. The first is the newest one past the override window, if any is.
    #[serde(deserialize_with = "some_heads")]
    pub heads: Vec<HeldHead>,
    /// The hash of the recovery key the newest head's log names, when the verifier replayed it.
    pub recovery_key: Option<Bytes>,
}

fn some_heads<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<HeldHead>, D::Error> {
    let heads = Vec::deserialize(deserializer)?;
    if heads.is_empty() {
        return Err(D::Error::custom("pins hold a head"));
    }
    Ok(heads)
}

impl AccountPins {
    /// The pins of a head held from now on, `None` for an empty log's.
    #[must_use]
    pub fn of_head(head: &AccountLogHead, now: i64) -> Option<Self> {
        (head.seq >= 0).then(|| Self {
            heads: vec![Self::held(head, now)],
            recovery_key: None,
        })
    }

    /// The pins of a replayed log, held from now on.
    #[must_use]
    pub fn of(state: &AccountState, now: i64) -> Self {
        Self {
            heads: vec![Self::held(&state.head(), now)],
            recovery_key: state.recovery_key().map(Self::hash_of),
        }
    }

    fn held(head: &AccountLogHead, now: i64) -> HeldHead {
        HeldHead {
            seq: head.seq,
            hash: head.hash.clone(),
            since: now,
        }
    }

    /// The pins after an accepted log, without the heads it replaced.
    #[must_use]
    pub fn advance(&self, state: &AccountState, now: i64) -> Self {
        let kept = self
            .heads
            .iter()
            .filter(|h| state.extends_head(h.seq, &h.hash));
        Self::add(
            kept.cloned().collect(),
            &state.head(),
            state.recovery_key().map(Self::hash_of),
            now,
        )
    }

    /// The pins after a newer head of the same log.
    #[must_use]
    pub fn advance_head(&self, head: &AccountLogHead, now: i64) -> Self {
        Self::add(self.heads.clone(), head, self.recovery_key.clone(), now)
    }

    fn add(
        mut heads: Vec<HeldHead>,
        head: &AccountLogHead,
        recovery_key: Option<Bytes>,
        now: i64,
    ) -> Self {
        if heads.last().is_none_or(|last| head.seq > last.seq) {
            if let [.., before, last] = heads.as_slice()
                && last.since - before.since < SPACING_MS
            {
                heads.pop();
            }
            heads.push(Self::held(head, now));
        }
        while heads.len() > 1 && Self::is_settled(&heads[1], now) {
            heads.remove(0);
        }
        Self {
            heads,
            recovery_key,
        }
    }

    /// The newest head.
    ///
    /// # Panics
    ///
    /// Panics when the pins hold no head, which no constructor makes.
    #[must_use]
    pub fn last(&self) -> &HeldHead {
        self.heads.last().expect("pins hold a head")
    }

    /// The newest head.
    #[must_use]
    pub fn head(&self) -> AccountLogHead {
        let last = self.last();
        AccountLogHead {
            seq: last.seq,
            hash: last.hash.clone(),
        }
    }

    /// The newest head held for the whole override window.
    #[must_use]
    pub fn settled(&self, now: i64) -> Option<&HeldHead> {
        self.heads.iter().rev().find(|h| Self::is_settled(h, now))
    }

    fn is_settled(held: &HeldHead, now: i64) -> bool {
        now - held.since >= constant::OVERRIDE_WINDOW_MS
    }

    /// The hash by which pins name a recovery key.
    #[must_use]
    pub fn hash_of(key: &TypedKey) -> Bytes {
        Bytes(hash(key.to_string().as_bytes()).to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::{Encoding, decode_typed, encode_typed};

    #[test]
    fn pins_without_a_head_do_not_decode() {
        let head = AccountLogHead {
            seq: 0,
            hash: Bytes(vec![1; 32]),
        };
        let mut pins = AccountPins::of_head(&head, 1).unwrap();
        let decode = |pins: &AccountPins| {
            let encoded = encode_typed(Encoding::Msgpack, pins).unwrap();
            decode_typed::<AccountPins>(Encoding::Msgpack, &encoded)
        };
        assert_eq!(decode(&pins).unwrap(), pins);
        pins.heads.clear();
        assert!(decode(&pins).is_err());
    }
}
