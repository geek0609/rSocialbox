//! Linking a new device with a code it shows.

use super::log::AccountLogHead;
use crate::crypto::{KEY_LENGTH, TypedKey};
use crate::encoding::{Bytes, LpWriter, b64, unb64};
use crate::error::{Error, Result};
use crate::objects::{PeerAddress, is_valid_domain};
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use uuid::Uuid;

const SEPARATOR: &str = "?link=";
const UUID_LENGTH: usize = 16;

/// The code a new device shows: where its request waits, the request's hash, and a secret only who sees the code knows.
#[derive(Clone, PartialEq, Eq)]
pub struct LinkCode {
    /// The server that holds the request.
    pub domain: String,
    /// The mailbox of the request.
    pub mailbox: Uuid,
    /// The hash of the encoded request.
    pub request_hash: [u8; KEY_LENGTH],
    /// The secret.
    pub secret: [u8; KEY_LENGTH],
}

impl std::fmt::Debug for LinkCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LinkCode({}, {})", self.domain, self.mailbox)
    }
}

impl LinkCode {
    /// Reads a code's text form.
    ///
    /// # Errors
    ///
    /// Fails when the text is no link code.
    pub fn parse(text: &str) -> Result<Self> {
        let bad = || Error::invalid("Not a link code");
        let (domain, value) = text.split_once(SEPARATOR).ok_or_else(bad)?;
        let value = unb64(value).map_err(|_| bad())?;
        if value.len() != UUID_LENGTH + 2 * KEY_LENGTH || !is_valid_domain(domain) {
            return Err(bad());
        }
        let (mailbox, rest) = value.split_at(UUID_LENGTH);
        let (request_hash, secret) = rest.split_at(KEY_LENGTH);
        Ok(Self {
            domain: domain.to_owned(),
            mailbox: Uuid::from_slice(mailbox).map_err(|_| bad())?,
            request_hash: request_hash.try_into().map_err(|_| bad())?,
            secret: secret.try_into().map_err(|_| bad())?,
        })
    }

    /// The context the reply is sealed in.
    #[must_use]
    pub fn context(&self, reply_mailbox: &Uuid) -> Vec<u8> {
        LpWriter::new()
            .uuid(Some(reply_mailbox))
            .lp(&self.secret)
            .finish()
    }
}

impl std::fmt::Display for LinkCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let value = [
            self.mailbox.as_bytes().as_slice(),
            &self.request_hash,
            &self.secret,
        ]
        .concat();
        write!(f, "{}{SEPARATOR}{}", self.domain, b64(&value))
    }
}

/// What a new device asks to be linked with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkRequest {
    /// The signing key of its session.
    pub identity_key: TypedKey,
    /// The key exchange key of its session.
    pub kex_key: TypedKey,
    /// The key the reply is sealed to.
    pub reply_key: TypedKey,
    /// The mailbox the reply goes to.
    pub reply_mailbox: Uuid,
}

/// What an existing device answers after it added the new session to the log.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkReply {
    /// The account.
    pub address: PeerAddress,
    /// The id the account's log must have.
    pub account_id: Bytes,
    /// The head the log must extend.
    pub head: AccountLogHead,
    /// The account's password key, for the sign-in that follows.
    pub password_key: Option<Bytes>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_round_trip() {
        let code = LinkCode {
            domain: "example.com".into(),
            mailbox: Uuid::from_bytes([7; 16]),
            request_hash: [1; 32],
            secret: [2; 32],
        };
        assert_eq!(LinkCode::parse(&code.to_string()).unwrap(), code);
        let text = code.to_string();
        for bad in [
            "",
            "example.com",
            "example.com?link=AAAA",
            &text[..text.len() - 1],
            &text[11..],
        ] {
            assert!(LinkCode::parse(bad).is_err(), "{bad}");
        }
    }
}
