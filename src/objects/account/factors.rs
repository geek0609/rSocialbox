//! Authorizations of changes to an account's sign-in factors.

use crate::crypto::{SigningKeyPair, TypedKey};
use crate::encoding::{Bytes, LpWriter};
use crate::objects::{PeerAddress, Signed};
use crate::protocol::{label, now_ms};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The account key's approval of one change of a second factor in one session (label `factor-change`), so a stolen
/// session alone cannot replace the factors that guard the account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactorAuthorization {
    /// The account.
    pub address: PeerAddress,
    /// The method it approves.
    pub method: String,
    /// The session it approves the method in.
    pub session: Uuid,
    /// When it happened, in milliseconds since the Unix epoch.
    pub time: i64,
    /// The account key.
    pub signer: TypedKey,
    /// The signature over its signing bytes.
    pub signature: Bytes,
}

impl FactorAuthorization {
    /// An approval of setting `value`, signed by the account key: the new password's signing key as
    /// [`LpWriter::key`] writes it, or nothing for the other factors.
    #[must_use]
    pub fn create(
        address: &PeerAddress,
        method: &str,
        session: Uuid,
        value: &[u8],
        account_key: &SigningKeyPair,
    ) -> Self {
        let mut authorization = Self {
            address: address.clone(),
            method: method.to_owned(),
            session,
            time: now_ms(),
            signer: account_key.public_key().clone(),
            signature: Bytes::default(),
        };
        authorization.signature = Bytes(account_key.sign(&authorization.tbs_with(value)));
        authorization
    }

    /// Whether it approves a method in a session under an account key, within `window` ms of `now`.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn approves(
        &self,
        address: &PeerAddress,
        method: &str,
        session: &Uuid,
        value: &[u8],
        account_key: &TypedKey,
        now: i64,
        window: i64,
    ) -> bool {
        &self.address == address
            && self.method == method
            && &self.session == session
            && &self.signer == account_key
            && (now - self.time).abs() <= window
            && self.signer.verify(&self.tbs_with(value), &self.signature)
    }

    fn tbs_with(&self, value: &[u8]) -> Vec<u8> {
        LpWriter::label(label::FACTOR_CHANGE)
            .str(&self.address.to_string())
            .str(&self.method)
            .uuid(Some(&self.session))
            .int(self.time)
            .lp(value)
            .key(Some(&self.signer))
            .finish()
    }
}

impl Signed for FactorAuthorization {
    fn tbs(&self) -> Vec<u8> {
        self.tbs_with(&[])
    }
    fn signer(&self) -> Option<&TypedKey> {
        Some(&self.signer)
    }
    fn signature(&self) -> &[u8] {
        &self.signature
    }
}
