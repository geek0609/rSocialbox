//! Linking a new device with a code it shows and an existing device reads.

use super::{SessionIdentity, SocialboxClient};
use crate::crypto::{
    KexKeyPair, SealedKey, SigningKeyPair, hash, password_key, random32, safety_code,
};
use crate::encoding::{Bytes, Encoding, Value, decode_typed, encode_typed};
use crate::error::{Error, Result, StandardError, VerificationReason};
use crate::files::IdentityFile;
use crate::objects::{
    AccountLogHead, LinkCode, LinkReply, LinkRequest, PeerAddress, SessionStatus,
};
use crate::params;
use crate::protocol::{label, method};
use crate::resolver::ServerResolver;
use std::sync::Arc;
use uuid::Uuid;

/// A session another device added to its account, for [`Builder::linked`](super::Builder::linked).
#[derive(Debug, Clone)]
pub struct LinkedAccount {
    /// The session.
    pub session: SessionIdentity,
    /// The address the account was created with.
    pub origin: PeerAddress,
    /// The head its log must extend.
    pub head: AccountLogHead,
    /// The key its password is used with, for the sign-in that follows.
    pub password_key: Option<Vec<u8>>,
}

/// A new device waiting to be linked: it shows [`code`](Self::code) and polls until another device answered.
#[derive(Debug)]
pub struct DeviceLink {
    server: SocialboxClient,
    signing: SigningKeyPair,
    kex: KexKeyPair,
    reply: KexKeyPair,
    reply_mailbox: Uuid,
    code: LinkCode,
}

fn random_mailbox() -> Uuid {
    Uuid::from_bytes(std::array::from_fn({
        let bytes = crate::crypto::random_bytes(16);
        move |i| bytes[i]
    }))
}

async fn anonymous(domain: &str, resolver: Arc<ServerResolver>) -> Result<SocialboxClient> {
    let builder = SocialboxClient::builder().server(domain).resolver(resolver);
    Box::pin(builder.connect()).await
}

impl DeviceLink {
    /// Leaves a request at a server and makes the code that names it.
    ///
    /// # Errors
    ///
    /// Fails when the server cannot be reached or takes no requests.
    pub async fn new(domain: &str, resolver: Option<Arc<ServerResolver>>) -> Result<Self> {
        let resolver = resolver.map_or_else(super::builder::default_resolver, Ok)?;
        let (signing, kex, reply) = (
            SigningKeyPair::generate(),
            KexKeyPair::generate(),
            KexKeyPair::generate(),
        );
        let reply_mailbox = random_mailbox();
        let request = LinkRequest {
            identity_key: signing.public_key().clone(),
            kex_key: kex.public_key().clone(),
            reply_key: reply.public_key().clone(),
            reply_mailbox,
        };
        let request = encode_typed(Encoding::Msgpack, &request)?;
        let code = LinkCode {
            domain: domain.to_lowercase(),
            mailbox: random_mailbox(),
            request_hash: hash(&request),
            secret: random32(),
        };
        let server = anonymous(&code.domain, resolver).await?;
        let link = Self {
            server,
            signing,
            kex,
            reply,
            reply_mailbox,
            code,
        };
        link.server
            .call::<Value>(
                method::PROVISIONING_PUT,
                params! {"mailbox" => link.code.mailbox, "value" => Bytes(request)},
            )
            .await?;
        Ok(link)
    }

    /// The code to show, as text or a QR code of it.
    #[must_use]
    pub fn code(&self) -> &LinkCode {
        &self.code
    }

    /// The safety code both devices show, for the user to compare.
    #[must_use]
    pub fn safety_code(&self) -> String {
        safety_code(&self.signing.public_key().to_string())
    }

    /// The account this device was linked to, or `None` while nobody answered.
    ///
    /// # Errors
    ///
    /// Fails when the server cannot be reached, or the answer does not check out.
    pub async fn poll(&self) -> Result<Option<LinkedAccount>> {
        let value: Option<Bytes> = self
            .server
            .call(
                method::PROVISIONING_GET,
                params! {"mailbox" => self.reply_mailbox},
            )
            .await?;
        let Some(value) = value else {
            return Ok(None);
        };
        let sealed: SealedKey = decode_typed(Encoding::Msgpack, &value)?;
        let context = self.code.context(&self.reply_mailbox);
        let opened = sealed.unseal(label::LINK, &context, &self.reply)?;
        let reply: LinkReply = decode_typed(Encoding::Msgpack, &opened)?;
        let password_key = reply
            .password_key
            .filter(|_| reply.address.domain() == self.code.domain)
            .ok_or_else(|| {
                Error::verification(
                    VerificationReason::Integrity,
                    format!("the answer names no account of {}", self.code.domain),
                )
            })?;
        let key = self.signing.public_key();
        let state = self
            .server
            .resolve_account_state_with(&reply.address, Some(key))
            .await?;
        if state.account_id().as_ref().map(<[u8; 32]>::as_slice)
            != Some(reply.account_id.as_slice())
            || !state.extends_head(reply.head.seq, &reply.head.hash)
            || state.session_status(key) != SessionStatus::Active
        {
            return Err(Error::verification(
                VerificationReason::LogInvalid,
                "the account's log is not the one the other device named",
            ));
        }
        Ok(Some(LinkedAccount {
            session: SessionIdentity {
                address: reply.address,
                signing_key: self.signing.clone(),
                kex_key: self.kex.clone(),
            },
            origin: state.origin().clone(),
            head: reply.head,
            password_key: Some(password_key.0),
        }))
    }
}

impl Drop for DeviceLink {
    fn drop(&mut self) {
        self.server.close();
    }
}

impl SocialboxClient {
    /// Reads the request behind a new device's code. Show the safety code of its `identity_key` and ask the user before
    /// [`link_device`](Self::link_device).
    ///
    /// # Errors
    ///
    /// Fails when the code is for another server, was used or is too old, or the server changed the request.
    pub async fn read_link(&self, code: &LinkCode) -> Result<LinkRequest> {
        if code.domain != self.require_address()?.domain() {
            return Err(Error::invalid(format!(
                "the code is for an account of {}",
                code.domain
            )));
        }
        let server = anonymous(&code.domain, self.resolver().clone()).await?;
        let request = server
            .call::<Option<Bytes>>(
                method::PROVISIONING_GET,
                params! {"mailbox" => code.mailbox},
            )
            .await;
        server.close();
        let request = request?.ok_or_else(|| {
            Error::protocol(
                StandardError::NotFound,
                "the code was used already or is too old",
            )
        })?;
        if hash(&request) != code.request_hash {
            return Err(Error::verification(
                VerificationReason::Integrity,
                "the server changed the new device's request",
            ));
        }
        decode_typed(Encoding::Msgpack, &request)
    }

    /// Adds a new device to the account and answers it.
    ///
    /// # Errors
    ///
    /// Fails as [`add_session`](Self::add_session) does, or when the answer cannot be left at the server.
    pub async fn link_device(
        &self,
        identity: &IdentityFile,
        code: &LinkCode,
        request: &LinkRequest,
    ) -> Result<()> {
        let head = self
            .add_session(identity, &request.identity_key, &request.kex_key)
            .await?;
        let state = self.resolve_own_state().await?;
        let key = password_key(identity.origin(), identity.account_key.seed());
        let reply = LinkReply {
            address: identity.address.clone(),
            account_id: Bytes(state.account_id().map(|id| id.to_vec()).unwrap_or_default()),
            head,
            password_key: Some(Bytes(key.to_vec())),
        };
        let sealed = SealedKey::seal(
            label::LINK,
            &code.context(&request.reply_mailbox),
            &identity.address,
            &request.reply_key,
            &encode_typed(Encoding::Msgpack, &reply)?,
        )?;
        let value = Bytes(encode_typed(Encoding::Msgpack, &sealed)?);
        let server = anonymous(&code.domain, self.resolver().clone()).await?;
        // left anonymously, so the server cannot tell which account answered
        let put = server
            .call::<Value>(
                method::PROVISIONING_PUT,
                params! {"mailbox" => request.reply_mailbox, "value" => value},
            )
            .await;
        server.close();
        put.map(|_| ())
    }
}
