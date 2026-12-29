//! The `bots` function set: an account's bots, their features, commands and keys.

use crate::client::pictures::refusal;
use crate::client::{SessionIdentity, SocialboxClient};
use crate::crypto::{KexKeyPair, SigningKeyPair, TypedKey};
use crate::encoding::Bytes;
use crate::error::{Error, Result};
use crate::files::{decode_key_file, encode_key_file, key_type};
use crate::objects::{
    BotCommand, BotCreated, BotFeature, BotInfo, BotKey, BotProfile, BotRequirements, PeerAddress,
    Picture,
};
use crate::params;
use crate::protocol::method;
use crate::verify::pictures::check_alias_image;
use uuid::Uuid;

/// The bot methods of an account.
#[derive(Debug, Clone, Copy)]
pub struct Bots<'a> {
    pub(crate) client: &'a SocialboxClient,
}

impl Bots<'_> {
    /// Creates a bot; the returned key signs it in.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn create(&self, username: &str, display_name: Option<&str>) -> Result<BotCreated> {
        self.client
            .call(
                method::BOTS_CREATE,
                params! {"username" => username, "display_name" => display_name},
            )
            .await
    }

    /// This account's bots.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn list(&self) -> Result<Vec<BotInfo>> {
        self.client.call(method::BOTS_LIST, params! {}).await
    }

    /// One bot.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn get(&self, bot: &PeerAddress) -> Result<BotInfo> {
        self.client
            .call(method::BOTS_GET, params! {"bot" => bot})
            .await
    }

    /// Sets the features a bot has enabled.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn set_features(
        &self,
        bot: &PeerAddress,
        features: &[BotFeature],
    ) -> Result<BotInfo> {
        self.client
            .call(
                method::BOTS_UPDATE,
                params! {"bot" => bot, "features" => features},
            )
            .await
    }

    /// Sets a bot's commands.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn set_commands(
        &self,
        bot: &PeerAddress,
        commands: &[BotCommand],
    ) -> Result<BotProfile> {
        self.client
            .call(
                method::BOTS_SET_COMMANDS,
                params! {"bot" => bot, "commands" => commands},
            )
            .await
    }

    /// Sets what a bot asks for; its owner or the bot itself may. It gives the bot nothing. Clients offer it when the bot
    /// is added to a space or trusted.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn set_requirements(
        &self,
        bot: &PeerAddress,
        requirements: &BotRequirements,
    ) -> Result<BotProfile> {
        self.client
            .call(
                method::BOTS_SET_REQUIREMENTS,
                params! {"bot" => bot, "requirements" => requirements},
            )
            .await
    }

    /// Keeps a picture this bot shows with an alias ([`Alias::with_picture`](crate::objects::Alias::with_picture)). The
    /// same image gives the same picture, so it may be put again. [`Pictures::prepare_alias`] makes one from any image.
    ///
    /// # Errors
    ///
    /// Fails with `PICTURE_INVALID`, before anything is sent, when the image is not a still JPEG XL codestream within the
    /// bounds of alias pictures, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    ///
    /// [`Pictures::prepare_alias`]: crate::client::Pictures::prepare_alias
    pub async fn put_picture(&self, image: &[u8]) -> Result<Picture> {
        if let Some(problem) = check_alias_image(image) {
            return Err(refusal(problem));
        }
        self.client
            .call(
                method::BOTS_PUT_PICTURE,
                params! {"image" => Bytes(image.to_vec())},
            )
            .await
    }

    /// Issues another key (session) of a bot.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn issue_key(&self, bot: &PeerAddress) -> Result<BotKey> {
        self.client
            .call(method::BOTS_ISSUE_KEY, params! {"bot" => bot})
            .await
    }

    /// Revokes a bot's key.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn revoke_key(&self, bot: &PeerAddress, session_key: &TypedKey) -> Result<bool> {
        Ok(self
            .client
            .call::<Option<bool>>(
                method::BOTS_REVOKE_KEY,
                params! {"bot" => bot, "session_key" => session_key},
            )
            .await?
            == Some(true))
    }

    /// Presses a button of a bot's content. The press goes to the bot's own server, as this account, and only ever to
    /// the content's verified author, so pass the signer the client verified, never an alias or an address the content
    /// names. Mail names only the message, a direct chat its `chat_uuid`, and a public group chat or board its `space`.
    /// A chat message or board item also names the `content_sha256` its author signed, of the newest edit.
    /// A host's presses reach its server's plugins.
    ///
    /// Returns true once the bot's server took it, whatever the bot makes of it.
    ///
    /// # Errors
    ///
    /// Fails when `bot` is neither a bot nor a host, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn press(
        &self,
        bot: &PeerAddress,
        action: &str,
        message_uuid: &Uuid,
        chat_uuid: Option<&Uuid>,
        space: Option<&str>,
        content_sha256: Option<&Bytes>,
    ) -> Result<bool> {
        if !bot.is_bot() && !bot.is_host() {
            return Err(Error::invalid(
                "Only the buttons of bots and hosts are pressed",
            ));
        }
        Ok(self
            .client
            .for_domain(bot.domain())
            .await?
            .call::<Option<bool>>(
                method::BOTS_PRESS,
                params! {"bot" => bot, "action" => action, "message_uuid" => message_uuid,
                "chat_uuid" => chat_uuid, "space" => space, "content_sha256" => content_sha256},
            )
            .await?
            == Some(true))
    }

    /// Deletes a bot.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn delete(&self, bot: &PeerAddress) -> Result<bool> {
        Ok(self
            .client
            .call::<Option<bool>>(method::BOTS_DELETE, params! {"bot" => bot})
            .await?
            == Some(true))
    }

    /// The session identity a bot key signs in with.
    ///
    /// # Errors
    ///
    /// Fails when the key's seeds are not valid.
    pub fn identity(key: &BotKey) -> Result<SessionIdentity> {
        Ok(SessionIdentity {
            address: key.address.clone(),
            signing_key: SigningKeyPair::from_private_string(&key.signing_key)?,
            kex_key: KexKeyPair::from_private_string(&key.kex_key)?,
        })
    }

    /// A bot key as an `.sbkey` file.
    ///
    /// # Errors
    ///
    /// Fails when the file does not encode, or the password is empty.
    pub fn export(key: &BotKey, passphrase: Option<&str>) -> Result<Vec<u8>> {
        encode_key_file(key_type::BOT, key, passphrase)
    }

    /// Reads a bot key file.
    ///
    /// # Errors
    ///
    /// Fails when the bytes are not a bot key file or do not open with the password.
    pub fn load(bytes: &[u8], passphrase: Option<&str>) -> Result<BotKey> {
        decode_key_file(bytes, key_type::BOT, passphrase)
    }
}
