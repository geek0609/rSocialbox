//! Reports (the reports function set): an account tells a server's administrators about content or a host. Each report
//! goes to the domain that answers for what it names.

use crate::client::inbox::MailboxEntry;
use crate::encoding::Bytes;
use crate::error::{Error, Result, StandardError};
use crate::objects::{ChatMessage, SpaceAddress};
use crate::protocol::method;
use crate::{SocialboxClient, params};
use uuid::Uuid;

/// The `reports` methods.
#[derive(Debug, Clone, Copy)]
pub struct Reports<'a> {
    pub(crate) client: &'a SocialboxClient,
}

impl Reports<'_> {
    /// Reports an item of a board or a message of a chat to the space's origin.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn report_item(
        &self,
        space: &SpaceAddress,
        item_uuid: Uuid,
        reason: &str,
        note: Option<&str>,
    ) -> Result<()> {
        self.send(space.domain(), params! {"reason" => reason, "note" => note, "space" => space, "item_uuid" => item_uuid}).await
    }

    /// Reports mail to its sender's domain, as the exported message file.
    ///
    /// # Errors
    ///
    /// Fails when the message cannot be exported, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn report_mail(
        &self,
        entry: &MailboxEntry,
        reason: &str,
        note: Option<&str>,
    ) -> Result<()> {
        let stamp = entry.stamp.as_ref().ok_or_else(|| {
            Error::protocol(
                StandardError::RpcInvalidArguments,
                "Only mail that opened can be reported",
            )
        })?;
        let file = Bytes(
            self.client
                .inbox()
                .export_message(entry, false, None)
                .await?,
        );
        self.send(
            stamp.sender.domain(),
            params! {"reason" => reason, "note" => note, "mail" => file},
        )
        .await
    }

    /// Reports a chat message (and its encoded content) to its author's domain.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn report_message(
        &self,
        message: &ChatMessage,
        content: Option<&[u8]>,
        reason: &str,
        note: Option<&str>,
    ) -> Result<()> {
        let content = content.map(|c| Bytes(c.to_vec()));
        self.send(message.author.domain(), params! {"reason" => reason, "note" => note, "message" => message, "content" => content}).await
    }

    /// Reports a host (with mail it sent, when given) to this account's own server.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn report_host(
        &self,
        domain: &str,
        entry: Option<&MailboxEntry>,
        reason: &str,
        note: Option<&str>,
    ) -> Result<()> {
        let file = match entry {
            Some(e) if e.stamp.is_none() => {
                return Err(Error::protocol(
                    StandardError::RpcInvalidArguments,
                    "Only mail that opened can be reported",
                ));
            }
            Some(e) => Some(Bytes(
                self.client.inbox().export_message(e, false, None).await?,
            )),
            None => None,
        };
        self.send(
            self.client.domain(),
            params! {"reason" => reason, "note" => note, "host" => domain, "mail" => file},
        )
        .await
    }

    /// Reports a link to this account's own server.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn report_link(&self, link: &str, reason: &str, note: Option<&str>) -> Result<()> {
        self.send(
            self.client.domain(),
            params! {"reason" => reason, "note" => note, "link" => link},
        )
        .await
    }

    async fn send(&self, domain: &str, params: rmpv::Value) -> Result<()> {
        let target = self.client.for_domain(domain).await?;
        if !target.server().is_some_and(|s| s.info.supports("reports")) {
            return Err(Error::protocol(
                StandardError::FeatureDisabled,
                format!("{domain} does not take reports"),
            ));
        }
        target
            .call_bool(method::REPORTS_CREATE, params)
            .await
            .map(|_| ())
    }
}
