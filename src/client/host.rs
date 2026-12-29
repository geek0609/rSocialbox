//! Server-to-server calls a host session makes on another server (deliveries on behalf of its accounts).

use crate::error::Result;
use crate::objects::{
    Delivery, DeliveryResult, DirectChatResult, DirectDelivery, DirectSignal, P2pDelivery,
    PeerAddress, TrustGrant,
};
use crate::protocol::method;
use crate::{SocialboxClient, params};
use uuid::Uuid;

/// The host methods of a client signed in as a host.
#[derive(Debug, Clone, Copy)]
pub struct Host<'a> {
    pub(crate) client: &'a SocialboxClient,
}

impl Host<'_> {
    /// `inboxDeliver`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn inbox_deliver(&self, deliveries: &[Delivery]) -> Result<Vec<DeliveryResult>> {
        Ok(self
            .client
            .call::<Option<Vec<DeliveryResult>>>(
                method::INBOX_DELIVER,
                params! {"deliveries" => deliveries},
            )
            .await?
            .unwrap_or_default())
    }

    /// `chatsDeliver`: direct chat envelopes for the recipients' server.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn chats_deliver(
        &self,
        deliveries: &[DirectDelivery],
    ) -> Result<Vec<DirectChatResult>> {
        Ok(self
            .client
            .call::<Option<Vec<DirectChatResult>>>(
                method::CHATS_DELIVER,
                params! {"deliveries" => deliveries},
            )
            .await?
            .unwrap_or_default())
    }

    /// `chatsDeliverSignal`: sealed typing signals the recipients' server pushes without storing.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn chats_deliver_signal(&self, signals: &[DirectSignal]) -> Result<bool> {
        Ok(self
            .client
            .call::<Option<bool>>(method::CHATS_DELIVER_SIGNAL, params! {"signals" => signals})
            .await?
            == Some(true))
    }

    /// `p2pDeliverSignals`: direct chats' call envelopes for accounts of the receiving server, at most
    /// `P2pDelivery::MAX_PER_CALL`. True once handed over, also when recipients drop them.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn p2p_deliver_signals(&self, deliveries: &[P2pDelivery]) -> Result<bool> {
        Ok(self
            .client
            .call::<Option<bool>>(
                method::P2P_DELIVER_SIGNALS,
                params! {"deliveries" => deliveries},
            )
            .await?
            == Some(true))
    }

    /// `chatsAdmitDirect`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn chats_admit_direct(
        &self,
        recipient: &PeerAddress,
        sender: &PeerAddress,
        chat_uuid: &Uuid,
        alias_key: Option<&str>,
        grant: Option<&TrustGrant>,
    ) -> Result<bool> {
        let params = params! {"recipient" => recipient, "sender" => sender, "chat_uuid" => chat_uuid, "alias_key" => alias_key, "grant" => grant};
        Ok(self
            .client
            .call::<Option<bool>>(method::CHATS_ADMIT_DIRECT, params)
            .await?
            == Some(true))
    }
}
