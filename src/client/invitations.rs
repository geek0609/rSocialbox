//! Invitations: how accounts register on a server with registration off.

use crate::error::Result;
use crate::objects::{Invitation, InvitationAllowance, InvitationCreated};
use crate::protocol::method;
use crate::{SocialboxClient, params};
use uuid::Uuid;

/// The account's own invitations. The server decides who may create any.
#[derive(Debug, Clone, Copy)]
pub struct Invitations<'a> {
    pub(crate) client: &'a SocialboxClient,
}

impl Invitations<'_> {
    /// `invitationsCreate`: `max_uses` is how many accounts may register with it (`None` for 1, 0 for any number), and
    /// `expires` when its code stops working in milliseconds (`None` for the server's lifetime, 0 for never). The code
    /// is shown only here.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn create(
        &self,
        max_uses: Option<i64>,
        expires: Option<i64>,
    ) -> Result<InvitationCreated> {
        self.client
            .call(
                method::INVITATIONS_CREATE,
                params! {"max_uses" => max_uses, "expires" => expires},
            )
            .await
    }

    /// `invitationsList`, newest first.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn list(&self) -> Result<Vec<Invitation>> {
        self.client.call(method::INVITATIONS_LIST, params! {}).await
    }

    /// `invitationsDelete`, which ends its code.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn delete(&self, invitation_uuid: Uuid) -> Result<bool> {
        self.client
            .call_bool(
                method::INVITATIONS_DELETE,
                params! {"invitation_uuid" => invitation_uuid},
            )
            .await
    }

    /// `invitationsGetAllowance`: whether the account may invite now, and within which limits.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn get_allowance(&self) -> Result<InvitationAllowance> {
        self.client
            .call(method::INVITATIONS_GET_ALLOWANCE, params! {})
            .await
    }
}
