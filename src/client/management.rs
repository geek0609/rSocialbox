//! Management (the management function set): a server's local administrators manage accounts, spaces and reports. The
//! server offers it only to sessions of its administrators.

use crate::encoding::{LpReader, LpWriter};
use crate::error::{Error, Result, VerificationReason};
use crate::objects::{
    AccountSession, HostKeyFingerprint, InformationFieldName, ManagementAccountInfo,
    ManagementAdministrator, ManagementBlockEntry, ManagementHostKeys, ManagementInvitationEntry,
    ManagementLogEntry, ManagementPermission, ManagementReportEntry, ManagementReportInfo,
    ManagementServerInfo, ManagementSpaceInfo, ManagementStatus, Page, PeerAddress, SpaceAddress,
    StandingStatus,
};
use crate::protocol::method;
use crate::{SocialboxClient, params};
use uuid::Uuid;

/// The `management` methods, for sessions that may manage the server.
#[derive(Debug, Clone, Copy)]
pub struct Management<'a> {
    pub(crate) client: &'a SocialboxClient,
    pub(crate) reason: Option<&'a str>,
}

const LOG_COLLECTION: &str = "management.log";
const LOG_NEWEST: &str = "newest";

impl<'a> Management<'a> {
    /// The same methods, giving `reason` for what they change: the log keeps it, and whoever it concerns reads it.
    #[must_use]
    pub fn because(self, reason: &'a str) -> Self {
        Self {
            reason: Some(reason),
            ..self
        }
    }

    /// Whether this session may manage the server.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn is_available(&self) -> Result<bool> {
        Ok(self
            .client
            .get_allowed_methods()
            .await?
            .contains_key("management"))
    }

    /// `managementGetServer`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn get_server(&self) -> Result<ManagementServerInfo> {
        self.client
            .call(method::MANAGEMENT_GET_SERVER, params! {})
            .await
    }

    /// `managementListAccounts`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn list_accounts(
        &self,
        query: Option<&str>,
        status: Option<StandingStatus>,
        page: i32,
    ) -> Result<Page<ManagementAccountInfo>> {
        self.client
            .call(
                method::MANAGEMENT_LIST_ACCOUNTS,
                params! {"query" => query, "status" => status, "page" => page},
            )
            .await
    }

    /// `managementGetAccount`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn get_account(&self, account: &PeerAddress) -> Result<ManagementAccountInfo> {
        self.client
            .call(
                method::MANAGEMENT_GET_ACCOUNT,
                params! {"account" => account},
            )
            .await
    }

    /// `managementListSessions`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn list_sessions(&self, account: &PeerAddress) -> Result<Vec<AccountSession>> {
        self.client
            .call(
                method::MANAGEMENT_LIST_SESSIONS,
                params! {"account" => account},
            )
            .await
    }

    /// `managementCloseSessions`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn close_sessions(&self, account: &PeerAddress) -> Result<bool> {
        self.client
            .call_bool(
                method::MANAGEMENT_CLOSE_SESSIONS,
                params! {"account" => account, "reason" => self.reason},
            )
            .await
    }

    /// `managementSetAccountStatus`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn set_account_status(
        &self,
        account: &PeerAddress,
        status: StandingStatus,
    ) -> Result<bool> {
        self.client
            .call_bool(
                method::MANAGEMENT_SET_ACCOUNT_STATUS,
                params! {"account" => account, "status" => status, "reason" => self.reason},
            )
            .await
    }

    /// `managementDeleteAccount`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn delete_account(&self, account: &PeerAddress) -> Result<bool> {
        self.client
            .call_bool(
                method::MANAGEMENT_DELETE_ACCOUNT,
                params! {"account" => account, "reason" => self.reason},
            )
            .await
    }

    /// `managementSetVerified`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn set_verified(&self, account: &PeerAddress, verified: bool) -> Result<bool> {
        self.client
            .call_bool(
                method::MANAGEMENT_SET_VERIFIED,
                params! {"account" => account, "verified" => verified, "reason" => self.reason},
            )
            .await
    }

    /// `managementDeleteInformationField`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn delete_information_field(
        &self,
        account: &PeerAddress,
        field: InformationFieldName,
    ) -> Result<bool> {
        self.client
            .call_bool(
                method::MANAGEMENT_DELETE_INFORMATION_FIELD,
                params! {"account" => account, "field" => field, "reason" => self.reason},
            )
            .await
    }

    /// `managementDeletePicture`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn delete_picture(&self, account: &PeerAddress) -> Result<bool> {
        self.client
            .call_bool(
                method::MANAGEMENT_DELETE_PICTURE,
                params! {"account" => account, "reason" => self.reason},
            )
            .await
    }

    /// `managementTransferBot`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn transfer_bot(&self, bot: &PeerAddress, owner: &PeerAddress) -> Result<bool> {
        self.client
            .call_bool(
                method::MANAGEMENT_TRANSFER_BOT,
                params! {"bot" => bot, "owner" => owner, "reason" => self.reason},
            )
            .await
    }

    /// `managementListSpaces`: `kind` is the function set (`boards` or `chats`).
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn list_spaces(
        &self,
        kind: &str,
        private_spaces: bool,
        query: Option<&str>,
        page: i32,
    ) -> Result<Page<ManagementSpaceInfo>> {
        self.client
            .call(method::MANAGEMENT_LIST_SPACES, params! {"type" => kind, "private_spaces" => private_spaces, "query" => query, "page" => page})
            .await
    }

    /// `managementWithholdSpace`: the space's log stays, its content is gone.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn withhold_space(&self, space: &SpaceAddress) -> Result<bool> {
        self.client
            .call_bool(
                method::MANAGEMENT_WITHHOLD_SPACE,
                params! {"space" => space, "reason" => self.reason},
            )
            .await
    }

    /// `managementWithholdItem`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn withhold_item(&self, space: &SpaceAddress, item_uuid: Uuid) -> Result<bool> {
        self.client
            .call_bool(
                method::MANAGEMENT_WITHHOLD_ITEM,
                params! {"space" => space, "item_uuid" => item_uuid, "reason" => self.reason},
            )
            .await
    }

    /// `managementListReports`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn list_reports(&self, page: i32) -> Result<Page<ManagementReportInfo>> {
        self.client
            .call(method::MANAGEMENT_LIST_REPORTS, params! {"page" => page})
            .await
    }

    /// `managementGetReports`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn get_reports(&self, subject: &str) -> Result<Vec<ManagementReportEntry>> {
        self.client
            .call(
                method::MANAGEMENT_GET_REPORTS,
                params! {"subject" => subject},
            )
            .await
    }

    /// `managementDeleteReports`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn delete_reports(&self, subject: &str) -> Result<bool> {
        self.client
            .call_bool(
                method::MANAGEMENT_DELETE_REPORTS,
                params! {"subject" => subject},
            )
            .await
    }

    /// `managementListLog`, newest first: what administrators did, by `actor`, to `target` or with `method` when given.
    /// The first page also checks that the log only grew since the account looked last.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or with a
    /// verification error when the server changed its log after the fact.
    pub async fn list_log(
        &self,
        actor: Option<&PeerAddress>,
        target: Option<&str>,
        method: Option<&str>,
        page: i32,
    ) -> Result<Page<ManagementLogEntry>> {
        if page <= 1 {
            self.check_log().await?;
        }
        let listed = self.fetch_log(actor, target, method, page).await?;
        if !listed
            .items
            .iter()
            .all(|e| e.is_intact(self.client.domain()))
        {
            return Err(broken());
        }
        Ok(listed)
    }

    async fn fetch_log(
        &self,
        actor: Option<&PeerAddress>,
        target: Option<&str>,
        method: Option<&str>,
        page: i32,
    ) -> Result<Page<ManagementLogEntry>> {
        self.client
            .call(
                method::MANAGEMENT_LIST_LOG,
                params! {"actor" => actor, "target" => target, "method" => method, "page" => page},
            )
            .await
    }

    async fn check_log(&self) -> Result<()> {
        // an operator session has no account to remember by
        let remembers = self.client.address().is_some_and(|a| !a.is_host());
        let known = match remembers {
            true => self.client.sync().get(LOG_COLLECTION, LOG_NEWEST).await?,
            false => None,
        };
        let known = match &known {
            Some(mark) => {
                let mut reader = LpReader::new(mark);
                (reader.int()?, reader.lp()?.to_vec())
            }
            None => (0, vec![0; 32]),
        };
        let mut checker = LogChecker::new(self.client.domain(), known);
        for page in 1.. {
            let fetched = self.fetch_log(None, None, None, page).await?;
            if checker.take(fetched.items)? || !fetched.more {
                break;
            }
        }
        if let Some(newest) = checker.finish()?
            && remembers
        {
            let mark = LpWriter::new().int(newest.seq).lp(&newest.hash).finish();
            self.client
                .sync()
                .put(LOG_COLLECTION, LOG_NEWEST, mark)
                .await?;
        }
        Ok(())
    }

    /// `managementBlock`: refuses an account of another domain, or a whole domain as its host. `false` when it was
    /// blocked already.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn block(&self, subject: &PeerAddress, note: Option<&str>) -> Result<bool> {
        self.client
            .call_bool(
                method::MANAGEMENT_BLOCK,
                params! {"subject" => subject, "note" => note},
            )
            .await
    }

    /// `managementUnblock`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn unblock(&self, subject: &PeerAddress) -> Result<bool> {
        self.client
            .call_bool(method::MANAGEMENT_UNBLOCK, params! {"subject" => subject})
            .await
    }

    /// `managementListBlocks`, newest first.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn list_blocks(&self, page: i32) -> Result<Page<ManagementBlockEntry>> {
        self.client
            .call(method::MANAGEMENT_LIST_BLOCKS, params! {"page" => page})
            .await
    }

    /// `managementPromote`: makes an account an administrator with these permissions, or changes them.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn promote(
        &self,
        account: &PeerAddress,
        permissions: &[ManagementPermission],
    ) -> Result<bool> {
        self.client
            .call_bool(method::MANAGEMENT_PROMOTE, params! {"account" => account, "permissions" => permissions, "reason" => self.reason})
            .await
    }

    /// `managementDemote`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn demote(&self, account: &PeerAddress) -> Result<bool> {
        self.client
            .call_bool(
                method::MANAGEMENT_DEMOTE,
                params! {"account" => account, "reason" => self.reason},
            )
            .await
    }

    /// `managementListAdministrators`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn list_administrators(&self) -> Result<Vec<ManagementAdministrator>> {
        self.client
            .call(method::MANAGEMENT_LIST_ADMINISTRATORS, params! {})
            .await
    }

    /// `managementSetRegistration`: whether anybody may register, and who may invite (`operator`,
    /// `administrators` or `everyone`). `None` goes back to what the server is configured with.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn set_registration(
        &self,
        registration: Option<bool>,
        invitations: Option<&str>,
    ) -> Result<bool> {
        self.client
            .call_bool(
                method::MANAGEMENT_SET_REGISTRATION,
                params! {"registration" => registration, "invitations" => invitations},
            )
            .await
    }

    /// `managementListInvitations`: the open invitations of every account.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn list_invitations(&self, page: i32) -> Result<Page<ManagementInvitationEntry>> {
        self.client
            .call(
                method::MANAGEMENT_LIST_INVITATIONS,
                params! {"page" => page},
            )
            .await
    }

    /// `managementDeleteInvitation`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn delete_invitation(&self, invitation_uuid: Uuid) -> Result<bool> {
        self.client
            .call_bool(
                method::MANAGEMENT_DELETE_INVITATION,
                params! {"invitation_uuid" => invitation_uuid},
            )
            .await
    }

    /// `managementDeleteFactors`: removes second factors an account lost.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn delete_factors(
        &self,
        account: &PeerAddress,
        password: bool,
        otp: bool,
    ) -> Result<bool> {
        self.client
            .call_bool(method::MANAGEMENT_DELETE_FACTORS, params! {"account" => account, "password" => password, "otp" => otp, "reason" => self.reason})
            .await
    }

    /// `managementGetStatus`.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn get_status(&self) -> Result<ManagementStatus> {
        self.client
            .call(method::MANAGEMENT_GET_STATUS, params! {})
            .await
    }

    /// `managementGetHostKeys`: the host keys the server knows of a domain, and those the domain publishes now.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn get_host_keys(&self, domain: &str) -> Result<ManagementHostKeys> {
        self.client
            .call(
                method::MANAGEMENT_GET_HOST_KEYS,
                params! {"domain" => domain},
            )
            .await
    }

    /// `managementAcceptHostKeys`: makes the server trust the keys a domain published after it lost its old ones.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn accept_host_keys(
        &self,
        domain: &str,
        keys: &[HostKeyFingerprint],
    ) -> Result<bool> {
        self.client
            .call_bool(
                method::MANAGEMENT_ACCEPT_HOST_KEYS,
                params! {"domain" => domain, "keys" => keys},
            )
            .await
    }

    /// `managementAnnounce`: notifies every account of the server.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn announce(&self, title: &str, text: &str) -> Result<bool> {
        self.client
            .call_bool(
                method::MANAGEMENT_ANNOUNCE,
                params! {"title" => title, "text" => text},
            )
            .await
    }
}

/// Follows the management log from its newest entry back to the newest one seen before.
struct LogChecker<'a> {
    domain: &'a str,
    known: (i64, Vec<u8>),
    newest: Option<ManagementLogEntry>,
    last: Option<ManagementLogEntry>,
}

impl<'a> LogChecker<'a> {
    fn new(domain: &'a str, known: (i64, Vec<u8>)) -> Self {
        Self {
            domain,
            known,
            newest: None,
            last: None,
        }
    }

    /// Takes the next older entries; true once they reach the known one.
    fn take(&mut self, entries: Vec<ManagementLogEntry>) -> Result<bool> {
        for entry in entries {
            // entries written meanwhile move the pages, so some come twice
            if self.last.as_ref().is_some_and(|last| entry.seq >= last.seq) {
                continue;
            }
            if !entry.is_intact(self.domain)
                || self.last.as_ref().is_some_and(|last| !last.follows(&entry))
            {
                return Err(broken());
            }
            self.newest.get_or_insert_with(|| entry.clone());
            let reached = entry.seq <= self.known.0;
            self.last = Some(entry);
            if reached {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The newest entry when there are new ones. Fails when the entries do not lead to the known one, or to the start.
    fn finish(self) -> Result<Option<ManagementLogEntry>> {
        let (seq, hash) = &self.known;
        let leads = match &self.last {
            None => *seq == 0,
            Some(last) if *seq == 0 => last.seq == 1 && last.previous.as_slice() == hash,
            Some(last) => last.seq == *seq && last.hash.as_slice() == hash,
        };
        if !leads {
            return Err(broken());
        }
        Ok(self.newest.filter(|newest| newest.seq > *seq))
    }
}

fn broken() -> Error {
    Error::verification(
        VerificationReason::Integrity,
        "the server's management log was changed after the fact",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log(length: i64, reason: &str) -> Vec<ManagementLogEntry> {
        let mut entries: Vec<ManagementLogEntry> = vec![];
        for seq in 1..=length {
            let mut entry = ManagementLogEntry {
                entry_uuid: Uuid::nil(),
                actor: PeerAddress::parse("alice@example.com").unwrap(),
                method: "managementBlock".into(),
                target: None,
                detail: None,
                created: seq,
                reason: Some(reason.into()),
                seq,
                previous: entries
                    .last()
                    .map_or_else(|| vec![0; 32].into(), |e| e.hash.clone()),
                hash: vec![].into(),
            };
            entry.hash = entry.compute_hash("example.com").to_vec().into();
            entries.push(entry);
        }
        entries.reverse();
        entries
    }

    fn check(entries: Vec<ManagementLogEntry>, known: (i64, Vec<u8>)) -> Result<Option<i64>> {
        let mut checker = LogChecker::new("example.com", known);
        for page in entries.chunks(2) {
            if checker.take(page.to_vec())? {
                break;
            }
        }
        Ok(checker.finish()?.map(|newest| newest.seq))
    }

    #[test]
    fn a_log_only_grows() {
        let start = || (0, vec![0; 32]);
        let entries = log(5, "spam");
        let known = |seq: usize| (seq as i64, entries[5 - seq].hash.to_vec());
        assert_eq!(check(entries.clone(), start()).unwrap(), Some(5));
        assert_eq!(check(entries.clone(), known(3)).unwrap(), Some(5));
        assert_eq!(check(entries.clone(), known(5)).unwrap(), None);
        assert_eq!(check(vec![], start()).unwrap(), None);
        assert!(check(entries[2..].to_vec(), known(5)).is_err(), "cut short");
        assert!(check(vec![], known(5)).is_err(), "emptied");
        assert!(check(log(5, "nothing"), known(3)).is_err(), "rewritten");
        assert!(
            check(entries[..4].to_vec(), start()).is_err(),
            "the start is missing"
        );
        let mut gap = entries.clone();
        gap.remove(2);
        assert!(check(gap, start()).is_err(), "an entry is missing");
        let mut changed = entries.clone();
        changed[1].reason = None;
        assert!(check(changed, start()).is_err(), "an entry was changed");
    }
}
