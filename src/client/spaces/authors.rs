//! Who wrote what a space holds: live sessions, deleted accounts and servers that do not answer.

use crate::BoxFuture;
use crate::client::SocialboxClient;
use crate::crypto::TypedKey;
use crate::error::Result;
use crate::locks::Lock;
use crate::objects::{
    AccountSession, AuthorStatus, PeerAddress, SpaceAddress, Standing, attest_time, attesting,
};
use crate::params;
use crate::protocol::{constant, method, now_ms};
use crate::verify::Signers;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex as StdMutex};

const MAX_GONE: usize = 1_024;
const GONE_TTL: i64 = 10 * 60_000;
const UNREACHABLE_TTL: i64 = 10_000;

pub(super) struct GoneSigner {
    pub(super) standings: Vec<Standing>,
    pub(super) before: i64,
    asked: i64,
}

/// What a client knows of the authors in its spaces.
#[derive(Default)]
pub(crate) struct AuthorsState {
    #[allow(clippy::type_complexity)]
    pub(super) gone: StdMutex<(HashMap<String, Arc<GoneSigner>>, VecDeque<String>)>,
    pub(super) unreachable: StdMutex<HashMap<String, i64>>,
}

/// Resolves the authors of a space's content.
#[derive(Clone, Copy)]
pub(crate) struct Authors<'a> {
    pub(super) client: &'a SocialboxClient,
    pub(super) space: &'a SpaceAddress,
}

impl<'a> Authors<'a> {
    pub(crate) fn new(client: &'a SocialboxClient, space: &'a SpaceAddress) -> Self {
        Self { client, space }
    }

    /// Whether the account's log, or the standings of its deleted account, prove the session.
    pub(crate) async fn is_genuine_in(
        &self,
        author: &PeerAddress,
        signer: &TypedKey,
        time: i64,
    ) -> Result<bool> {
        let status = self.check(author, signer, time, &[]).await?;
        Ok(status.is_some_and(AuthorStatus::is_proven))
    }

    /// What is known of an author, `None` when what it signed is refused.
    pub(crate) async fn author_in(
        &self,
        author: &PeerAddress,
        signer: &TypedKey,
        time: i64,
        carried: &[Standing],
    ) -> Result<Option<AuthorStatus>> {
        let check = self.check(author, signer, time, carried);
        unless_unreachable(self.client, author, check).await
    }

    pub(super) async fn check(
        &self,
        author: &PeerAddress,
        signer: &TypedKey,
        time: i64,
        carried: &[Standing],
    ) -> Result<Option<AuthorStatus>> {
        let contacts = self.client.contacts();
        let skew = constant::MAX_CLOCK_SKEW_MS;
        let key = format!("{}|{author}|{signer}", self.space);
        let gone = &self.client.inner.authors.gone;
        let known = gone.locked().0.get(&key).cloned();
        let known = known
            .filter(|k| time.saturating_sub(skew) < k.before && now_ms() - k.asked <= GONE_TTL);
        let known = match known {
            Some(known) => known,
            None => {
                if contacts
                    .signed_by_session(author, signer, time, true)
                    .await?
                {
                    return Ok(Some(AuthorStatus::Verified));
                }
                if let Some(taken) = contacts.compromised_session(author, signer).await? {
                    let possible =
                        taken.added <= time.saturating_add(skew) && time <= taken.revoked;
                    return Ok(possible.then_some(AuthorStatus::Unconfirmed));
                }
                let before = contacts.gone_before(author, Some(signer)).await?;
                if time.saturating_sub(skew) >= before {
                    return Ok(None);
                }
                let known = Arc::new(GoneSigner {
                    standings: if self.space.is_private() {
                        vec![]
                    } else {
                        self.fetch_standings(signer).await?
                    },
                    before,
                    asked: now_ms(),
                });
                let mut gone = gone.locked();
                if gone.0.insert(key.clone(), known.clone()).is_none() {
                    gone.1.push_back(key);
                }
                while gone.0.len() > MAX_GONE {
                    if let Some(oldest) = gone.1.pop_front() {
                        gone.0.remove(&oldest);
                    }
                }
                known
            }
        };
        let standings = if self.space.is_private() {
            carried
        } else {
            &known.standings
        };
        if was_session(self.client, standings, author, signer, time).await? {
            return Ok(Some(AuthorStatus::Deleted));
        }
        Ok((time < known.before).then_some(AuthorStatus::Unconfirmed))
    }

    async fn fetch_standings(&self, signer: &TypedKey) -> Result<Vec<Standing>> {
        let origin = self.client.for_domain(self.space.domain()).await?;
        let found = origin
            .call(
                method::SPACES_GET_STANDINGS,
                params! {"space" => self.space, "signers" => [signer]},
            )
            .await;
        match found {
            Err(e) if !e.is_transport_failure() => Ok(vec![]),
            found => found,
        }
    }
}

/// Answers `Unavailable` when the account's server does not answer, and for a while after without asking it again.
pub(crate) async fn unless_unreachable(
    client: &SocialboxClient,
    account: &PeerAddress,
    check: impl Future<Output = Result<Option<AuthorStatus>>>,
) -> Result<Option<AuthorStatus>> {
    let unreachable = &client.inner.authors.unreachable;
    let failed = unreachable.locked().get(account.domain()).copied();
    if failed.is_some_and(|at| now_ms() - at < UNREACHABLE_TTL) {
        return Ok(Some(AuthorStatus::Unavailable));
    }
    match check.await {
        Err(e) if e.is_transport_failure() => {
            unreachable
                .locked()
                .insert(account.domain().to_owned(), now_ms());
            Ok(Some(AuthorStatus::Unavailable))
        }
        checked => {
            unreachable.locked().remove(account.domain());
            checked
        }
    }
}

/// Whether standings that the account's server signed prove a session of the account at a time.
pub(crate) async fn was_session(
    client: &SocialboxClient,
    standings: &[Standing],
    account: &PeerAddress,
    signer: &TypedKey,
    time: i64,
) -> Result<bool> {
    let mut trusted = Vec::new();
    for standing in attesting(standings, account, signer) {
        match client
            .resolver()
            .was_trusted_key(account.domain(), &standing.host_key, standing.issued)
            .await
        {
            Ok(true) => trusted.push(standing),
            Err(e) if e.is_transport_failure() => return Err(e),
            _ => {}
        }
    }
    Ok(attest_time(trusted, time))
}

impl Signers for Authors<'_> {
    fn is_genuine<'b>(
        &'b self,
        account: &'b PeerAddress,
        signer: &'b TypedKey,
        time: i64,
        standing: Option<&'b Standing>,
    ) -> BoxFuture<'b, Result<bool>> {
        Box::pin(async move {
            let contacts = self.client.contacts();
            if contacts
                .signed_by_session(account, signer, time, true)
                .await?
            {
                return Ok(true);
            }
            let Some(standing) = standing else {
                return Ok(false);
            };
            let standings = std::slice::from_ref(standing);
            Ok(contacts.is_gone(account, signer, time).await?
                && was_session(self.client, standings, account, signer, time).await?)
        })
    }
    fn status_of<'b>(
        &'b self,
        account: &'b PeerAddress,
        signer: &'b TypedKey,
        time: i64,
        standings: &'b [Standing],
    ) -> BoxFuture<'b, Result<Option<AuthorStatus>>> {
        Box::pin(self.author_in(account, signer, time, standings))
    }
    fn compromised<'b>(
        &'b self,
        account: &'b PeerAddress,
        signer: &'b TypedKey,
    ) -> BoxFuture<'b, Result<Option<AccountSession>>> {
        Box::pin(async move {
            self.client
                .contacts()
                .compromised_session(account, signer)
                .await
        })
    }
}
