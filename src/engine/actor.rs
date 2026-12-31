//! One client's actor: a task that owns the client's state and serves its requests one at a time. Network work runs in
//! spawned tasks that post their results back to the actor's inbox, so the state needs no locks.

use super::Shared;
use super::api::{AccountState, ClientId, Object, Parameters, Request, RequestId, Response};
use super::messaging::Messaging;
use super::store::Store;
use crate::client::{ChallengeHandler, RecoveryCode, StreamUpdate, UpdateStream};
use crate::crypto::TypedKey;
use crate::encoding::Value;
use crate::files::IdentityFile;
use crate::locks::Lock;
use crate::objects::{Challenge, PeerAddress};
use crate::{BoxFuture, Builder, Error, Result, SocialboxClient};
use std::future::Future;
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};

pub(crate) enum Message {
    Request(RequestId, Request),
    Finished(RequestId, Box<Result<Object>>),
    SignedIn(RequestId, Result<(SocialboxClient, Option<String>)>),
    Challenge(Challenge, oneshot::Sender<Option<String>>),
    ChallengeAnswered(bool),
    Closed(RequestId, Result<()>),
}

/// Asks the app through the actor, which pushes the challenge as an update.
struct Challenges(mpsc::UnboundedSender<Message>);

impl ChallengeHandler for Challenges {
    fn answer<'a>(&'a self, challenge: &'a Challenge) -> BoxFuture<'a, Option<String>> {
        Box::pin(async move {
            let (answer, answered) = oneshot::channel();
            self.0
                .send(Message::Challenge(challenge.clone(), answer))
                .ok()?;
            answered.await.ok().flatten()
        })
    }

    fn on_result(&self, _challenge: &Challenge, accepted: bool) {
        let _ = self.0.send(Message::ChallengeAnswered(accepted));
    }
}

pub(crate) struct Actor {
    id: ClientId,
    shared: Arc<Shared>,
    inbox: mpsc::UnboundedSender<Message>,
    state: AccountState,
    parameters: Option<Parameters>,
    store: Option<Arc<Store>>,
    client: Option<SocialboxClient>,
    messaging: Option<Arc<Messaging>>,
    updates: Option<UpdateStream>,
    connecting: Option<PeerAddress>,
    challenge: Option<oneshot::Sender<Option<String>>>,
}

impl Actor {
    pub(crate) fn new(
        id: ClientId,
        shared: Arc<Shared>,
        inbox: mpsc::UnboundedSender<Message>,
    ) -> Self {
        Self {
            id,
            shared,
            inbox,
            state: AccountState::WaitParameters,
            parameters: None,
            store: None,
            client: None,
            messaging: None,
            updates: None,
            connecting: None,
            challenge: None,
        }
    }

    pub(crate) async fn run(mut self, mut messages: mpsc::UnboundedReceiver<Message>) {
        self.update(Object::UpdateAccountState {
            state: self.state.clone(),
        });
        loop {
            tokio::select! {
                message = messages.recv() => match message {
                    Some(message) => self.handle(message),
                    None => break,
                },
                update = next_update(&mut self.updates) => self.stream_update(update),
            }
            if self.state == AccountState::Closed {
                break;
            }
        }
        self.shared.clients.locked().remove(&self.id);
    }

    fn respond(&self, request_id: RequestId, object: Object) {
        let _ = self.shared.responses.send(Response {
            client_id: self.id,
            request_id,
            object,
        });
    }

    fn update(&self, object: Object) {
        self.respond(0, object);
    }

    fn set_state(&mut self, state: AccountState) {
        if self.state != state {
            self.state = state.clone();
            self.update(Object::UpdateAccountState { state });
        }
    }

    /// Runs network work off the actor; its result comes back as [`Message::Finished`].
    fn spawn(
        &self,
        request_id: RequestId,
        work: impl Future<Output = Result<Object>> + Send + 'static,
    ) {
        let inbox = self.inbox.clone();
        tokio::spawn(async move {
            let _ = inbox.send(Message::Finished(request_id, Box::new(work.await)));
        });
    }

    fn handle(&mut self, message: Message) {
        match message {
            Message::Request(id, request) => {
                if let Err(e) = self.request(id, request) {
                    self.respond(id, Object::error(&e));
                }
            }
            Message::Finished(id, result) => {
                self.respond(id, result.unwrap_or_else(|e| Object::error(&e)))
            }
            Message::SignedIn(id, result) => self.signed_in(id, result),
            Message::Challenge(challenge, answer) => {
                self.challenge = Some(answer);
                self.set_state(AccountState::WaitChallenge { challenge });
            }
            Message::ChallengeAnswered(accepted) => {
                self.update(Object::UpdateChallengeAnswered { accepted })
            }
            Message::Closed(id, result) => match result {
                Ok(()) => {
                    self.respond(id, Object::Ok);
                    self.set_state(AccountState::Closed);
                }
                Err(e) => self.respond(id, Object::error(&e)),
            },
        }
    }

    fn stream_update(&mut self, update: Option<StreamUpdate>) {
        match update {
            Some(StreamUpdate::Page(page)) => self.update(Object::UpdatePage(page)),
            Some(StreamUpdate::Event(event)) => self.update(Object::UpdateEvent { event }),
            Some(StreamUpdate::Reset(stream)) => self.update(Object::UpdateStreamReset { stream }),
            None => self.updates = None,
        }
    }

    fn store(&self) -> Result<Arc<Store>> {
        self.store
            .clone()
            .ok_or_else(|| Error::invalid("send setParameters first"))
    }

    fn client(&self) -> Result<SocialboxClient> {
        self.client
            .clone()
            .ok_or_else(|| Error::invalid("no account is signed in"))
    }

    /// Runs work on the account's mail and chats as [`Self::spawn`] does.
    fn message<F>(
        &self,
        request_id: RequestId,
        work: impl FnOnce(Arc<Messaging>) -> F,
    ) -> Result<()>
    where
        F: Future<Output = Result<Object>> + Send + 'static,
    {
        let messaging = self
            .messaging
            .clone()
            .ok_or_else(|| Error::invalid("no account is signed in"))?;
        self.spawn(request_id, work(messaging));
        Ok(())
    }

    fn request(&mut self, id: RequestId, request: Request) -> Result<()> {
        match request {
            Request::SetParameters(parameters) => {
                if self.state != AccountState::WaitParameters {
                    return Err(Error::invalid("the parameters are already set"));
                }
                self.store = Some(
                    self.shared
                        .open_store(&parameters.data_directory, &parameters.device_key)?,
                );
                self.parameters = Some(parameters);
                self.respond(id, Object::Ok);
                self.set_state(AccountState::WaitAccount);
            }
            Request::ListAccounts => self.respond(
                id,
                Object::Accounts {
                    accounts: self.store()?.accounts(),
                },
            ),
            Request::GetConnectionSettings => self.respond(
                id,
                Object::ConnectionSettings {
                    settings: self.store()?.connection(),
                },
            ),
            Request::SetConnectionSettings { settings } => {
                self.store()?.set_connection(settings)?;
                self.respond(id, Object::Ok);
            }
            Request::ProbeAddress { address } => {
                let (store, builder) = (self.store()?, self.builder()?);
                self.spawn(id, async move {
                    let probe = builder.probe(&address).await?;
                    Ok(Object::AddressProbe {
                        exists: probe.peer.is_some(),
                        display_name: probe
                            .peer
                            .as_ref()
                            .and_then(|p| p.display_name().map(str::to_owned)),
                        registration_open: probe.registration_open,
                        registration_invitation: probe.registration_invitation,
                        server: probe.host,
                        first_contact: probe.first_contact,
                        key_kept: store.has_identity(&address),
                    })
                });
            }
            Request::UseAccount { address } => {
                let store = self.store()?;
                let identity = store.kept_identity(&address)?;
                if !store.has_session(&address) && identity.is_none() {
                    return Err(Error::invalid(format!(
                        "the data directory keeps no session or account key for {address}"
                    )));
                }
                let builder = self.sign_in_start(&address)?;
                self.sign_in(id, async move {
                    if store.has_session(&address) {
                        match (store.resume(&address).await, identity.clone()) {
                            (Ok(client), _) => return Ok(client),
                            (Err(e), None) => return Err(e),
                            (Err(e), _) if e.is_transport_failure() => return Err(e),
                            // the session expired or was ended elsewhere: sign in again with the kept key
                            (Err(_), Some(_)) => {}
                        }
                    }
                    connect(&store, builder, identity.expect("checked above")).await
                });
            }
            Request::SignIn {
                identity,
                passphrase,
            } => {
                let identity = IdentityFile::from_bytes(&identity, passphrase.as_deref())?;
                let (store, builder) = (self.store()?, self.sign_in_start(&identity.address)?);
                self.sign_in(id, async move { connect(&store, builder, identity).await });
            }
            Request::NewRecoveryCode => self.respond(
                id,
                Object::RecoveryCode {
                    code: RecoveryCode::generate().to_string(),
                },
            ),
            Request::CreateAccount {
                address,
                recovery_code,
            } => {
                let recovery = RecoveryCode::parse(&recovery_code)?.public_key();
                let (store, builder) = (self.store()?, self.sign_in_start(&address)?);
                self.sign_in(id, async move {
                    create_account(&store, builder, address, recovery).await
                });
            }
            Request::AnswerChallenge { answer } => {
                let challenge = self
                    .challenge
                    .take()
                    .ok_or_else(|| Error::invalid("no challenge is pending"))?;
                let _ = challenge.send(answer);
                if let AccountState::WaitChallenge { .. } = self.state {
                    // the address is the one being signed in; Connecting keeps it for the app
                    let address = self.connecting.clone();
                    if let Some(address) = address {
                        self.set_state(AccountState::Connecting { address });
                    }
                }
                self.respond(id, Object::Ok);
            }
            Request::GetMe => {
                let client = self.client()?;
                self.spawn(
                    id,
                    async move { Ok(Object::Peer(client.get_self().await?)) },
                );
            }
            Request::ExportIdentity { passphrase } => {
                let address = self
                    .client()?
                    .address()
                    .cloned()
                    .ok_or_else(|| Error::invalid("the session isn't signed in"))?;
                let identity = self.store()?.kept_identity(&address)?.ok_or_else(|| {
                    Error::invalid(format!(
                        "the data directory keeps no account key for {address}"
                    ))
                })?;
                self.respond(
                    id,
                    Object::File {
                        data: identity.export(passphrase.as_deref())?.into(),
                    },
                );
            }
            Request::CallMethod { method, arguments } => {
                let client = self.client()?;
                self.spawn(id, async move {
                    let value = client
                        .call_value(&method, arguments.unwrap_or(Value::Nil), None)
                        .await?;
                    Ok(Object::MethodResult { value })
                });
            }
            Request::FollowUpdates { streams } => {
                let client = self.client()?;
                let streams: Vec<_> = match streams {
                    Some(streams) => streams.into_iter().map(|s| (s.stream, s.after)).collect(),
                    None => UpdateStream::own_streams(&client)
                        .into_iter()
                        .map(|stream| (stream, None))
                        .collect(),
                };
                self.updates = (!streams.is_empty()).then(|| UpdateStream::start(&client, streams));
                self.respond(id, Object::Ok);
            }
            Request::SyncMail => self.message(id, async move |m| m.sync_mail().await)?,
            Request::ListMail => self.message(id, async move |m| m.list_mail().await)?,
            Request::OpenMail { delivery_uuid } => {
                self.message(id, async move |m| m.open_mail(delivery_uuid).await)?;
            }
            Request::SendMail { draft } => {
                self.message(id, async move |m| m.send_mail(&draft).await)?;
            }
            Request::AnswerChatInvitation {
                delivery_uuid,
                accept,
            } => self.message(id, async move |m| {
                m.answer_invitation(delivery_uuid, accept).await
            })?,
            Request::StartDirectChat { peer } => {
                self.message(id, async move |m| m.start_direct(&peer).await)?;
            }
            Request::ListDirectChats => self.message(id, async move |m| m.list_direct().await)?,
            Request::GetDirectChat { chat_uuid } => {
                self.message(id, async move |m| m.get_direct(chat_uuid).await)?;
            }
            Request::SyncDirectChats => self.message(id, async move |m| m.sync_direct().await)?,
            Request::SendDirectMessage {
                chat_uuid,
                content,
                reply_to,
            } => self.message(id, async move |m| {
                m.send_direct(chat_uuid, *content, reply_to).await
            })?,
            Request::LogOut => {
                let (client, store) = (self.client()?, self.store()?);
                if let Some(address) = client.address() {
                    store.forget_session(address)?;
                }
                self.client = None;
                self.updates = None;
                let messaging = self.messaging.take();
                self.set_state(AccountState::WaitAccount);
                self.spawn(id, async move {
                    let kept = match messaging {
                        Some(messaging) => messaging.close().await,
                        None => Ok(()),
                    };
                    let result = client.close_session().await;
                    client.close();
                    result.and(kept).map(|()| Object::Ok)
                });
            }
            Request::RemoveAccount { address } => {
                if self.client.as_ref().and_then(|c| c.address()) == Some(&address)
                    || self.connecting.as_ref() == Some(&address)
                {
                    return Err(Error::invalid("log out of the account before removing it"));
                }
                self.store()?.forget(&address)?;
                self.respond(id, Object::Ok);
            }
            Request::Close => {
                self.updates = None;
                if let Some(client) = self.client.take() {
                    let saved = self.store().and_then(|s| s.update_session(&client));
                    let messaging = self.messaging.take();
                    let inbox = self.inbox.clone();
                    tokio::spawn(async move {
                        let kept = match messaging {
                            Some(messaging) => messaging.close().await,
                            None => Ok(()),
                        };
                        client.close();
                        let _ = inbox.send(Message::Closed(id, saved.and(kept)));
                    });
                } else {
                    self.respond(id, Object::Ok);
                    self.set_state(AccountState::Closed);
                }
            }
        }
        Ok(())
    }

    fn builder(&self) -> Result<Builder> {
        let parameters = self
            .parameters
            .as_ref()
            .ok_or_else(|| Error::invalid("send setParameters first"))?;
        self.store()?
            .builder(&parameters.client_name, &parameters.client_version)
    }

    /// Checks a sign-in may start, moves to Connecting and returns a builder that asks challenges through the actor.
    fn sign_in_start(&mut self, address: &PeerAddress) -> Result<Builder> {
        if self.state != AccountState::WaitAccount {
            return Err(Error::invalid(
                "an account is already signed in or signing in",
            ));
        }
        let builder = self
            .builder()?
            .challenge_handler(Arc::new(Challenges(self.inbox.clone())));
        self.connecting = Some(address.clone());
        self.set_state(AccountState::Connecting {
            address: address.clone(),
        });
        Ok(builder)
    }

    fn sign_in(
        &self,
        request_id: RequestId,
        work: impl Future<Output = Result<SocialboxClient>> + Send + 'static,
    ) {
        let inbox = self.inbox.clone();
        tokio::spawn(async move {
            let result = match work.await {
                Ok(client) => {
                    let name = client
                        .get_self()
                        .await
                        .ok()
                        .and_then(|p| p.display_name().map(str::to_owned));
                    Ok((client, name))
                }
                Err(e) => Err(e),
            };
            let _ = inbox.send(Message::SignedIn(request_id, result));
        });
    }

    fn signed_in(&mut self, id: RequestId, result: Result<(SocialboxClient, Option<String>)>) {
        self.connecting = None;
        self.challenge = None;
        match result
            .and_then(|(client, name)| self.store()?.save_session(&client, name).map(|_| client))
        {
            Ok(client) => {
                let address = client
                    .address()
                    .cloned()
                    .expect("a signed-in client has an address");
                if let Ok(store) = self.store() {
                    let directory = store.history_directory(&address);
                    self.messaging = Some(Arc::new(Messaging::new(client.clone(), directory)));
                }
                self.client = Some(client);
                self.respond(id, Object::Ok);
                self.set_state(AccountState::Ready { address });
            }
            Err(e) => {
                self.respond(id, Object::error(&e));
                self.set_state(AccountState::WaitAccount);
            }
        }
    }
}

/// The next update of the followed streams; waits forever when none are followed.
async fn next_update(updates: &mut Option<UpdateStream>) -> Option<StreamUpdate> {
    match updates {
        Some(updates) => updates.next().await,
        None => std::future::pending().await,
    }
}

/// Registers an account with a new key. The key is kept before the server sees it: when the answer to a registration is
/// lost, the account exists already, and nobody could use it without the key.
async fn create_account(
    store: &Store,
    builder: Builder,
    address: PeerAddress,
    recovery: TypedKey,
) -> Result<SocialboxClient> {
    let identity = match store.kept_identity(&address)? {
        Some(kept) => kept,
        None => {
            let made = IdentityFile::generate(address);
            store.keep_identity(&made)?;
            made
        }
    };
    let client = connect(store, builder.recovery_key(recovery.clone()), identity).await?;
    // the kept key may be of an attempt that did register it, with the code shown then
    match client.resolve_own_state().await {
        Ok(state) if state.recovery_key() == Some(&recovery) => Ok(client),
        other => {
            client.close();
            other?;
            Err(Error::invalid(
                "the account exists already, with another recovery code: sign in to it instead",
            ))
        }
    }
}

/// Signs in with an account key and keeps it (as the server last exported it) in the data directory.
async fn connect(
    store: &Store,
    builder: Builder,
    identity: IdentityFile,
) -> Result<SocialboxClient> {
    let client = builder.identity(identity.clone()).connect().await?;
    let identity = client
        .export_identity(identity.clone())
        .await
        .unwrap_or(identity);
    store.keep_identity(&identity)?;
    Ok(client)
}
