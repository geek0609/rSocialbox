//! A member's session with a private space.
//!
//! It covers proofs, sealed records, rekeys and epoch links, over an anonymous connection to the space's origin (the
//! origin never learns who reads).

use crate::client::SocialboxClient;
use crate::client::files::ContainerProver;
use crate::crypto::spaces as space_crypto;
use crate::crypto::{SealedKey, TypedKey};
use crate::encoding::{Bytes, Encoding, decode_typed, encode_typed};
use crate::error::{Error, Result, StandardError};
use crate::objects::{
    AccountLogHead, CursorPage, PeerAddress, Picture, RecordClass, SealedRecord, SpaceAddress,
    SpaceKeySlot, SpaceKeys, SpaceLogHead, SpacePermission, SpaceProof, SpaceSecrets, UsageEntry,
};
use crate::params;
use crate::protocol::{constant, method};
use crate::verify::{Opened, SpaceRecord, SpaceState};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use tokio::sync::Mutex;
use uuid::Uuid;

static GENERATIONS: AtomicI64 = AtomicI64::new(0);

fn next_generation() -> i64 {
    GENERATIONS.fetch_add(1, Ordering::Relaxed) + 1
}

struct State<R> {
    secrets: Vec<SpaceSecrets>,
    owner_secret: Option<Vec<u8>>,
    anonymous: Option<SocialboxClient>,
    records: HashMap<Uuid, Opened<R>>,
    ordered: Vec<Opened<R>>,
    pending: HashMap<i64, Vec<SealedRecord>>,
    generation: i64,
    cursor: i64,
    /// Epochs whose secrets came from a key slot, until the log confirms them.
    unproven: HashSet<i64>,
    /// Secrets sealed to this account beside an entry, not opened yet.
    beside: Vec<(i64, Uuid, SealedKey)>,
    given: Vec<(i64, Vec<u8>)>,
    heads: Vec<[u8; 32]>,
    offline: bool,
    kept: bool,
}

/// What a session has read of its space.
#[allow(
    missing_debug_implementations,
    reason = "holds opened content or secrets"
)]
pub struct SpaceRecords<R> {
    /// Changes whenever something other than new records at the end changed.
    pub generation: i64,
    /// The opened records, in order.
    pub opened: Vec<Opened<R>>,
    /// The hashes of the record stream, by position.
    pub heads: Vec<[u8; 32]>,
    /// Whether the origin did not answer the last read.
    pub offline: bool,
}

impl<R> State<R> {
    fn current(&self) -> SpaceSecrets {
        self.secrets
            .last()
            .cloned()
            .expect("a private space session holds at least one epoch")
    }

    fn add_secrets(&mut self, next: SpaceSecrets) {
        self.secrets.retain(|s| s.epoch != next.epoch);
        self.secrets.push(next);
        self.secrets.sort_by_key(|s| s.epoch);
        self.generation = next_generation();
    }
}

/// A member's session with a private space.
///
/// It covers proofs, sealed records, rekeys and epoch links, over an anonymous connection to the space's origin (the
/// origin never learns who reads).
pub struct PrivateSpaceSession<R> {
    space: SpaceAddress,
    nonce: Vec<u8>,
    account: SocialboxClient,
    state: Mutex<State<R>>,
}

impl<R> std::fmt::Debug for PrivateSpaceSession<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivateSpaceSession")
            .field("space", &self.space)
            .finish_non_exhaustive()
    }
}

impl<R: SpaceRecord> PrivateSpaceSession<R> {
    /// A session with a space whose secrets the account holds.
    ///
    /// # Errors
    ///
    /// Fails when the account holds no secrets of the space.
    pub fn new(
        account: &SocialboxClient,
        space: SpaceAddress,
        nonce: Vec<u8>,
        mut secrets: Vec<SpaceSecrets>,
        owner_secret: Option<Vec<u8>>,
    ) -> Result<Arc<Self>> {
        if secrets.is_empty() {
            return Err(Error::crypto(
                "a private space session needs the secrets of an epoch",
            ));
        }
        secrets.sort_by_key(|s| s.epoch);
        Ok(Arc::new(Self {
            nonce,
            account: account.clone(),
            state: Mutex::new(State {
                secrets,
                owner_secret,
                anonymous: None,
                records: HashMap::new(),
                ordered: Vec::new(),
                pending: HashMap::new(),
                generation: next_generation(),
                cursor: 0,
                unproven: HashSet::new(),
                beside: Vec::new(),
                given: Vec::new(),
                heads: vec![space_crypto::stream_start(&space)],
                offline: false,
                kept: false,
            }),
            space,
        }))
    }

    /// The space's address.
    pub fn space(&self) -> &SpaceAddress {
        &self.space
    }

    /// The nonce the space's keys derive from.
    pub fn nonce(&self) -> &[u8] {
        &self.nonce
    }

    /// The anonymous connection to the space's origin (reconnected when dropped).
    ///
    /// # Errors
    ///
    /// Fails when the space's origin cannot be resolved or reached.
    pub async fn client(&self) -> Result<SocialboxClient> {
        let mut state = self.state.lock().await;
        self.client_locked(&mut state).await
    }

    async fn client_locked(&self, state: &mut State<R>) -> Result<SocialboxClient> {
        if let Some(c) = state.anonymous.as_ref().filter(|c| c.is_connected()) {
            return Ok(c.clone());
        }
        if let Some(c) = state.anonymous.take() {
            // the session outlives its connection; only a session the server dropped needs a new handshake
            if c.reconnect().await && c.get_session_state().await.is_ok() {
                state.anonymous = Some(c.clone());
                return Ok(c);
            }
            c.close();
        }
        let domain = self.space.domain();
        let client = SocialboxClient::builder()
            .server(domain)
            .resolver(self.account.resolver().clone())
            .traffic(self.account.traffic())
            .chunk_store(self.account.inner.chunk_store.clone())
            .via(self.account.proxies(domain).then(|| self.account.clone()))
            .connect()
            .await?;
        state.anonymous = Some(client.clone());
        Ok(client)
    }

    fn session_uuid(client: &SocialboxClient) -> Result<Uuid> {
        client
            .session_info()
            .map(|s| s.session_uuid)
            .ok_or_else(|| Error::protocol(StandardError::Unauthorized, "no session"))
    }

    fn proof_with(
        &self,
        state: &State<R>,
        client: &SocialboxClient,
        method: &str,
        digest: &[u8],
        admin: bool,
    ) -> Result<SpaceProof> {
        let secrets = state.current();
        let key = if admin {
            let admin_secret = secrets
                .admin
                .as_ref()
                .ok_or_else(|| Error::crypto("Only owners and administrators who manage members hold this space's administrator key"))?;
            space_crypto::admin_key(self.space.kind(), &self.nonce, secrets.epoch, admin_secret)
        } else {
            space_crypto::access_key(
                self.space.kind(),
                &self.nonce,
                secrets.epoch,
                &secrets.member,
            )
        };
        Ok(space_crypto::prove(
            &key,
            admin,
            &self.space,
            secrets.epoch,
            &Self::session_uuid(client)?,
            method,
            digest,
        ))
    }

    fn owner_proof_with(
        &self,
        state: &State<R>,
        client: &SocialboxClient,
        method: &str,
        digest: &[u8],
    ) -> Result<SpaceProof> {
        let owner = state
            .owner_secret
            .as_ref()
            .ok_or_else(|| Error::crypto("Only the owner holds this space's owner key"))?;
        let key = space_crypto::owner_key(self.space.kind(), &self.nonce, owner);
        Ok(space_crypto::prove_owner(
            &key,
            &self.space,
            state.current().epoch,
            &Self::session_uuid(client)?,
            method,
            digest,
        ))
    }

    fn owner_or_admin(
        &self,
        state: &State<R>,
        client: &SocialboxClient,
        method: &str,
        digest: &[u8],
    ) -> Result<SpaceProof> {
        if state.owner_secret.is_some() {
            self.owner_proof_with(state, client, method, digest)
        } else {
            self.proof_with(state, client, method, digest, true)
        }
    }

    /// A membership proof for a call to the origin.
    ///
    /// # Errors
    ///
    /// Fails when the space's secrets do not make a proof for the newest epoch.
    pub async fn proof(&self, method: &str, digest: &[u8], admin: bool) -> Result<SpaceProof> {
        let mut state = self.state.lock().await;
        let client = self.client_locked(&mut state).await?;
        self.proof_with(&state, &client, method, digest, admin)
    }

    /// An encoded member proof for the space's file container (passed to file calls).
    ///
    /// # Errors
    ///
    /// Fails as [`Self::proof`] does.
    pub async fn container_proof(&self, method: &str) -> Result<Vec<u8>> {
        let proof = self
            .proof(
                method,
                &space_crypto::digest_container(&self.space.to_string()),
                false,
            )
            .await?;
        encode_typed(Encoding::Msgpack, &proof)
    }

    /// Makes an encoded member proof for the space's file container whenever a file call needs one.
    #[must_use]
    pub fn container_prover(self: &Arc<Self>, method: &'static str) -> ContainerProver {
        let session = self.clone();
        Arc::new(move || {
            let session = session.clone();
            Box::pin(async move { session.container_proof(method).await })
        })
    }

    /// Creates the space at its origin.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn create(&self, owner_key: &TypedKey) -> Result<bool> {
        let mut state = self.state.lock().await;
        let client = self.client_locked(&mut state).await?;
        let first = state.current();
        let access =
            space_crypto::access_key(self.space.kind(), &self.nonce, first.epoch, &first.member)
                .public_key()
                .clone();
        let admin_secret = first
            .admin
            .as_ref()
            .ok_or_else(|| Error::crypto("creating a space needs its administrator secret"))?;
        let admin =
            space_crypto::admin_key(self.space.kind(), &self.nonce, first.epoch, admin_secret)
                .public_key()
                .clone();
        let digest = space_crypto::digest_create(&self.nonce, &access, &admin, owner_key);
        let proof = self.proof_with(&state, &client, method::SPACES_CREATE, &digest, true)?;
        client
            .call_bool(
                method::SPACES_CREATE,
                params! {"space" => self.space, "nonce" => Bytes(self.nonce.clone()), "access_key" => access, "admin_key" => admin,
                "owner_key" => owner_key, "proof" => proof},
            )
            .await
    }

    /// Sets the cleanup period and the picture the origin keeps; `sealed` is the sealed image of a new picture, and one
    /// the origin holds already needs none.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn set_policy(
        &self,
        cleanup: i64,
        picture: Option<&Picture>,
        sealed: Option<Vec<u8>>,
    ) -> Result<bool> {
        let picture_uuid = picture.map(|p| p.picture_uuid);
        let mut state = self.state.lock().await;
        let client = self.client_locked(&mut state).await?;
        let proof = self.owner_or_admin(
            &state,
            &client,
            method::SPACES_SET_POLICY,
            &space_crypto::digest_policy(cleanup, picture_uuid.as_ref(), sealed.as_deref()),
        )?;
        client
            .call_bool(method::SPACES_SET_POLICY, params! {"space" => self.space, "cleanup" => cleanup, "picture_uuid" => picture_uuid, "picture" => sealed.map(Bytes), "proof" => proof})
            .await
    }

    /// Seals and stores a new picture at the origin, ahead of the sealed settings that name it.
    pub(crate) async fn put_picture(
        &self,
        state: &impl SpaceState,
        me: &PeerAddress,
        cleanup: i64,
        image: &[u8],
    ) -> Result<Picture> {
        if !crate::verify::space_roles::has(state, me, SpacePermission::Settings) {
            return Err(Error::protocol(
                StandardError::Forbidden,
                "Not allowed to change the settings",
            ));
        }
        let picture = Picture::describe(image, Some(crate::crypto::files::generate_key().to_vec()));
        self.set_policy(cleanup, Some(&picture), Some(picture.seal(image)?))
            .await?;
        Ok(picture)
    }

    /// Deletes records from the origin.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn purge(&self, record_uuids: &[Uuid]) -> Result<i64> {
        let mut state = self.state.lock().await;
        let client = self.client_locked(&mut state).await?;
        let proof = self.owner_or_admin(
            &state,
            &client,
            method::SPACES_DELETE_RECORDS,
            &space_crypto::digest_purge(record_uuids),
        )?;
        client
            .call(
                method::SPACES_DELETE_RECORDS,
                params! {"space" => self.space, "record_uuids" => record_uuids, "proof" => proof},
            )
            .await
    }

    /// Deletes the space (owner only).
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn delete(&self) -> Result<bool> {
        let mut state = self.state.lock().await;
        if state.owner_secret.is_none() {
            return Err(Error::protocol(
                StandardError::Forbidden,
                "Only the owner deletes the space",
            ));
        }
        let client = self.client_locked(&mut state).await?;
        let proof = self.owner_proof_with(
            &state,
            &client,
            method::SPACES_DELETE,
            &space_crypto::digest_delete(&self.space.to_string()),
        )?;
        client
            .call_bool(
                method::SPACES_DELETE,
                params! {"space" => self.space, "proof" => proof},
            )
            .await
    }

    /// The space's storage use.
    ///
    /// # Errors
    ///
    /// Fails as [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does, or when the answer is
    /// malformed.
    pub async fn usage(&self) -> Result<UsageEntry> {
        let mut state = self.state.lock().await;
        let client = self.client_locked(&mut state).await?;
        let proof = self.owner_or_admin(
            &state,
            &client,
            method::SPACES_GET_USAGE,
            &space_crypto::digest_container(&self.space.to_string()),
        )?;
        client
            .call(
                method::SPACES_GET_USAGE,
                params! {"space" => self.space, "proof" => proof},
            )
            .await
    }

    /// The newest epoch's secrets.
    pub async fn current(&self) -> SpaceSecrets {
        self.state.lock().await.current()
    }

    /// Every held epoch's secrets, oldest first.
    pub async fn secrets(&self) -> Vec<SpaceSecrets> {
        self.state.lock().await.secrets.clone()
    }

    /// Adds an epoch's secrets.
    pub async fn add_secrets(&self, next: SpaceSecrets) {
        self.state.lock().await.add_secrets(next);
    }

    /// Drops an epoch's secrets (ones the space's log does not commit to).
    pub async fn remove_secrets(&self, epoch: i64) {
        let mut state = self.state.lock().await;
        let before = state.secrets.len();
        state.secrets.retain(|s| s.epoch != epoch);
        if state.secrets.len() != before {
            state.generation = next_generation();
        }
    }

    /// Drops secrets from key slots that do not derive to the keys the space's log names, and whether there were
    /// secrets to check.
    ///
    /// # Errors
    ///
    /// Fails when secrets were dropped: this account was given wrong keys.
    pub async fn prove(&self, epochs: &std::collections::BTreeMap<i64, Vec<u8>>) -> Result<bool> {
        let mut state = self.state.lock().await;
        let unproven = std::mem::take(&mut state.unproven);
        if unproven.is_empty() {
            return Ok(false);
        }
        let before = state.secrets.len();
        let kind = self.space.kind();
        state.secrets.retain(|s| {
            let named = epochs.get(&s.epoch).map(Vec::as_slice);
            !unproven.contains(&s.epoch) || space_crypto::matches(kind, &self.nonce, s, named)
        });
        if state.secrets.len() != before {
            state.generation = next_generation();
            return Err(Error::protocol(
                StandardError::AccessInvalid,
                "The space's log does not name the keys this account was given",
            ));
        }
        Ok(true)
    }

    /// The secrets entries of the space's log gave this account, with the epoch of their record.
    pub async fn given(&self) -> Vec<(i64, Vec<u8>)> {
        self.state.lock().await.given.clone()
    }

    /// How far into the record stream this session has read, for what it writes next.
    pub async fn log_head(&self) -> SpaceLogHead {
        let state = self.state.lock().await;
        SpaceLogHead {
            position: state.heads.len() as i64 - 1,
            hash: state
                .heads
                .last()
                .map(|h| h.to_vec())
                .unwrap_or_default()
                .into(),
        }
    }

    /// The position of the last record read.
    pub async fn position(&self) -> i64 {
        self.state.lock().await.cursor
    }

    /// The owner secret, if held.
    pub async fn owner_secret(&self) -> Option<Vec<u8>> {
        self.state.lock().await.owner_secret.clone()
    }

    /// Takes the owner role: proves with the received secret, then replaces the owner key with one of `next`.
    ///
    /// # Errors
    ///
    /// Fails when the secret does not prove the owner role, or as
    /// [`SocialboxClient::call_value`](crate::client::SocialboxClient::call_value) does.
    pub async fn set_owner_key(&self, received: Vec<u8>, next: Vec<u8>) -> Result<()> {
        let mut state = self.state.lock().await;
        let client = self.client_locked(&mut state).await?;
        let previous = state.owner_secret.replace(received);
        let key = space_crypto::owner_key(self.space.kind(), &self.nonce, &next)
            .public_key()
            .clone();
        let proof = self.owner_proof_with(
            &state,
            &client,
            method::SPACES_SET_OWNER_KEY,
            &space_crypto::digest_set_owner_key(&key),
        )?;
        let called = client
            .call_bool(
                method::SPACES_SET_OWNER_KEY,
                params! {"space" => self.space, "owner_key" => key, "proof" => proof},
            )
            .await;
        if let Err(e) = called {
            state.owner_secret = previous;
            return Err(e);
        }
        state.owner_secret = Some(next);
        Ok(())
    }

    /// Takes the owner secret another device of this account stored.
    pub async fn adopt_owner_secret(&self, secret: Vec<u8>) {
        self.state.lock().await.owner_secret = Some(secret);
    }

    /// Forgets the owner secret (after handing the space on).
    pub async fn drop_owner_secret(&self) {
        self.state.lock().await.owner_secret = None;
    }

    /// Seals and stores a record under the newest epoch.
    ///
    /// # Errors
    ///
    /// Fails when the origin refuses it.
    pub async fn put(&self, record: &R) -> Result<()> {
        let secrets = self.current().await;
        self.put_with(&secrets, crate::crypto::uuid_v7(), record)
            .await
    }

    /// Seals and stores a record with an id and epoch that something inside it is already bound to.
    ///
    /// # Errors
    ///
    /// Fails when the origin refuses it.
    pub async fn put_with(
        &self,
        secrets: &SpaceSecrets,
        record_uuid: Uuid,
        record: &R,
    ) -> Result<()> {
        let sealed = self.seal(secrets, record_uuid, record)?;
        self.put_sealed(&mut *self.state.lock().await, &[sealed])
            .await
    }

    fn content_key(&self, secrets: &SpaceSecrets) -> [u8; 32] {
        let kind = self.space.kind();
        space_crypto::content_key(kind, &self.nonce, secrets.epoch, &secrets.member)
    }

    fn seal(&self, secrets: &SpaceSecrets, record_uuid: Uuid, record: &R) -> Result<SealedRecord> {
        // the origin keeps a file only while a content record declares it; a log record is kept for good, so it declares none
        let is_log = record.entry().is_some();
        let mut files: Vec<Uuid> = Vec::new();
        for file in record.files() {
            if !is_log && file.is_at(&self.space) && !files.contains(&file.file_uuid) {
                files.push(file.file_uuid);
            }
        }
        let sealed = space_crypto::seal_bytes(
            &self.content_key(secrets),
            &self.space,
            secrets.epoch,
            &record_uuid,
            &encode_typed(Encoding::Msgpack, record)?,
        )?;
        Ok(SealedRecord {
            record_uuid,
            epoch: secrets.epoch,
            record_class: if is_log {
                RecordClass::Log
            } else {
                RecordClass::Content
            },
            sealed: sealed.into(),
            modseq: 0,
            stored: 0,
            files,
        })
    }

    async fn put_sealed(&self, state: &mut State<R>, sealed: &[SealedRecord]) -> Result<()> {
        let client = self.client_locked(state).await?;
        let proof = self.proof_with(
            state,
            &client,
            method::SPACES_PUT_RECORDS,
            &space_crypto::digest_put(sealed),
            false,
        )?;
        client
            .call_value(
                method::SPACES_PUT_RECORDS,
                params! {"space" => self.space, "records" => sealed, "proof" => proof},
                None,
            )
            .await?;
        Ok(())
    }

    /// Fetches new records and returns every opened record in order.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::fetch`] does.
    pub async fn sync(&self) -> Result<Vec<Opened<R>>> {
        self.fetch().await?;
        Ok(self.state.lock().await.ordered.clone())
    }

    /// Reads the records stored since the last read. Without an answer from the origin, what this device kept is read.
    ///
    /// # Errors
    ///
    /// Fails when the origin refuses, or does not answer and nothing is known of the space.
    pub async fn fetch(&self) -> Result<()> {
        let mut state = self.state.lock().await;
        loop {
            let page = match self.next_page(&mut state).await {
                Ok(page) => page,
                Err(e) if e.is_transport_failure() => {
                    state.offline = true;
                    let empty = |s: &State<R>| s.records.is_empty() && s.pending.is_empty();
                    if empty(&state)
                        && let Some(history) = self.account.history()
                    {
                        state.kept = true;
                        for sealed in history.records(&self.space.to_string()) {
                            self.read(&mut state, sealed);
                        }
                        self.open_beside(&mut state).await;
                    }
                    return if empty(&state) { Err(e) } else { Ok(()) };
                }
                Err(e) if e.is(StandardError::AccessInvalid) => {
                    if self.follow(&mut state).await? {
                        continue;
                    }
                    return Err(e);
                }
                Err(e) => return Err(e),
            };
            state.offline = false;
            if state.kept {
                state.kept = false;
                state.records.clear();
                state.ordered.clear();
                state.pending.clear();
                state.beside.clear();
                state.given.clear();
                state.heads.truncate(1);
                state.generation = next_generation();
            }
            if let Some(history) = self.account.history() {
                history.keep_records(&self.space.to_string(), &page.items);
            }
            for sealed in page.items {
                self.read(&mut state, sealed);
            }
            state.cursor = page.cursor;
            if !page.more {
                self.open_beside(&mut state).await;
                return Ok(());
            }
        }
    }

    async fn next_page(&self, state: &mut State<R>) -> Result<CursorPage<SealedRecord>> {
        let client = self.client_locked(state).await?;
        let after = state.cursor;
        let digest = space_crypto::digest_get(after, 0);
        let method = method::SPACES_GET_RECORDS;
        let proof = self.proof_with(state, &client, method, &digest, false)?;
        client
            .call(
                method,
                params! {"space" => self.space, "after" => after, "proof" => proof},
            )
            .await
    }

    fn read(&self, state: &mut State<R>, sealed: SealedRecord) {
        if sealed.record_class != RecordClass::Content {
            let previous = *state
                .heads
                .last()
                .expect("a stream starts with its first hash");
            state.heads.push(space_crypto::stream_next(
                &previous,
                &sealed.record_uuid,
                &crate::crypto::hash(&sealed.sealed),
            ));
        }
        self.open(state, sealed);
    }

    /// Takes the secrets of the next epoch from this account's key slot, and whether there were any.
    async fn follow(&self, state: &mut State<R>) -> Result<bool> {
        let held = state.current();
        let pairs = self.account.encryption_key_pairs().await?;
        let me = self.account.require_address()?;
        let tags = |epoch: i64, base: &SpaceSecrets| -> Vec<Vec<u8>> {
            let tag = |generation: i64| {
                let kind = self.space.kind();
                space_crypto::slot_tag(kind, &self.nonce, epoch, &base.member, me, generation)
            };
            pairs
                .iter()
                .map(|(generation, _)| tag(*generation))
                .collect()
        };
        let mut base = held.clone();
        let mut found = self
            .keys_after(state, &held, tags(held.epoch + 1, &held))
            .await?;
        if found.slots.is_empty() && found.epoch > held.epoch && found.base != held.epoch {
            // the rekey started from an older epoch, so its slots are found with that epoch's secret
            let older = state.secrets.iter().find(|s| s.epoch == found.base);
            let Some(older) = older.cloned() else {
                return Ok(false);
            };
            found = self
                .keys_after(state, &held, tags(found.epoch, &older))
                .await?;
            base = older;
        }
        let tags = tags(found.epoch, &base);
        for slot in found.slots.iter().filter(|s| s.is_well_formed()) {
            for (tag, (_, pair)) in tags.iter().zip(&pairs) {
                if slot.tag.as_slice() == tag.as_slice()
                    && let Ok(next) =
                        space_crypto::open_slot(&self.space, found.epoch, slot, me, pair)
                {
                    state.unproven.insert(next.epoch);
                    state.add_secrets(next);
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    async fn keys_after(
        &self,
        state: &mut State<R>,
        held: &SpaceSecrets,
        tags: Vec<Vec<u8>>,
    ) -> Result<SpaceKeys> {
        let client = self.client_locked(state).await?;
        let kind = self.space.kind();
        let proof = space_crypto::prove(
            &space_crypto::access_key(kind, &self.nonce, held.epoch, &held.member),
            false,
            &self.space,
            held.epoch,
            &Self::session_uuid(&client)?,
            method::SPACES_GET_KEYS,
            &space_crypto::digest_get_keys(held.epoch, &tags),
        );
        let tags: Vec<Bytes> = tags.into_iter().map(Bytes).collect();
        client
            .call(
                method::SPACES_GET_KEYS,
                params! {"space" => self.space, "epoch" => held.epoch, "tags" => tags, "proof" => proof},
            )
            .await
    }

    async fn open_beside(&self, state: &mut State<R>) {
        if state.beside.is_empty() {
            return;
        }
        // tried again with the next read when the key ring cannot be read now
        let Ok(pairs) = self.account.encryption_key_pairs().await else {
            return;
        };
        for (epoch, record_uuid, sealed) in std::mem::take(&mut state.beside) {
            let secret = pairs.iter().find_map(|(_, pair)| {
                space_crypto::open_beside(&self.space, epoch, &record_uuid, &sealed, pair).ok()
            });
            state.given.extend(secret.map(|s| (epoch, s)));
        }
    }

    /// What was read so far.
    pub async fn records(&self) -> SpaceRecords<R> {
        let state = self.state.lock().await;
        SpaceRecords {
            generation: state.generation,
            opened: state.ordered.clone(),
            heads: state.heads.clone(),
            offline: state.offline,
        }
    }

    fn keep(state: &mut State<R>, record_uuid: Uuid, opened: Opened<R>) {
        let replaced = state.records.insert(record_uuid, opened.clone());
        if replaced.is_none()
            && state
                .ordered
                .last()
                .is_none_or(|l| l.modseq <= opened.modseq)
        {
            state.ordered.push(opened);
            return;
        }
        state.ordered = state.records.values().cloned().collect();
        state.ordered.sort_by_key(|o| o.modseq);
        state.generation = next_generation();
    }

    fn open(&self, state: &mut State<R>, sealed: SealedRecord) {
        let Some(secrets) = state
            .secrets
            .iter()
            .find(|s| s.epoch == sealed.epoch)
            .cloned()
        else {
            state.pending.entry(sealed.epoch).or_default().push(sealed);
            return;
        };
        let key = space_crypto::content_key(
            self.space.kind(),
            &self.nonce,
            secrets.epoch,
            &secrets.member,
        );
        if sealed.record_class != RecordClass::Content
            && let Ok(previous) = space_crypto::open_link(
                &key,
                &self.space,
                sealed.epoch,
                &sealed.record_uuid,
                &sealed.sealed,
            )
        {
            if !state.secrets.iter().any(|s| s.epoch == previous.epoch) {
                let epoch = previous.epoch;
                state.add_secrets(previous);
                for waiting in state.pending.remove(&epoch).unwrap_or_default() {
                    self.open(state, waiting);
                }
            }
            return;
        }
        let opened = space_crypto::open_bytes(
            &key,
            &self.space,
            sealed.epoch,
            &sealed.record_uuid,
            &sealed.sealed,
        )
        .and_then(|plain| decode_typed::<R>(Encoding::Msgpack, &plain));
        if let Ok(record) = opened {
            if let Some(keys) = record.keys().filter(|k| {
                record.entry().is_some() && Some(&k.recipient) == self.account.address()
            }) {
                state
                    .beside
                    .push((sealed.epoch, sealed.record_uuid, keys.clone()));
            }
            Self::keep(
                state,
                sealed.record_uuid,
                Opened {
                    record: Arc::new(record),
                    modseq: sealed.modseq,
                    stored: sealed.stored,
                },
            );
        }
    }

    /// Starts the next epoch: puts its key slots and then replaces the keys together with the log entry that names
    /// them. `chain` lets later members read what was written before.
    ///
    /// # Errors
    ///
    /// Fails with `CONFLICT` when records arrived after `seen`; the caller reads them and tries again.
    pub async fn rekey(
        &self,
        next: SpaceSecrets,
        slots: &[SpaceKeySlot],
        entry: &R,
        chain: bool,
        seen: i64,
    ) -> Result<()> {
        let mut state = self.state.lock().await;
        let previous = state.current();
        let kind = self.space.kind();
        let keys_uuid = crate::crypto::uuid_v7();
        for part in slots.chunks(constant::SPACE_KEYS_MAX_SLOTS) {
            let client = self.client_locked(&mut state).await?;
            let method = method::SPACES_PUT_KEYS;
            let digest =
                space_crypto::digest_put_keys(&keys_uuid, next.epoch, previous.epoch, part);
            let proof = self.owner_or_admin(&state, &client, method, &digest)?;
            client
                .call_bool(
                    method,
                    params! {"space" => self.space, "keys_uuid" => keys_uuid, "epoch" => next.epoch, "base" => previous.epoch,
                    "slots" => part, "proof" => proof},
                )
                .await?;
        }
        let mut records = vec![self.seal(&next, crate::crypto::uuid_v7(), entry)?];
        if chain {
            let record_uuid = crate::crypto::uuid_v7();
            let key = self.content_key(&next);
            let link =
                space_crypto::seal_link(&key, &self.space, next.epoch, &record_uuid, &previous)?;
            records.push(SealedRecord {
                record_uuid,
                epoch: next.epoch,
                record_class: RecordClass::Log,
                sealed: link.into(),
                modseq: 0,
                stored: 0,
                files: vec![],
            });
        }
        let admin = next
            .admin
            .as_ref()
            .ok_or_else(|| Error::crypto("a rekey needs the next administrator secret"))?;
        let access = space_crypto::access_key(kind, &self.nonce, next.epoch, &next.member);
        let admin = space_crypto::admin_key(kind, &self.nonce, next.epoch, admin);
        let (access, admin) = (access.public_key(), admin.public_key());
        let client = self.client_locked(&mut state).await?;
        let method = method::SPACES_REKEY;
        let digest =
            space_crypto::digest_rekey(next.epoch, access, admin, &keys_uuid, seen, &records);
        let proof = self.owner_or_admin(&state, &client, method, &digest)?;
        client
            .call_bool(
                method,
                params! {"space" => self.space, "epoch" => next.epoch, "access_key" => access, "admin_key" => admin,
                "keys_uuid" => keys_uuid, "seen" => seen, "records" => records, "proof" => proof},
            )
            .await?;
        state.add_secrets(next);
        Ok(())
    }

    /// Closes the anonymous connection.
    pub async fn close(&self) {
        if let Some(c) = self.state.lock().await.anonymous.take() {
            c.close();
        }
    }
}

/// The parts of a space subscription another device may have changed meanwhile, merged so a write never loses them:
/// the newest log head wins, epochs held on either side are kept (an epoch only gains a missing administrator secret
/// with the same member secret), and the owner secret stays unless `drop_owner`. A subscription of another nonce (the
/// space was created again) replaces the stored one.
pub(crate) fn merge_subscription(
    stored: (
        Option<&AccountLogHead>,
        Option<&Bytes>,
        &[SpaceSecrets],
        Option<&Bytes>,
    ),
    written: (
        Option<&AccountLogHead>,
        Option<&Bytes>,
        &[SpaceSecrets],
        Option<&Bytes>,
    ),
    drop_owner: bool,
) -> (Option<AccountLogHead>, Vec<SpaceSecrets>, Option<Bytes>) {
    let (stored_head, stored_nonce, stored_secrets, stored_owner) = stored;
    let (written_head, written_nonce, written_secrets, written_owner) = written;
    let head = match (stored_head, written_head) {
        (Some(s), w) if w.is_none_or(|w| s.seq > w.seq) => Some(s.clone()),
        (_, w) => w.cloned(),
    };
    if written_nonce.is_none() || stored_nonce != written_nonce {
        return (head, written_secrets.to_vec(), written_owner.cloned());
    }
    let mut secrets: std::collections::BTreeMap<i64, SpaceSecrets> = stored_secrets
        .iter()
        .map(|s| (s.epoch, s.clone()))
        .collect();
    for secret in written_secrets {
        let replace = secrets.get(&secret.epoch).is_none_or(|held| {
            held.admin.is_none() && secret.admin.is_some() && held.member == secret.member
        });
        if replace {
            secrets.insert(secret.epoch, secret.clone());
        }
    }
    let owner = if drop_owner {
        None
    } else {
        written_owner.or(stored_owner).cloned()
    };
    (head, secrets.into_values().collect(), owner)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secrets(epoch: i64, member: u8, admin: Option<u8>) -> SpaceSecrets {
        let filled = |b: u8| {
            let mut s = vec![0; 32];
            s[0] = b;
            Bytes(s)
        };
        SpaceSecrets {
            epoch,
            member: filled(member),
            admin: admin.map(filled),
        }
    }

    fn head(seq: i64) -> AccountLogHead {
        AccountLogHead {
            seq,
            hash: Bytes(vec![0; 32]),
        }
    }

    #[test]
    fn two_devices_keep_both_epochs_and_the_newer_head() {
        // One device took epoch 2 and pinned head 5 while the other, still on epoch 1, writes an older head
        let nonce = Bytes(vec![0; 16]);
        let stored = [secrets(1, 1, None), secrets(2, 2, None)];
        let written = [secrets(1, 1, None)];
        let (h, s, _) = merge_subscription(
            (Some(&head(5)), Some(&nonce), &stored, None),
            (Some(&head(3)), Some(&nonce), &written, None),
            false,
        );
        assert_eq!(s.len(), 2);
        assert_eq!(h.unwrap().seq, 5);
    }

    #[test]
    fn an_epoch_gains_only_its_administrator_secret() {
        let nonce = Bytes(vec![0; 16]);
        let stored = [secrets(1, 1, None)];
        let promoted = secrets(1, 1, Some(9));
        let (_, s, _) = merge_subscription(
            (None, Some(&nonce), &stored, None),
            (None, Some(&nonce), std::slice::from_ref(&promoted), None),
            false,
        );
        assert_eq!(s[0].admin, promoted.admin);
        // Another member secret for a held epoch never replaces it
        let (_, s, _) = merge_subscription(
            (None, Some(&nonce), &stored, None),
            (None, Some(&nonce), &[secrets(1, 7, Some(9))], None),
            false,
        );
        assert_eq!(s[0].member, stored[0].member);
    }

    #[test]
    fn the_owner_secret_is_kept_unless_dropped() {
        let (nonce, owner) = (Bytes(vec![0; 16]), Bytes(vec![0; 32]));
        let held = [secrets(1, 1, None)];
        let (_, _, kept) = merge_subscription(
            (None, Some(&nonce), &held, Some(&owner)),
            (None, Some(&nonce), &held, None),
            false,
        );
        assert_eq!(kept, Some(owner.clone()));
        let (_, _, dropped) = merge_subscription(
            (None, Some(&nonce), &held, Some(&owner)),
            (None, Some(&nonce), &held, None),
            true,
        );
        assert_eq!(dropped, None);
    }
}
