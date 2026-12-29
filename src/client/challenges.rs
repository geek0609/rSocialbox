//! Completing a session's challenges: documents, passwords, one-time codes and proofs of work.

use super::{LOG_ATTEMPTS, SocialboxClient, back_off, is_stale_head};
use crate::BoxFuture;
use crate::crypto::sync::{self as key_sync, Secrets};
use crate::crypto::{
    SigningKeyPair, password_key, password_key_pair, password_proof_input, proof_of_work_challenge,
    proof_of_work_solve,
};
use crate::encoding::{Bytes, Value, map_get, to_value, unb64};
use crate::error::{Error, Result, StandardError};
use crate::files::IdentityFile;
use crate::locks::{Lock, Shared};
use crate::objects::{
    AccountLogEntry, AccountLogEntryType, Challenge, InputType, PeerAddress, SessionFlag,
    SessionInfo,
};
use crate::params;
use crate::protocol::method;

fn no_recovery_key() -> Error {
    Error::protocol(
        StandardError::UnsupportedChallenge,
        "registering an account needs its recovery key; see Builder::recovery_key",
    )
}

/// Answers the challenges a server sets (registration fields, passwords, codes, captchas…).
pub trait ChallengeHandler: Send + Sync {
    /// The answer to a challenge, or `None` to leave it unanswered. Password answers are sent as authenticators.
    fn answer<'a>(&'a self, challenge: &'a Challenge) -> BoxFuture<'a, Option<String>>;

    /// Told whether an answer was accepted.
    fn on_result(&self, _challenge: &Challenge, _accepted: bool) {}
}

impl SocialboxClient {
    /// Answers every challenge the server sets, then logs the session when that is the last one.
    ///
    /// # Errors
    ///
    /// Fails when the handler gives no answer, an answer is refused, or logging the session fails.
    pub async fn complete_challenges(&self, handler: &dyn ChallengeHandler) -> Result<SessionInfo> {
        for _ in 0..64 {
            let state = self.get_session_state().await?;
            if state.authenticated {
                self.inner.arrival.locked().linked_password_key = None;
            }
            if state.authenticated || state.challenges.is_empty() {
                return Ok(state);
            }
            if state.flags.contains(&SessionFlag::RegistrationRequired)
                && self.inner.identity.reading().is_some()
            {
                let arrival = self.inner.arrival.locked();
                if arrival.recovery_key.is_none() && !arrival.importing {
                    return Err(no_recovery_key());
                }
            }
            // an invitation is answered before every other step, a moved account's log included
            let invited = state
                .challenges
                .iter()
                .any(|c| c.flag == SessionFlag::VerInvitation);
            if !invited
                && state
                    .challenges
                    .iter()
                    .any(|c| c.flag == SessionFlag::LogImport)
            {
                // the log comes first: every later step checks against the account it names
                self.send_import_log().await?;
                continue;
            }
            let mut progressed = self.answer_next(handler, &state, invited).await?;
            if !progressed
                && state
                    .challenges
                    .iter()
                    .any(|c| c.flag == SessionFlag::LogSession)
            {
                self.log_session().await?;
                progressed = true;
            }
            if !progressed {
                return Ok(state);
            }
        }
        self.get_session_state().await
    }

    /// Answers the first challenge that can be answered now; returns whether there was one. Challenges can depend on each
    /// other, so the session's state is fetched again after each.
    async fn answer_next(
        &self,
        handler: &dyn ChallengeHandler,
        state: &SessionInfo,
        invited: bool,
    ) -> Result<bool> {
        for challenge in &state.challenges {
            if challenge.flag == SessionFlag::LogSession
                || (invited && challenge.flag != SessionFlag::VerInvitation)
            {
                continue;
            }
            let Some(method) = &challenge.method else {
                if challenge.optional {
                    continue;
                }
                return Err(Error::protocol(
                    StandardError::UnsupportedChallenge,
                    format!(
                        "the server requires the unsupported challenge {:?}",
                        challenge.flag
                    ),
                ));
            };
            // a proof of work is the device's to answer, never the user's
            let answer = if challenge.flag == SessionFlag::VerProofOfWork {
                Some(self.solve_proof_of_work(challenge).await?)
            } else {
                handler.answer(challenge).await
            };
            let Some(answer) = answer else {
                if challenge.optional {
                    continue;
                }
                return Err(Error::protocol(
                    StandardError::AuthenticationRequired,
                    format!("the challenge {:?} was not answered", challenge.flag),
                ));
            };
            let params = self.answer_params(challenge, method, answer).await?;
            let accepted = match self.call_value(method, Value::Map(params), None).await {
                Ok(v) => v.as_bool() != Some(false),
                Err(e) if e.standard() == Some(StandardError::IncorrectAnswer) => false,
                Err(e) => return Err(e),
            };
            handler.on_result(challenge, accepted);
            return Ok(true);
        }
        Ok(false)
    }

    /// The parameters that carry an answer: a password only ever as a key or a proof.
    async fn answer_params(
        &self,
        challenge: &Challenge,
        method: &str,
        answer: String,
    ) -> Result<Vec<(Value, Value)>> {
        if challenge.flag == SessionFlag::VerProofOfWork {
            let solution = answer
                .parse::<i64>()
                .map_err(|_| Error::invalid("bad proof of work"))?;
            return Ok(vec![("solution".into(), Value::from(solution))]);
        }
        let mut params = match &challenge.parameters {
            Some(Value::Map(m)) => m.clone(),
            _ => vec![],
        };
        if let Some(input) = &challenge.input
            && let Some(parameter) = input.parameter.clone()
        {
            let value: Value = if input.kind != InputType::Password {
                answer.into()
            } else if challenge.flag == SessionFlag::SetPassword {
                to_value(self.password_key_pair(&answer).await?.public_key())?
            } else {
                to_value(&self.prove_password(method, &answer).await?)?
            };
            params.retain(|(k, _)| k.as_str() != Some(&parameter));
            params.push((parameter.into(), value));
        }
        Ok(params)
    }

    /// Adds this session to the account log when that is the only challenge left (needs the identity file).
    ///
    /// # Errors
    ///
    /// Fails when logging is the only challenge left but the client holds no identity file, or the server refuses the
    /// entry.
    pub async fn log_session_if_only_challenge(&self) -> Result<()> {
        if self.inner.identity.reading().is_none() {
            return Ok(());
        }
        let state = self.get_session_state().await?;
        if !state.challenges.is_empty()
            && state
                .challenges
                .iter()
                .all(|c| c.flag == SessionFlag::LogSession)
        {
            self.log_session().await?;
            self.get_session_state().await?;
        }
        Ok(())
    }

    async fn log_session(&self) -> Result<()> {
        let identity = self.inner.identity.reading().clone();
        let (Some(identity), Some(session)) = (identity, self.session_identity()) else {
            return Err(Error::protocol(
                StandardError::UnsupportedChallenge,
                "adding this session to the account log needs the identity file",
            ));
        };
        let address = self.require_address()?.clone();
        let origin = self.require_account_origin()?;
        for attempt in 1.. {
            let state = self.resolve_own_state().await?;
            let mut entries = Vec::new();
            if state.seq() == 0 {
                let recovery = self.inner.arrival.locked().recovery_key.clone();
                entries.push(AccountLogEntry::create(
                    Some(&state),
                    state.address(),
                    AccountLogEntryType::RecoveryKeySet,
                    recovery.ok_or_else(no_recovery_key)?,
                    None,
                    vec![],
                    None,
                    None,
                    &identity.account_key,
                ));
            }
            let (signing, kex) = (
                session.signing_key.public_key(),
                session.kex_key.public_key(),
            );
            entries.push(identity.add_session(&state.with(&entries)?, signing, kex));
            let mut boxes = vec![];
            let mut first = None;
            if state.generations().is_empty() {
                // a new account's first session starts the first generation in the same call
                let added = state.with(&entries)?;
                let secrets = Secrets::generate();
                entries.push(key_sync::generation_entry(
                    &added,
                    &address,
                    &secrets,
                    vec![signing.clone()],
                    0,
                    &identity.account_key,
                ));
                let account_kex = identity.account_kex_key();
                let account_kex = account_kex.public_key();
                boxes.push(key_sync::seal_key_box(&origin, signing, kex, 1, &secrets)?);
                boxes.push(key_sync::seal_key_box(
                    &origin,
                    account_kex,
                    account_kex,
                    1,
                    &secrets,
                )?);
                first = Some(secrets);
            }
            match self.append_account_log(&entries, &boxes, None).await {
                Ok(head) => {
                    self.pin_own(&head);
                    if let Some(first) = first {
                        let mut ring = self.inner.key_ring.locked();
                        ring.update(vec![first.root], Some(first.vault));
                    }
                    return Ok(());
                }
                Err(e) if is_stale_head(&e) && attempt < LOG_ATTEMPTS => back_off(attempt).await,
                Err(e) => return Err(e),
            }
        }
        unreachable!()
    }

    /// `verificationPasswordAuthentication`; logs the session when that is all that is left.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does for any refusal but an incorrect password, or when logging the session fails.
    pub async fn password_authentication(&self, password: &str) -> Result<bool> {
        let method = method::VERIFICATION_AUTHENTICATE_PASSWORD;
        let password = self.prove_password(method, password).await?;
        let accepted = self
            .call_answer(
                method::VERIFICATION_AUTHENTICATE_PASSWORD,
                params! {"password" => password},
            )
            .await?;
        if accepted {
            self.log_session_if_only_challenge().await?;
        }
        Ok(accepted)
    }

    /// `verificationOtpAuthentication`; logs the session when that is all that is left.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::call_value`] does for any refusal but an incorrect code, or when logging the session fails.
    pub async fn otp_authentication(&self, code: &str) -> Result<bool> {
        let accepted = self
            .call_answer(
                method::VERIFICATION_AUTHENTICATE_OTP,
                params! {"code" => code},
            )
            .await?;
        if accepted {
            self.log_session_if_only_challenge().await?;
        }
        Ok(accepted)
    }

    /// The signing key pair a password stands for on this server: derived on the device from the password and the
    /// account key, or the key a linked device was handed.
    ///
    /// # Errors
    ///
    /// Fails without the identity file, or for an empty password.
    pub async fn password_key_pair(&self, password: &str) -> Result<SigningKeyPair> {
        let identity = self.inner.identity.reading().clone();
        let linked = self.inner.arrival.locked().linked_password_key.clone();
        match (identity, linked) {
            (Some(identity), _) => self.password_key_of(&identity, password).await,
            (None, Some(key)) => {
                let origin = self.require_account_origin()?;
                self.derive_password_key(origin, key, password).await
            }
            (None, None) => Err(Error::protocol(
                StandardError::Unauthorized,
                "a password is used together with the identity file",
            )),
        }
    }

    pub(super) async fn password_key_of(
        &self,
        identity: &IdentityFile,
        password: &str,
    ) -> Result<SigningKeyPair> {
        let origin = identity.origin().clone();
        let key = password_key(&origin, identity.account_key.seed()).to_vec();
        self.derive_password_key(origin, key, password).await
    }

    async fn derive_password_key(
        &self,
        origin: PeerAddress,
        key: Vec<u8>,
        password: &str,
    ) -> Result<SigningKeyPair> {
        let (domain, password) = (self.inner.domain.clone(), password.to_owned());
        tokio::task::spawn_blocking(move || password_key_pair(&origin, &key, &domain, &password))
            .await
            .map_err(|e| Error::invalid(e.to_string()))?
    }

    /// The proof that the user knows the password, for one method in this session.
    ///
    /// # Errors
    ///
    /// Fails as [`password_key_pair`](Self::password_key_pair) does.
    pub async fn prove_password(&self, method: &str, password: &str) -> Result<Bytes> {
        let key = self.password_key_pair(password).await?;
        self.sign_password_proof(&key, method).await
    }

    pub(super) async fn sign_password_proof(
        &self,
        key: &SigningKeyPair,
        method: &str,
    ) -> Result<Bytes> {
        let session = self.proving_session().await?;
        let own = self
            .identity_key()
            .ok_or_else(|| Error::invalid("anonymous sessions have no password"))?;
        let input = password_proof_input(&self.inner.domain, method, &session, own.public_key());
        Ok(Bytes(key.sign(&input)))
    }

    /// Answers an extension challenge, which the server alone understands; without an answer it asks whether a task
    /// done elsewhere is finished.
    ///
    /// # Errors
    ///
    /// Fails as [`call_value`](Self::call_value) does.
    pub async fn answer_challenge(&self, flag: SessionFlag, answer: Option<&str>) -> Result<bool> {
        let accepted = self
            .call_answer(
                method::VERIFICATION_ANSWER_CHALLENGE,
                params! {"flag" => flag, "answer" => answer},
            )
            .await?;
        if accepted {
            self.log_session_if_only_challenge().await?;
        }
        Ok(accepted)
    }
}

/// The proofs of work a client did.
#[derive(Default)]
pub(super) struct Work {
    pub(super) refills: Vec<i64>,
    pub(super) refill_session: Option<uuid::Uuid>,
    pub(super) refill_used: i64,
    pub(super) registered: Option<uuid::Uuid>,
}

impl SocialboxClient {
    /// Solves a registration's proof of work, once per session, and only the challenge derived for this server and
    /// session, so a server cannot spend the device's power on work of its choosing.
    async fn solve_proof_of_work(&self, challenge: &Challenge) -> Result<String> {
        let params = challenge.parameters.as_ref();
        let text = params
            .and_then(|p| map_get(p, "challenge"))
            .and_then(Value::as_str)
            .ok_or_else(|| Error::invalid("the proof-of-work challenge is malformed"))?;
        let bits = params
            .and_then(|p| map_get(p, "bits"))
            .and_then(Value::as_u64)
            .ok_or_else(|| Error::invalid("the proof-of-work challenge is malformed"))?;
        let bytes = unb64(text)?;
        let bits = u32::try_from(bits)
            .map_err(|_| Error::invalid("the proof-of-work challenge is malformed"))?;
        let session = Some(self.proving_session().await?);
        let Some(session) =
            session.filter(|s| bytes == proof_of_work_challenge(&self.inner.domain, s))
        else {
            return Err(Error::invalid("the proof-of-work challenge is malformed"));
        };
        if self.inner.work.locked().registered.replace(session) == Some(session) {
            return Err(Error::invalid(
                "the server asked for a second proof of work for one session",
            ));
        }
        let solution = tokio::task::spawn_blocking(move || proof_of_work_solve(&bytes, bits))
            .await
            .map_err(|e| Error::invalid(e.to_string()))??;
        Ok(solution.to_string())
    }
}
