//! Account-bound Passkey use cases. Cryptographic verification and persistence are ports.
use std::{fmt, sync::Arc};

use identity_domain::authentication::{
    AuthenticationChallenge, ChallengeBinding, ChallengeContext, ChallengeMethod, ChallengeOid,
    ChallengePayload, ChallengePurpose, ChallengeRepository, LoginOid,
    PasskeyAuthenticationPayload, PasskeyChallengeOid, PasskeyRegistrationPayload, SessionOid,
};
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Deserializer, de::Error as _};
use uuid::Uuid;

use crate::{
    error::AppError,
    observability::{BusinessEvent, EventSink, EventValue, NoopEventSink},
    user::{
        CredentialType, MAX_PASSKEYS_PER_USER, OpaquePasskeyKey, PasskeyCredentialId, PasskeyName,
        PasskeyOid, PasskeyRecord, PasskeySummary, RecoveryCodeCredentialData, UserOid,
        security_notification::{SecurityEvent, SecurityNotifier, notify},
    },
};
use identity_domain::user::repository::UserCredentialRepository;

/// Opaque JSON-encoded WebAuthn `publicKey` options for the browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebAuthnPublicKeyOptions(Box<str>);

impl WebAuthnPublicKeyOptions {
    #[must_use]
    pub fn new(json: impl Into<Box<str>>) -> Self {
        Self(json.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn into_inner(self) -> Box<str> {
        self.0
    }
}

/// Opaque JSON-encoded WebAuthn assertion or attestation credential from the browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebAuthnClientResponse(Box<str>);

impl WebAuthnClientResponse {
    #[must_use]
    pub fn new(json: impl Into<Box<str>>) -> Self {
        Self(json.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn into_inner(self) -> Box<str> {
        self.0
    }
}

/// Opaque serialized WebAuthn ceremony state; never logged.
#[derive(Clone, PartialEq, Eq)]
pub struct CeremonyState(Box<[u8]>);

impl CeremonyState {
    #[must_use]
    pub fn new(bytes: impl Into<Box<[u8]>>) -> Self {
        Self(bytes.into())
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    #[must_use]
    pub fn into_bytes(self) -> Box<[u8]> {
        self.0
    }
}

impl fmt::Debug for CeremonyState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CeremonyState([REDACTED])")
    }
}

pub struct PasskeyCeremony {
    pub public_key: WebAuthnPublicKeyOptions,
    pub state: CeremonyState,
}

pub struct VerifiedPasskey {
    pub credential_id: PasskeyCredentialId,
    pub key: OpaquePasskeyKey,
    pub user_verified: bool,
}

/// Application-layer result of starting a Passkey registration or authentication
/// ceremony; web adapters project this to `PasskeyOptions` with a Global ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyChallengeOptions {
    pub challenge_id: PasskeyChallengeOid,
    pub public_key: WebAuthnPublicKeyOptions,
}

/// SDK-independent cryptographic operations, implemented by the WebAuthn adapter.
pub trait PasskeyAuthenticator: Send + Sync {
    fn start_registration(
        &self,
        user: UserOid,
        username: &str,
        excluded: &[PasskeyCredentialId],
    ) -> Result<PasskeyCeremony, AppError>;

    fn finish_registration(
        &self,
        state: CeremonyState,
        credential: WebAuthnClientResponse,
    ) -> Result<VerifiedPasskey, AppError>;

    fn start_authentication(
        &self,
        credentials: &[PasskeyRecord],
    ) -> Result<PasskeyCeremony, AppError>;

    fn finish_authentication(
        &self,
        state: CeremonyState,
        credential: WebAuthnClientResponse,
        credentials: &[PasskeyRecord],
    ) -> Result<VerifiedPasskey, AppError>;
}

fn deserialize_passkey_challenge_oid<'de, D>(deserializer: D) -> Result<Uuid, D::Error>
where
    D: Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    PasskeyChallengeOid::decode(&value)
        .map(|id| id.as_uuid())
        .map_err(D::Error::custom)
}

#[derive(Deserialize)]
struct AssertionEnvelope {
    #[serde(deserialize_with = "deserialize_passkey_challenge_oid")]
    challenge_id: Uuid,
    credential: serde_json::Value,
}

pub struct PasskeyService {
    credentials: Arc<dyn UserCredentialRepository>,
    challenges: Arc<dyn ChallengeRepository>,
    authenticator: Arc<dyn PasskeyAuthenticator>,
    events: Arc<dyn EventSink>,
    notifier: Option<Arc<SecurityNotifier>>,
}

impl PasskeyService {
    pub fn new(
        credentials: Arc<dyn UserCredentialRepository>,
        challenges: Arc<dyn ChallengeRepository>,
        authenticator: Arc<dyn PasskeyAuthenticator>,
    ) -> Self {
        Self {
            credentials,
            challenges,
            authenticator,
            events: Arc::new(NoopEventSink),
            notifier: None,
        }
    }

    #[must_use]
    pub fn with_events(mut self, events: Arc<dyn EventSink>) -> Self {
        self.events = events;
        self
    }

    /// Email the account a notice when a passkey is added or removed.
    #[must_use]
    pub fn with_notifier(mut self, notifier: Arc<SecurityNotifier>) -> Self {
        self.notifier = Some(notifier);
        self
    }

    fn record_change(&self, user: UserOid, action: &str) {
        self.events.emit(
            BusinessEvent::audit("account.credential.changed")
                .outcome("success")
                .attribute("change_category", EventValue::Text(action.to_owned()))
                .attribute(
                    "user_oid",
                    EventValue::Pseudonymized {
                        purpose: "user_oid",
                        value: user.as_uuid().to_string(),
                    },
                ),
        );
    }

    pub async fn has_active(&self, user: UserOid) -> Result<bool, AppError> {
        self.credentials
            .has_active_passkeys(user)
            .await
            .map_err(AppError::from)
    }

    pub async fn list(&self, user: UserOid) -> Result<Vec<PasskeySummary>, AppError> {
        self.credentials
            .list_passkey_summaries(user)
            .await
            .map_err(AppError::from)
    }

    pub async fn begin_registration(
        &self,
        user: UserOid,
        session: SessionOid,
        username: &str,
        recovery_codes: Vec<RecoveryCodeCredentialData>,
    ) -> Result<PasskeyChallengeOptions, AppError> {
        self.begin_bound_registration(
            registration_context(user, ChallengeBinding::Session(session)),
            user,
            username,
            recovery_codes,
        )
        .await
    }

    /// Begin registration inside a sign-in interaction, bound to its login.
    pub async fn begin_registration_for_login(
        &self,
        user: UserOid,
        login: LoginOid,
        username: &str,
        recovery_codes: Vec<RecoveryCodeCredentialData>,
    ) -> Result<PasskeyChallengeOptions, AppError> {
        self.begin_bound_registration(
            registration_context(user, ChallengeBinding::Login(login)),
            user,
            username,
            recovery_codes,
        )
        .await
    }

    async fn begin_bound_registration(
        &self,
        context: ChallengeContext,
        user: UserOid,
        username: &str,
        recovery_codes: Vec<RecoveryCodeCredentialData>,
    ) -> Result<PasskeyChallengeOptions, AppError> {
        let summaries = self.credentials.list_passkey_summaries(user).await?;
        if summaries.len() >= MAX_PASSKEYS_PER_USER {
            return Err(crate::error::codes::auth::error::PasskeyLimitReached::new(
                MAX_PASSKEYS_PER_USER,
            )
            .into());
        }
        let excluded: Vec<PasskeyCredentialId> =
            summaries.into_iter().map(|s| s.credential_id).collect();
        let ceremony = self
            .authenticator
            .start_registration(user, username, &excluded)?;
        let challenge = new_challenge(ChallengePayload::PasskeyRegistration(
            PasskeyRegistrationPayload {
                ceremony_state: ceremony.state.into_bytes(),
                recovery_codes,
            },
        ));
        let id = PasskeyChallengeOid::from_uuid(challenge.oid.as_uuid());
        self.challenges.store(context, challenge).await?;
        Ok(PasskeyChallengeOptions {
            challenge_id: id,
            public_key: ceremony.public_key,
        })
    }

    pub async fn finish_registration(
        &self,
        user: UserOid,
        session: SessionOid,
        challenge: PasskeyChallengeOid,
        name: &str,
        credential: WebAuthnClientResponse,
    ) -> Result<(), AppError> {
        self.finish_bound_registration(
            registration_context(user, ChallengeBinding::Session(session)),
            user,
            challenge,
            name,
            credential,
        )
        .await
    }

    /// Finish a registration begun by [`Self::begin_registration_for_login`].
    pub async fn finish_registration_for_login(
        &self,
        user: UserOid,
        login: LoginOid,
        challenge: PasskeyChallengeOid,
        name: &str,
        credential: WebAuthnClientResponse,
    ) -> Result<(), AppError> {
        self.finish_bound_registration(
            registration_context(user, ChallengeBinding::Login(login)),
            user,
            challenge,
            name,
            credential,
        )
        .await
    }

    async fn finish_bound_registration(
        &self,
        context: ChallengeContext,
        user: UserOid,
        challenge: PasskeyChallengeOid,
        name: &str,
        credential: WebAuthnClientResponse,
    ) -> Result<(), AppError> {
        let state = self
            .challenges
            .take(context, ChallengeOid::from_uuid(challenge.as_uuid()))
            .await?
            .ok_or_else(invalid)?;
        let name = PasskeyName::new(name).map_err(|_| invalid())?;
        let ChallengePayload::PasskeyRegistration(payload) = state.payload else {
            return Err(AppError::internal(std::io::Error::other(
                "unexpected challenge payload for passkey registration",
            )));
        };
        let verified = self
            .authenticator
            .finish_registration(CeremonyState::new(payload.ceremony_state), credential)?;
        let recovery_codes = payload.recovery_codes;
        self.credentials
            .insert_passkey(
                user,
                PasskeyRecord {
                    summary: PasskeySummary {
                        oid: PasskeyOid::generate(),
                        credential_id: verified.credential_id,
                        name,
                    },
                    key: verified.key,
                },
                recovery_codes,
                match context.binding {
                    ChallengeBinding::Login(login) => Some(login),
                    ChallengeBinding::Session(_) => None,
                },
            )
            .await?;
        self.record_change(user, "passkey_registered");
        notify(
            self.notifier.as_ref(),
            user,
            SecurityEvent::AuthenticatorAdded(CredentialType::Passkey),
        )
        .await;
        Ok(())
    }

    pub async fn begin_authentication(
        &self,
        user: UserOid,
        login: LoginOid,
    ) -> Result<PasskeyChallengeOptions, AppError> {
        let credentials = self.credentials.list_passkey_records(user).await?;
        if credentials.is_empty() {
            return Err(invalid());
        }
        let ceremony = self.authenticator.start_authentication(&credentials)?;
        let challenge = new_challenge(ChallengePayload::PasskeyAuthentication(
            PasskeyAuthenticationPayload {
                ceremony_state: ceremony.state.into_bytes(),
                credentials,
            },
        ));
        let id = PasskeyChallengeOid::from_uuid(challenge.oid.as_uuid());
        self.challenges
            .store(authentication_context(user, login), challenge)
            .await?;
        Ok(PasskeyChallengeOptions {
            challenge_id: id,
            public_key: ceremony.public_key,
        })
    }

    pub async fn authenticate(
        &self,
        user: UserOid,
        login: LoginOid,
        assertion: &str,
    ) -> Result<(), AppError> {
        let assertion: AssertionEnvelope =
            serde_json::from_str(assertion).map_err(|_| invalid())?;
        let credential_json =
            serde_json::to_string(&assertion.credential).map_err(|_| invalid())?;
        let challenge = self
            .challenges
            .take(
                authentication_context(user, login),
                ChallengeOid::from_uuid(assertion.challenge_id),
            )
            .await?
            .ok_or_else(invalid)?;
        let ChallengePayload::PasskeyAuthentication(payload) = challenge.payload else {
            return Err(AppError::internal(std::io::Error::other(
                "unexpected challenge payload for passkey authentication",
            )));
        };
        let state_credentials = payload.credentials;
        let result = self.authenticator.finish_authentication(
            CeremonyState::new(payload.ceremony_state),
            WebAuthnClientResponse::new(credential_json),
            &state_credentials,
        )?;
        if !result.user_verified {
            return Err(invalid());
        }
        let before = self
            .credentials
            .list_passkey_records(user)
            .await?
            .into_iter()
            .find(|record| record.summary.credential_id == result.credential_id)
            .ok_or_else(invalid)?;
        let original = state_credentials
            .iter()
            .find(|record| record.summary.oid == before.summary.oid)
            .ok_or_else(invalid)?;
        // Reject a revoked key or a credential snapshot superseded by another ceremony.
        if original != &before {
            return Err(invalid());
        }
        let mut after = before.clone();
        after.key = result.key;
        if !self
            .credentials
            .update_passkey(user, &before, &after)
            .await?
        {
            return Err(invalid());
        }
        Ok(())
    }

    pub async fn delete(&self, user: UserOid, id: PasskeyOid) -> Result<bool, AppError> {
        let deleted = self.credentials.delete_passkey(user, id).await?;
        if deleted {
            self.record_change(user, "passkey_deleted");
            notify(
                self.notifier.as_ref(),
                user,
                SecurityEvent::AuthenticatorRemoved(CredentialType::Passkey),
            )
            .await;
        }
        Ok(deleted)
    }
}

fn registration_context(user: UserOid, binding: ChallengeBinding) -> ChallengeContext {
    ChallengeContext {
        user_oid: user,
        binding,
        method: ChallengeMethod::Passkey,
        purpose: ChallengePurpose::CredentialRegistration,
    }
}

fn authentication_context(user: UserOid, login: LoginOid) -> ChallengeContext {
    ChallengeContext {
        user_oid: user,
        binding: ChallengeBinding::Login(login),
        method: ChallengeMethod::Passkey,
        purpose: ChallengePurpose::Authentication,
    }
}

fn new_challenge(payload: ChallengePayload) -> AuthenticationChallenge {
    AuthenticationChallenge {
        oid: ChallengeOid::generate(),
        payload,
        expires_at: Timestamp::now() + SignedDuration::from_mins(5),
    }
}

fn invalid() -> AppError {
    crate::error::codes::auth::error::InvalidCredential.into()
}

#[cfg(test)]
pub(super) mod tests;
