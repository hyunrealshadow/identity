//! Account-bound Passkey use cases. Cryptographic verification and persistence are ports.
use std::{fmt, sync::Arc};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use identity_domain::{
    auth::challenge::{
        AuthenticationChallenge, ChallengeBinding, ChallengeContext, ChallengeMethod,
        ChallengePurpose,
    },
    global_id::{self, kind},
};
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use super::credential_dto::RecoveryCodeDto;
use crate::{
    authentication::challenge::ChallengeRepository,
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
    pub challenge_id: Uuid,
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

#[derive(Deserialize)]
struct AssertionEnvelope {
    #[serde(deserialize_with = "global_id::deserialize_oid::<kind::PasskeyChallenge, _>")]
    challenge_id: Uuid,
    credential: Value,
}

#[derive(Serialize, Deserialize)]
struct PasskeyRecordDto {
    oid: Uuid,
    name: String,
    credential_id: String,
    key_b64: String,
}

impl PasskeyRecordDto {
    fn from_domain(record: &PasskeyRecord) -> Self {
        Self {
            oid: record.summary.oid.as_uuid(),
            name: record.summary.name.as_str().to_owned(),
            credential_id: record.summary.credential_id.as_str().to_owned(),
            key_b64: URL_SAFE_NO_PAD.encode(record.key.as_bytes()),
        }
    }

    fn into_domain(self) -> Result<PasskeyRecord, AppError> {
        let key = URL_SAFE_NO_PAD
            .decode(self.key_b64.as_bytes())
            .map_err(AppError::internal)?;
        let credential_id =
            PasskeyCredentialId::new(self.credential_id).map_err(AppError::internal)?;
        let name = PasskeyName::new(self.name).map_err(AppError::internal)?;
        Ok(PasskeyRecord {
            summary: PasskeySummary {
                oid: PasskeyOid::from_uuid(self.oid),
                credential_id,
                name,
            },
            key: OpaquePasskeyKey::new(key),
        })
    }
}

#[derive(Serialize, Deserialize)]
struct AuthenticationState {
    ceremony_b64: String,
    credentials: Vec<PasskeyRecordDto>,
}

#[derive(Serialize, Deserialize)]
struct RegistrationState {
    ceremony_b64: String,
    recovery_codes: Vec<RecoveryCodeDto>,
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
        session: Uuid,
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
        login: Uuid,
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
        let challenge = new_challenge(
            serde_json::to_value(RegistrationState {
                ceremony_b64: URL_SAFE_NO_PAD.encode(ceremony.state.as_bytes()),
                recovery_codes: recovery_codes.iter().map(RecoveryCodeDto::from).collect(),
            })
            .map_err(AppError::internal)?,
        );
        let id = challenge.id;
        self.challenges.store(context, challenge).await?;
        Ok(PasskeyChallengeOptions {
            challenge_id: id,
            public_key: ceremony.public_key,
        })
    }

    pub async fn finish_registration(
        &self,
        user: UserOid,
        session: Uuid,
        challenge: Uuid,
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
        login: Uuid,
        challenge: Uuid,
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
        challenge: Uuid,
        name: &str,
        credential: WebAuthnClientResponse,
    ) -> Result<(), AppError> {
        let state = self
            .challenges
            .take(context, challenge)
            .await?
            .ok_or_else(invalid)?;
        let name = PasskeyName::new(name).map_err(|_| invalid())?;
        let state: RegistrationState =
            serde_json::from_value(state.state).map_err(AppError::internal)?;
        let ceremony_bytes = URL_SAFE_NO_PAD
            .decode(state.ceremony_b64.as_bytes())
            .map_err(AppError::internal)?;
        let verified = self
            .authenticator
            .finish_registration(CeremonyState::new(ceremony_bytes), credential)?;
        let recovery_codes = state
            .recovery_codes
            .into_iter()
            .map(RecoveryCodeCredentialData::from)
            .collect();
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
        login: Uuid,
    ) -> Result<PasskeyChallengeOptions, AppError> {
        let credentials = self.credentials.list_passkey_records(user).await?;
        if credentials.is_empty() {
            return Err(invalid());
        }
        let ceremony = self.authenticator.start_authentication(&credentials)?;
        let challenge = new_challenge(
            serde_json::to_value(AuthenticationState {
                ceremony_b64: URL_SAFE_NO_PAD.encode(ceremony.state.as_bytes()),
                credentials: credentials
                    .iter()
                    .map(PasskeyRecordDto::from_domain)
                    .collect(),
            })
            .map_err(AppError::internal)?,
        );
        let id = challenge.id;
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
        login: Uuid,
        assertion: &str,
    ) -> Result<(), AppError> {
        let assertion: AssertionEnvelope =
            serde_json::from_str(assertion).map_err(|_| invalid())?;
        let credential_json =
            serde_json::to_string(&assertion.credential).map_err(|_| invalid())?;
        let challenge = self
            .challenges
            .take(authentication_context(user, login), assertion.challenge_id)
            .await?
            .ok_or_else(invalid)?;
        let state: AuthenticationState =
            serde_json::from_value(challenge.state).map_err(AppError::internal)?;
        let ceremony_bytes = URL_SAFE_NO_PAD
            .decode(state.ceremony_b64.as_bytes())
            .map_err(AppError::internal)?;
        let state_credentials: Vec<PasskeyRecord> = state
            .credentials
            .into_iter()
            .map(PasskeyRecordDto::into_domain)
            .collect::<Result<_, _>>()?;
        let result = self.authenticator.finish_authentication(
            CeremonyState::new(ceremony_bytes),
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
        user_oid: user.as_uuid(),
        binding,
        method: ChallengeMethod::Passkey,
        purpose: ChallengePurpose::CredentialRegistration,
    }
}

fn authentication_context(user: UserOid, login: Uuid) -> ChallengeContext {
    ChallengeContext {
        user_oid: user.as_uuid(),
        binding: ChallengeBinding::Login(login),
        method: ChallengeMethod::Passkey,
        purpose: ChallengePurpose::Authentication,
    }
}

fn new_challenge(state: Value) -> AuthenticationChallenge {
    AuthenticationChallenge {
        id: Uuid::new_v4(),
        state,
        expires_at: Timestamp::now() + SignedDuration::from_mins(5),
    }
}

fn invalid() -> AppError {
    crate::error::codes::auth::error::InvalidCredential.into()
}

#[cfg(test)]
pub(super) mod tests;
