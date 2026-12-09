//! Typed JSONB codecs for authentication rows and all challenge payloads.

use identity_domain::{
    authentication::{
        AuthenticationContextClass, ChallengeMethod, ChallengePayload, ChallengePurpose,
        ChallengeRepositoryError, DeliveryChallengeState, DeliveryVerifier, Login, LoginOid,
        LoginRepositoryError, PasskeyAuthenticationPayload, PasskeyRegistrationPayload, Session,
        SessionOid, SessionRepositoryError, TotpEnrollmentPayload,
    },
    email::{EmailDeliveryFailure, EmailDeliveryReport, EmailDeliveryStatus},
    user::{
        OpaquePasskeyKey, PasskeyCredentialId, PasskeyName, PasskeyOid, PasskeyRecord,
        PasskeySummary, Password, RecoveryCodeCredentialData, UserOid,
    },
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, from_value, to_value};
use uuid::Uuid;

use super::super::user::PasswordRowDto;
use crate::database::{
    entity::{login, session},
    repository::shared::decode_nonnullable_expiry,
};

// ─── Login / Session JSONB & Row Codecs ──────────────────────────────────────

pub(super) fn decode_acr(value: Option<String>) -> Result<Option<AuthenticationContextClass>, ()> {
    value.map(|value| value.parse()).transpose().map_err(|_| ())
}

pub(super) fn encode_acr_list(values: &[AuthenticationContextClass]) -> Value {
    let strings: Vec<&str> = values.iter().map(|acr| acr.as_str()).collect();
    serde_json::json!(strings)
}

pub(super) fn decode_acr_list(value: Value) -> Result<Vec<AuthenticationContextClass>, ()> {
    let raw: Vec<String> = from_value(value).map_err(|_| ())?;
    raw.into_iter()
        .map(|entry| entry.parse())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ())
}

pub(super) fn decode_login(
    model: login::Model,
    client_oid: Uuid,
    client_authorization_oid: identity_domain::oauth_grant::ClientAuthorizationOid,
    session_oid: Option<SessionOid>,
    user_oid: Option<UserOid>,
) -> Result<Login, LoginRepositoryError> {
    let status = model
        .status
        .parse()
        .map_err(|_| LoginRepositoryError::InvalidStoredStatus)?;
    let acr = decode_acr(model.acr).map_err(|()| LoginRepositoryError::InvalidStoredAcr)?;
    let requested_acr_values = decode_acr_list(model.requested_acr_values)
        .map_err(|()| LoginRepositoryError::InvalidStoredAcr)?;
    Ok(Login {
        oid: LoginOid::from_uuid(model.oid),
        client_oid,
        client_authorization_oid,
        session_oid,
        user_oid,
        submitted_identifier: model.submitted_identifier,
        status,
        failed_attempts: model.failed_attempts,
        created_at: Timestamp::from(model.created_at),
        expires_at: Timestamp::from(model.expires_at),
        acr,
        requested_acr_values,
        amr: from_value(model.amr).unwrap_or_default(),
    })
}

pub(super) fn decode_session(
    model: session::Model,
    user_oid: UserOid,
) -> Result<Session, SessionRepositoryError> {
    let amr = from_value(model.amr.clone()).unwrap_or_default();
    let status = model
        .status
        .parse()
        .map_err(|_| SessionRepositoryError::InvalidStoredStatus)?;
    let acr = decode_acr(model.acr).map_err(|()| SessionRepositoryError::InvalidStoredAcr)?;
    Ok(Session {
        oid: SessionOid::from_uuid(model.oid),
        user_oid,
        status,
        device_name: model.device_name,
        device_type: model.device_type,
        os_name: model.os_name,
        os_version: model.os_version,
        browser_name: model.browser_name,
        browser_version: model.browser_version,
        user_agent: model.user_agent,
        ip_address: model.ip_address,
        last_active_at: Some(model.last_active_at.instant()),
        expires_at: decode_nonnullable_expiry(model.expires_at),
        revoked_at: model.revoked_at.map(|value| value.instant()),
        created_at: model.created_at.instant(),
        acr,
        acr_expires_at: model.acr_expires_at.map(|value| value.instant()),
        amr,
    })
}

// ─── Challenge JSONB DTOs ────────────────────────────────────────────────────

#[derive(Serialize, Deserialize)]
struct PasskeyRegistrationRowDto {
    ceremony: Value,
    recovery_codes: Vec<RecoveryCodeEntryRowDto>,
}

#[derive(Serialize, Deserialize)]
struct RecoveryCodeEntryRowDto {
    secret: PasswordRowDto,
}

#[derive(Serialize, Deserialize)]
struct PasskeyAuthenticationRowDto {
    ceremony: Value,
    credentials: Vec<PasskeyStoredCredentialRowDto>,
}

#[derive(Serialize, Deserialize)]
struct PasskeyStoredCredentialRowDto {
    id: Uuid,
    name: String,
    credential_id: String,
    key: Value,
}

#[derive(Serialize, Deserialize)]
struct TotpEnrollmentRowDto {
    enrollment_token: String,
}

#[derive(Serialize, Deserialize)]
struct EmailOtpVerifierRowDto {
    code: String,
    link: String,
}

#[derive(Serialize, Deserialize)]
struct PasswordResetVerifierRowDto {
    link: String,
}

#[derive(Serialize, Deserialize)]
struct RegistrationVerifierRowDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    link: Option<String>,
    email: String,
    email_normalized: String,
}

#[derive(Serialize, Deserialize)]
struct DeliveryStateRowDto {
    code_expires_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    verifier: Option<Value>,
}

/// What an email verification challenge keeps besides its link digest.
#[derive(Serialize, Deserialize)]
pub(super) struct VerificationStateRowDto {
    /// The address being verified, as entered, and its normalized form.
    pub email: String,
    pub email_normalized: String,
    /// The account's address when the verification was requested; any
    /// later change voids the link.
    pub current_email_normalized: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum EmailDeliveryStatusDto {
    Queued,
    Delivered,
    Failed,
}

impl From<EmailDeliveryStatus> for EmailDeliveryStatusDto {
    fn from(status: EmailDeliveryStatus) -> Self {
        match status {
            EmailDeliveryStatus::Queued => Self::Queued,
            EmailDeliveryStatus::Delivered => Self::Delivered,
            EmailDeliveryStatus::Failed => Self::Failed,
        }
    }
}

impl From<EmailDeliveryStatusDto> for EmailDeliveryStatus {
    fn from(dto: EmailDeliveryStatusDto) -> Self {
        match dto {
            EmailDeliveryStatusDto::Queued => Self::Queued,
            EmailDeliveryStatusDto::Delivered => Self::Delivered,
            EmailDeliveryStatusDto::Failed => Self::Failed,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum EmailDeliveryFailureDto {
    Expired,
    NotConfigured,
    InvalidAddress,
    AuthenticationFailed,
    Rejected,
    TransportFailed,
    SecretUnavailable,
    MessageUnreadable,
}

impl From<EmailDeliveryFailure> for EmailDeliveryFailureDto {
    fn from(failure: EmailDeliveryFailure) -> Self {
        match failure {
            EmailDeliveryFailure::Expired => Self::Expired,
            EmailDeliveryFailure::NotConfigured => Self::NotConfigured,
            EmailDeliveryFailure::InvalidAddress => Self::InvalidAddress,
            EmailDeliveryFailure::AuthenticationFailed => Self::AuthenticationFailed,
            EmailDeliveryFailure::Rejected => Self::Rejected,
            EmailDeliveryFailure::TransportFailed => Self::TransportFailed,
            EmailDeliveryFailure::SecretUnavailable => Self::SecretUnavailable,
            EmailDeliveryFailure::MessageUnreadable => Self::MessageUnreadable,
        }
    }
}

impl From<EmailDeliveryFailureDto> for EmailDeliveryFailure {
    fn from(dto: EmailDeliveryFailureDto) -> Self {
        match dto {
            EmailDeliveryFailureDto::Expired => Self::Expired,
            EmailDeliveryFailureDto::NotConfigured => Self::NotConfigured,
            EmailDeliveryFailureDto::InvalidAddress => Self::InvalidAddress,
            EmailDeliveryFailureDto::AuthenticationFailed => Self::AuthenticationFailed,
            EmailDeliveryFailureDto::Rejected => Self::Rejected,
            EmailDeliveryFailureDto::TransportFailed => Self::TransportFailed,
            EmailDeliveryFailureDto::SecretUnavailable => Self::SecretUnavailable,
            EmailDeliveryFailureDto::MessageUnreadable => Self::MessageUnreadable,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct EmailDeliveryReportDto {
    pub status: EmailDeliveryStatusDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<EmailDeliveryFailureDto>,
    pub at: Timestamp,
}

impl From<EmailDeliveryReport> for EmailDeliveryReportDto {
    fn from(report: EmailDeliveryReport) -> Self {
        Self {
            status: report.status.into(),
            failure: report.failure.map(Into::into),
            at: report.at,
        }
    }
}

impl From<EmailDeliveryReportDto> for EmailDeliveryReport {
    fn from(dto: EmailDeliveryReportDto) -> Self {
        Self {
            status: dto.status.into(),
            failure: dto.failure.map(Into::into),
            at: dto.at,
        }
    }
}

/// What an invitation challenge keeps besides its link digest.
#[derive(Serialize, Deserialize)]
pub(super) struct InvitationStateRowDto {
    /// The account's address when the invitation was sent; a later change
    /// of the address voids the link.
    pub email_normalized: String,
    /// Where the invitation email stands; the delivery worker updates it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<EmailDeliveryReportDto>,
}

fn corrupt(message: impl Into<String>) -> ChallengeRepositoryError {
    ChallengeRepositoryError::CorruptedData(message.into())
}

pub(super) fn encode_challenge_payload(
    payload: &ChallengePayload,
) -> Result<Value, ChallengeRepositoryError> {
    match payload {
        ChallengePayload::PasskeyRegistration(data) => {
            let ceremony =
                serde_json::from_slice(&data.ceremony_state).map_err(|e| corrupt(e.to_string()))?;
            to_value(PasskeyRegistrationRowDto {
                ceremony,
                recovery_codes: data
                    .recovery_codes
                    .iter()
                    .map(|entry| RecoveryCodeEntryRowDto {
                        secret: PasswordRowDto::from(&entry.secret),
                    })
                    .collect(),
            })
        }
        ChallengePayload::PasskeyAuthentication(data) => {
            let ceremony =
                serde_json::from_slice(&data.ceremony_state).map_err(|e| corrupt(e.to_string()))?;
            let mut credentials = Vec::with_capacity(data.credentials.len());
            for cred in &data.credentials {
                let key = serde_json::from_slice(cred.key.as_bytes())
                    .map_err(|e| corrupt(e.to_string()))?;
                credentials.push(PasskeyStoredCredentialRowDto {
                    id: cred.summary.oid.as_uuid(),
                    name: cred.summary.name.as_str().to_owned(),
                    credential_id: cred.summary.credential_id.as_str().to_owned(),
                    key,
                });
            }
            to_value(PasskeyAuthenticationRowDto {
                ceremony,
                credentials,
            })
        }
        ChallengePayload::TotpEnrollment(data) => to_value(TotpEnrollmentRowDto {
            enrollment_token: data.enrollment_token.clone(),
        }),
        ChallengePayload::Delivery(state) => encode_delivery_state(state),
    }
    .map_err(|error| corrupt(error.to_string()))
}

pub(super) fn encode_delivery_state(
    state: &DeliveryChallengeState,
) -> Result<Value, serde_json::Error> {
    let verifier = state
        .verifier
        .as_ref()
        .map(|verifier| match verifier {
            DeliveryVerifier::EmailOtp { code, link } => to_value(EmailOtpVerifierRowDto {
                code: code.clone(),
                link: link.clone(),
            }),
            DeliveryVerifier::PasswordReset { link } => {
                to_value(PasswordResetVerifierRowDto { link: link.clone() })
            }
            DeliveryVerifier::Registration {
                link,
                email,
                email_normalized,
            } => to_value(RegistrationVerifierRowDto {
                link: link.clone(),
                email: email.clone(),
                email_normalized: email_normalized.clone(),
            }),
        })
        .transpose()?;
    to_value(DeliveryStateRowDto {
        code_expires_at: state.code_expires_at,
        verifier,
    })
}

pub(super) fn decode_challenge_payload(
    purpose: ChallengePurpose,
    method: ChallengeMethod,
    value: Value,
) -> Result<ChallengePayload, ChallengeRepositoryError> {
    match (method, purpose) {
        (ChallengeMethod::Passkey, ChallengePurpose::CredentialRegistration) => {
            let dto: PasskeyRegistrationRowDto =
                from_value(value).map_err(|error| corrupt(error.to_string()))?;
            let ceremony_state = serde_json::to_vec(&dto.ceremony)
                .map_err(|error| corrupt(error.to_string()))?
                .into_boxed_slice();
            let recovery_codes = dto
                .recovery_codes
                .into_iter()
                .map(|entry| RecoveryCodeCredentialData {
                    secret: Password::from(entry.secret),
                })
                .collect();
            Ok(ChallengePayload::PasskeyRegistration(
                PasskeyRegistrationPayload {
                    ceremony_state,
                    recovery_codes,
                },
            ))
        }
        (ChallengeMethod::Passkey, ChallengePurpose::Authentication) => {
            let dto: PasskeyAuthenticationRowDto =
                from_value(value).map_err(|error| corrupt(error.to_string()))?;
            let ceremony_state = serde_json::to_vec(&dto.ceremony)
                .map_err(|error| corrupt(error.to_string()))?
                .into_boxed_slice();
            let mut credentials = Vec::with_capacity(dto.credentials.len());
            for cred in dto.credentials {
                let name = PasskeyName::new(cred.name)
                    .map_err(|error| corrupt(format!("invalid passkey name: {error:?}")))?;
                let credential_id =
                    PasskeyCredentialId::new(cred.credential_id).map_err(|error| {
                        corrupt(format!("invalid passkey credential id: {error:?}"))
                    })?;
                let key =
                    serde_json::to_vec(&cred.key).map_err(|error| corrupt(error.to_string()))?;
                credentials.push(PasskeyRecord {
                    summary: PasskeySummary {
                        oid: PasskeyOid::from_uuid(cred.id),
                        name,
                        credential_id,
                    },
                    key: OpaquePasskeyKey::new(key),
                });
            }
            Ok(ChallengePayload::PasskeyAuthentication(
                PasskeyAuthenticationPayload {
                    ceremony_state,
                    credentials,
                },
            ))
        }
        (ChallengeMethod::Totp, ChallengePurpose::CredentialRegistration) => {
            let dto: TotpEnrollmentRowDto =
                from_value(value).map_err(|error| corrupt(error.to_string()))?;
            Ok(ChallengePayload::TotpEnrollment(TotpEnrollmentPayload {
                enrollment_token: dto.enrollment_token,
            }))
        }
        (
            ChallengeMethod::EmailOtp,
            ChallengePurpose::Authentication
            | ChallengePurpose::PasswordReset
            | ChallengePurpose::Registration,
        ) => {
            let dto: DeliveryStateRowDto =
                from_value(value).map_err(|error| corrupt(error.to_string()))?;
            let verifier = dto
                .verifier
                .map(|raw| decode_delivery_verifier(purpose, raw))
                .transpose()?;
            Ok(ChallengePayload::Delivery(DeliveryChallengeState {
                code_expires_at: dto.code_expires_at,
                verifier,
            }))
        }
        _ => Err(corrupt(format!(
            "unsupported challenge method/purpose combination: {}/{}",
            method.as_str(),
            purpose.as_str()
        ))),
    }
}

fn decode_delivery_verifier(
    purpose: ChallengePurpose,
    value: Value,
) -> Result<DeliveryVerifier, ChallengeRepositoryError> {
    match purpose {
        ChallengePurpose::Authentication => {
            let dto: EmailOtpVerifierRowDto =
                from_value(value).map_err(|error| corrupt(error.to_string()))?;
            Ok(DeliveryVerifier::EmailOtp {
                code: dto.code,
                link: dto.link,
            })
        }
        ChallengePurpose::PasswordReset => {
            let dto: PasswordResetVerifierRowDto =
                from_value(value).map_err(|error| corrupt(error.to_string()))?;
            Ok(DeliveryVerifier::PasswordReset { link: dto.link })
        }
        ChallengePurpose::Registration => {
            let dto: RegistrationVerifierRowDto =
                from_value(value).map_err(|error| corrupt(error.to_string()))?;
            Ok(DeliveryVerifier::Registration {
                link: dto.link,
                email: dto.email,
                email_normalized: dto.email_normalized,
            })
        }
        _ => Err(corrupt(format!(
            "unexpected delivery verifier purpose: {}",
            purpose.as_str()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use identity_domain::{
        authentication::{LoginStatus, SessionStatus},
        user::{Argon2Options, Argon2Password, Argon2Variant, Argon2Version},
    };
    use serde_json::json;

    #[test]
    fn challenge_payload_jsonb_round_trips_all_eight_flows_and_voided_delivery() {
        let now = "2026-06-01T12:00:00Z".parse::<Timestamp>().unwrap();

        // 1. EmailOtp delivery
        let email_otp = ChallengePayload::Delivery(DeliveryChallengeState {
            code_expires_at: now,
            verifier: Some(DeliveryVerifier::EmailOtp {
                code: "code-digest".to_owned(),
                link: "link-digest".to_owned(),
            }),
        });
        let raw = encode_challenge_payload(&email_otp).unwrap();
        assert_eq!(
            raw,
            json!({
                "code_expires_at": "2026-06-01T12:00:00Z",
                "verifier": { "code": "code-digest", "link": "link-digest" }
            })
        );
        assert_eq!(
            decode_challenge_payload(
                ChallengePurpose::Authentication,
                ChallengeMethod::EmailOtp,
                raw
            )
            .unwrap(),
            email_otp
        );

        // 2. PasswordReset delivery
        let password_reset = ChallengePayload::Delivery(DeliveryChallengeState {
            code_expires_at: now,
            verifier: Some(DeliveryVerifier::PasswordReset {
                link: "reset-digest".to_owned(),
            }),
        });
        let raw = encode_challenge_payload(&password_reset).unwrap();
        assert_eq!(
            raw,
            json!({
                "code_expires_at": "2026-06-01T12:00:00Z",
                "verifier": { "link": "reset-digest" }
            })
        );
        assert_eq!(
            decode_challenge_payload(
                ChallengePurpose::PasswordReset,
                ChallengeMethod::EmailOtp,
                raw
            )
            .unwrap(),
            password_reset
        );

        // 3. Registration delivery (with link and without link)
        for link in [Some("reg-digest".to_owned()), None] {
            let registration = ChallengePayload::Delivery(DeliveryChallengeState {
                code_expires_at: now,
                verifier: Some(DeliveryVerifier::Registration {
                    link: link.clone(),
                    email: "Ada@Example.com".to_owned(),
                    email_normalized: "ada@example.com".to_owned(),
                }),
            });
            let raw = encode_challenge_payload(&registration).unwrap();
            assert_eq!(
                decode_challenge_payload(
                    ChallengePurpose::Registration,
                    ChallengeMethod::EmailOtp,
                    raw
                )
                .unwrap(),
                registration
            );
        }

        // 4. Voided delivery (verifier omitted)
        let voided = ChallengePayload::Delivery(DeliveryChallengeState {
            code_expires_at: now,
            verifier: None,
        });
        let raw = encode_challenge_payload(&voided).unwrap();
        assert_eq!(raw, json!({ "code_expires_at": "2026-06-01T12:00:00Z" }));
        assert_eq!(
            decode_challenge_payload(
                ChallengePurpose::Authentication,
                ChallengeMethod::EmailOtp,
                raw
            )
            .unwrap(),
            voided
        );

        // 5. TotpEnrollment
        let totp = ChallengePayload::TotpEnrollment(TotpEnrollmentPayload {
            enrollment_token: "sealed-totp".to_owned(),
        });
        let raw = encode_challenge_payload(&totp).unwrap();
        assert_eq!(raw, json!({ "enrollment_token": "sealed-totp" }));
        assert_eq!(
            decode_challenge_payload(
                ChallengePurpose::CredentialRegistration,
                ChallengeMethod::Totp,
                raw
            )
            .unwrap(),
            totp
        );

        // 6. PasskeyRegistration
        let passkey_reg = ChallengePayload::PasskeyRegistration(PasskeyRegistrationPayload {
            ceremony_state: br#"{"challenge":"reg-1"}"#.to_vec().into_boxed_slice(),
            recovery_codes: vec![RecoveryCodeCredentialData {
                secret: Password::Argon2(Argon2Password {
                    hash: "hash".to_owned(),
                    salt: "salt".to_owned(),
                    options: Argon2Options {
                        variant: Argon2Variant::Argon2id,
                        version: Argon2Version::Argon2013,
                        time_cost: 3,
                        memory_cost: 65_536,
                        parallelism: 4,
                    },
                }),
            }],
        });
        let raw = encode_challenge_payload(&passkey_reg).unwrap();
        assert_eq!(raw["ceremony"], json!({ "challenge": "reg-1" }));
        assert_eq!(
            decode_challenge_payload(
                ChallengePurpose::CredentialRegistration,
                ChallengeMethod::Passkey,
                raw
            )
            .unwrap(),
            passkey_reg
        );

        // 7. PasskeyAuthentication
        let cred_oid = PasskeyOid::generate();
        let passkey_auth = ChallengePayload::PasskeyAuthentication(PasskeyAuthenticationPayload {
            ceremony_state: br#"{"challenge":"auth-1"}"#.to_vec().into_boxed_slice(),
            credentials: vec![PasskeyRecord {
                summary: PasskeySummary {
                    oid: cred_oid,
                    name: PasskeyName::new("YubiKey").unwrap(),
                    credential_id: PasskeyCredentialId::new("cred-1").unwrap(),
                },
                key: OpaquePasskeyKey::new(br#"{"kty":"OKP"}"#.to_vec()),
            }],
        });
        let raw = encode_challenge_payload(&passkey_auth).unwrap();
        assert_eq!(raw["ceremony"], json!({ "challenge": "auth-1" }));
        assert_eq!(raw["credentials"][0]["id"], json!(cred_oid.as_uuid()));
        assert_eq!(raw["credentials"][0]["key"], json!({ "kty": "OKP" }));
        assert_eq!(
            decode_challenge_payload(
                ChallengePurpose::Authentication,
                ChallengeMethod::Passkey,
                raw
            )
            .unwrap(),
            passkey_auth
        );

        // 8a. Account-bound VerificationState
        let verification = VerificationStateRowDto {
            email: "Ada.New@Example.com".to_owned(),
            email_normalized: "ada.new@example.com".to_owned(),
            current_email_normalized: "ada@example.com".to_owned(),
        };
        let raw = to_value(&verification).unwrap();
        let decoded: VerificationStateRowDto = from_value(raw).unwrap();
        assert_eq!(decoded.email_normalized, "ada.new@example.com");

        // 8b. Account-bound InvitationState
        let invitation = InvitationStateRowDto {
            email_normalized: "ada@example.com".to_owned(),
            delivery: Some(EmailDeliveryReport::queued(now).into()),
        };
        let raw = to_value(&invitation).unwrap();
        let decoded: InvitationStateRowDto = from_value(raw).unwrap();
        assert_eq!(decoded.email_normalized, "ada@example.com");
        assert!(decoded.delivery.is_some());
    }

    #[test]
    fn login_and_session_jsonb_round_trip() {
        let now = "2026-06-01T12:00:00Z".parse::<Timestamp>().unwrap();
        let acrs = vec![
            AuthenticationContextClass::SingleFactor,
            AuthenticationContextClass::MultiFactor,
        ];
        let encoded_acrs = encode_acr_list(&acrs);
        assert_eq!(encoded_acrs, json!(["aal1", "aal2"]));
        assert_eq!(decode_acr_list(encoded_acrs).unwrap(), acrs);

        let login_row = login::Model {
            id: 1,
            oid: Uuid::new_v4(),
            client_id: 2,
            client_authorization_id: 3,
            session_id: None,
            user_id: None,
            submitted_identifier: Some("ada".to_owned()),
            status: LoginStatus::CREATED.as_str().to_owned(),
            failure_reason: None,
            failed_attempts: 0,
            acr: Some("aal1".to_owned()),
            requested_acr_values: json!(["aal1", "aal2"]),
            amr: json!(["pwd"]),
            expires_at: now.into(),
            created_at: now.into(),
            updated_at: None,
        };
        let decoded_login = decode_login(
            login_row,
            Uuid::new_v4(),
            identity_domain::oauth_grant::ClientAuthorizationOid::generate(),
            None,
            None,
        )
        .unwrap();
        assert_eq!(decoded_login.status, LoginStatus::CREATED);
        assert_eq!(
            decoded_login.acr,
            Some(AuthenticationContextClass::SingleFactor)
        );
        assert_eq!(decoded_login.requested_acr_values, acrs);
        assert_eq!(decoded_login.amr, vec!["pwd".to_owned()]);

        let session_row = session::Model {
            id: 1,
            oid: Uuid::new_v4(),
            user_id: 2,
            status: SessionStatus::ACTIVE.as_str().to_owned(),
            acr: Some("aal2".to_owned()),
            acr_expires_at: Some(now.into()),
            amr: json!(["pwd", "otp"]),
            device_name: None,
            device_type: None,
            os_name: None,
            os_version: None,
            browser_name: None,
            browser_version: None,
            user_agent: None,
            ip_address: None,
            country: None,
            city: None,
            last_active_at: now.into(),
            authenticated_at: Some(now.into()),
            expires_at: now.into(),
            revoked_at: None,
            created_at: now.into(),
            updated_at: None,
        };
        let decoded_session = decode_session(session_row, UserOid::generate()).unwrap();
        assert_eq!(decoded_session.status, SessionStatus::ACTIVE);
        assert_eq!(
            decoded_session.acr,
            Some(AuthenticationContextClass::MultiFactor)
        );
        assert_eq!(
            decoded_session.amr,
            vec!["pwd".to_owned(), "otp".to_owned()]
        );
    }
}
