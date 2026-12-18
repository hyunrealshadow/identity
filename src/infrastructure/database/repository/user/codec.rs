//! Persistence codecs for `user` and `user_credential` JSONB payloads.
//!
//! All database JSONB serialization and deserialization lives here so the
//! domain layer stays free of `serde` and `serde_json` while preserving 100%
//! compatibility with existing PostgreSQL rows.

use identity_domain::{
    audit::{AuditChanges, AuditField},
    secret::{HeldSecret, Sealed, SealedSecret, SecretRef},
    user::{
        Argon2Options, Argon2Password, Argon2Variant, Argon2Version, CredentialData,
        CredentialType, MfaMethod, OpaquePasskeyKey, OtpAlgorithm, OtpCredentialData,
        PasskeyCredentialData, PasskeyCredentialId, PasskeyName, PasskeyOid, PasskeyRecord,
        PasskeySummary, Password, RecoveryCodeCredentialData, RequiredAction, RequiredActions,
        User, UserOid, UserTheme,
        repository::{UserCredentialRepositoryError, UserRepositoryError},
    },
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::database::{entity::user, repository::secret::reference::SecretRefJson};

// ─── User Row Mapping & Preferences ──────────────────────────────────────────

pub(crate) fn to_domain(m: user::Model) -> Result<User, UserRepositoryError> {
    let preferred_mfa_method = match m.preferences.get("preferred_mfa_method") {
        Some(value) => value
            .as_str()
            .and_then(|s| s.parse::<MfaMethod>().ok())
            .ok_or(UserRepositoryError::InvalidStoredMfaPreference)?,
        None => MfaMethod::default(),
    };
    let theme = m
        .preferences
        .get("theme")
        .and_then(Value::as_str)
        .map(str::parse::<UserTheme>)
        .transpose()
        .map_err(|_| UserRepositoryError::InvalidStoredTheme)?;
    let required_actions = stored_required_actions(&m.required_actions)?;
    Ok(User {
        oid: UserOid::from_uuid(m.oid),
        version: m.version,
        email: m.email,
        email_normalized: m.email_normalized,
        name: m.name,
        name_normalized: m.name_normalized,
        given_name: m.given_name,
        family_name: m.family_name,
        middle_name: m.middle_name,
        nickname: m.nickname,
        profile: m.profile,
        picture: m.picture,
        website: m.website,
        gender: m.gender,
        birthdate: m.birthdate,
        zoneinfo: m.zone_info,
        locale: m.locale,
        theme,
        preferred_mfa_method,
        email_verified: m.email_verified,
        phone_number: m.phone_number,
        phone_number_verified: m.phone_number_verified,
        address_formatted: m.address_formatted,
        address_street_address: m.address_street_address,
        address_locality: m.address_locality,
        address_region: m.address_region,
        address_postal_code: m.address_postal_code,
        address_country: m.address_country,
        failed_attempts: m.failed_attempts,
        enabled: m.enabled,
        locked: m.locked,
        locked_until: m.locked_until.map(Timestamp::from),
        required_actions,
        created_at: Timestamp::from(m.created_at),
        updated_at: m.updated_at.map(Timestamp::from),
    })
}

/// Decode the stored `required_actions` array.
pub(crate) fn stored_required_actions(
    value: &Value,
) -> Result<RequiredActions, UserRepositoryError> {
    let items = value
        .as_array()
        .ok_or(UserRepositoryError::InvalidStoredRequiredActions)?;
    let mut actions = RequiredActions::new();
    for item in items {
        let code = item
            .as_str()
            .ok_or(UserRepositoryError::InvalidStoredRequiredActions)?;
        let action = code
            .parse::<RequiredAction>()
            .map_err(|_| UserRepositoryError::InvalidStoredRequiredActions)?;
        actions.insert(action);
    }
    Ok(actions)
}

/// The stored action codes, for audit membership changes.
fn stored_action_codes(value: &Value) -> impl Iterator<Item = &str> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

/// Encode an action set as the sorted array `required_actions` stores.
pub(crate) fn required_actions_value(actions: &RequiredActions) -> Value {
    Value::Array(
        actions
            .iter()
            .map(|action| Value::String(action.as_str().to_owned()))
            .collect(),
    )
}

pub(crate) fn update_theme_preference(preferences: &mut Value, theme: Option<UserTheme>) {
    if !preferences.is_object() {
        *preferences = json!({});
    }
    let object = preferences
        .as_object_mut()
        .expect("normalized preference value must be an object");
    match theme {
        Some(theme) => {
            object.insert("theme".to_owned(), Value::String(theme.to_string()));
        }
        None => {
            object.remove("theme");
        }
    }
}

pub(crate) fn update_preferred_mfa_method(preferences: &mut Value, method: MfaMethod) {
    if !preferences.is_object() {
        *preferences = json!({});
    }
    if let Some(object) = preferences.as_object_mut() {
        object.insert(
            "preferred_mfa_method".to_owned(),
            Value::String(method.as_str().to_owned()),
        );
    }
}

/// Records every changed user attribute between two stored versions.
pub(crate) fn user_attribute_changes(
    changes: &mut AuditChanges,
    before: &user::Model,
    after: &user::Model,
) {
    changes
        .diff(AuditField::Username, &before.name, &after.name)
        .diff(AuditField::Email, &before.email, &after.email)
        .diff(
            AuditField::EmailVerified,
            &before.email_verified,
            &after.email_verified,
        )
        .members(
            AuditField::RequiredActions,
            stored_action_codes(&before.required_actions),
            stored_action_codes(&after.required_actions),
        )
        .diff(
            AuditField::PhoneNumber,
            &before.phone_number,
            &after.phone_number,
        )
        .diff(AuditField::Nickname, &before.nickname, &after.nickname)
        .diff(AuditField::GivenName, &before.given_name, &after.given_name)
        .diff(
            AuditField::FamilyName,
            &before.family_name,
            &after.family_name,
        )
        .diff(
            AuditField::MiddleName,
            &before.middle_name,
            &after.middle_name,
        )
        .diff(AuditField::Profile, &before.profile, &after.profile)
        .diff(AuditField::Picture, &before.picture, &after.picture)
        .diff(AuditField::Website, &before.website, &after.website)
        .diff(AuditField::Gender, &before.gender, &after.gender)
        .diff(AuditField::Birthdate, &before.birthdate, &after.birthdate)
        .diff(AuditField::TimeZone, &before.zone_info, &after.zone_info)
        .diff(AuditField::Locale, &before.locale, &after.locale)
        .diff(
            AuditField::Preferences,
            &identity_application::audit::audit_value_from_json(before.preferences.clone()),
            &identity_application::audit::audit_value_from_json(after.preferences.clone()),
        )
        .diff(AuditField::Address, &address(before), &address(after))
        .diff(AuditField::Enabled, &before.enabled, &after.enabled);
}

fn address(model: &user::Model) -> [&Option<String>; 6] {
    [
        &model.address_formatted,
        &model.address_street_address,
        &model.address_locality,
        &model.address_region,
        &model.address_postal_code,
        &model.address_country,
    ]
}

// ─── Credential JSONB DTOs ───────────────────────────────────────────────────

#[derive(Serialize, Deserialize)]
pub(crate) enum Argon2VariantRowDto {
    #[serde(rename = "id")]
    Argon2id,
    #[serde(rename = "i")]
    Argon2i,
}

#[derive(Serialize, Deserialize)]
pub(crate) enum Argon2VersionRowDto {
    #[serde(rename = "1.3")]
    Argon2013,
    #[serde(rename = "1.0")]
    Argon2010,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Argon2OptionsRowDto {
    variant: Argon2VariantRowDto,
    version: Argon2VersionRowDto,
    time_cost: u32,
    memory_cost: u32,
    parallelism: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "algorithm")]
pub(crate) enum PasswordRowDto {
    #[serde(rename = "argon2")]
    Argon2 {
        hash: String,
        salt: String,
        options: Argon2OptionsRowDto,
    },
}

impl From<&Password> for PasswordRowDto {
    fn from(password: &Password) -> Self {
        let Password::Argon2(password) = password;
        Self::Argon2 {
            hash: password.hash.clone(),
            salt: password.salt.clone(),
            options: Argon2OptionsRowDto {
                variant: match password.options.variant {
                    Argon2Variant::Argon2id => Argon2VariantRowDto::Argon2id,
                    Argon2Variant::Argon2i => Argon2VariantRowDto::Argon2i,
                },
                version: match password.options.version {
                    Argon2Version::Argon2013 => Argon2VersionRowDto::Argon2013,
                    Argon2Version::Argon2010 => Argon2VersionRowDto::Argon2010,
                },
                time_cost: password.options.time_cost,
                memory_cost: password.options.memory_cost,
                parallelism: password.options.parallelism,
            },
        }
    }
}

impl From<PasswordRowDto> for Password {
    fn from(dto: PasswordRowDto) -> Self {
        let PasswordRowDto::Argon2 {
            hash,
            salt,
            options,
        } = dto;
        Self::Argon2(Argon2Password {
            hash,
            salt,
            options: Argon2Options {
                variant: match options.variant {
                    Argon2VariantRowDto::Argon2id => Argon2Variant::Argon2id,
                    Argon2VariantRowDto::Argon2i => Argon2Variant::Argon2i,
                },
                version: match options.version {
                    Argon2VersionRowDto::Argon2013 => Argon2Version::Argon2013,
                    Argon2VersionRowDto::Argon2010 => Argon2Version::Argon2010,
                },
                time_cost: options.time_cost,
                memory_cost: options.memory_cost,
                parallelism: options.parallelism,
            },
        })
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
enum OtpAlgorithmRowDto {
    Sha1,
    #[default]
    Sha256,
    Sha512,
}

/// A TOTP credential as stored: its seed is a reference to a sealed secret.
#[derive(Serialize, Deserialize)]
struct OtpRowDto {
    secret: SecretRefJson,
    digits: u8,
    #[serde(default = "default_otp_period")]
    period: u32,
    #[serde(default)]
    algorithm: OtpAlgorithmRowDto,
    #[serde(default)]
    last_used_counter: Option<u64>,
}

fn default_otp_period() -> u32 {
    30
}

impl OtpRowDto {
    fn new<S>(otp: &OtpCredentialData<S>, seed: SecretRef) -> Self {
        Self {
            secret: seed.into(),
            digits: otp.digits,
            period: otp.period,
            algorithm: match otp.algorithm {
                OtpAlgorithm::Sha1 => OtpAlgorithmRowDto::Sha1,
                OtpAlgorithm::Sha256 => OtpAlgorithmRowDto::Sha256,
                OtpAlgorithm::Sha512 => OtpAlgorithmRowDto::Sha512,
            },
            last_used_counter: otp.last_used_counter,
        }
    }
}

impl From<OtpRowDto> for OtpCredentialData<SecretRef> {
    fn from(dto: OtpRowDto) -> Self {
        Self {
            secret: dto.secret.into(),
            digits: dto.digits,
            period: dto.period,
            algorithm: match dto.algorithm {
                OtpAlgorithmRowDto::Sha1 => OtpAlgorithm::Sha1,
                OtpAlgorithmRowDto::Sha256 => OtpAlgorithm::Sha256,
                OtpAlgorithmRowDto::Sha512 => OtpAlgorithm::Sha512,
            },
            last_used_counter: dto.last_used_counter,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct RecoveryCodeRowDto {
    secret: PasswordRowDto,
}

impl From<&RecoveryCodeCredentialData> for RecoveryCodeRowDto {
    fn from(code: &RecoveryCodeCredentialData) -> Self {
        Self {
            secret: PasswordRowDto::from(&code.secret),
        }
    }
}

impl From<RecoveryCodeRowDto> for RecoveryCodeCredentialData {
    fn from(dto: RecoveryCodeRowDto) -> Self {
        Self {
            secret: Password::from(dto.secret),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct PasskeyRowDto {
    name: String,
    credential_id: String,
    key: Value,
}

fn corrupt(error: impl std::fmt::Display) -> UserCredentialRepositoryError {
    UserCredentialRepositoryError::CorruptedData {
        reason: error.to_string(),
    }
}

pub(crate) fn encode_password(password: &Password) -> Result<Value, UserCredentialRepositoryError> {
    serde_json::to_value(PasswordRowDto::from(password)).map_err(corrupt)
}

pub(crate) fn encode_temporary_password(
    password: &Password,
) -> Result<Value, UserCredentialRepositoryError> {
    let mut value = encode_password(password)?;
    if let Some(object) = value.as_object_mut() {
        object.insert("temporary".to_owned(), json!(true));
    }
    Ok(value)
}

pub(crate) fn decode_password(value: Value) -> Result<Password, UserCredentialRepositoryError> {
    serde_json::from_value::<PasswordRowDto>(value)
        .map(Password::from)
        .map_err(corrupt)
}

/// The stored form of a TOTP credential whose seed is sealed as `otp.secret`.
pub(crate) fn encode_otp(
    otp: &Sealed<OtpCredentialData>,
) -> Result<Value, UserCredentialRepositoryError> {
    serde_json::to_value(OtpRowDto::new(otp, otp.secret.reference)).map_err(corrupt)
}

/// A stored TOTP credential, naming the sealed secret that holds its seed.
pub(crate) fn decode_otp(
    value: Value,
) -> Result<OtpCredentialData<SecretRef>, UserCredentialRepositoryError> {
    serde_json::from_value::<OtpRowDto>(value)
        .map(OtpCredentialData::from)
        .map_err(corrupt)
}

pub(crate) fn encode_recovery_code(
    code: &RecoveryCodeCredentialData,
) -> Result<Value, UserCredentialRepositoryError> {
    serde_json::to_value(RecoveryCodeRowDto::from(code)).map_err(corrupt)
}

pub(crate) fn decode_recovery_code(
    value: Value,
) -> Result<RecoveryCodeCredentialData, UserCredentialRepositoryError> {
    serde_json::from_value::<RecoveryCodeRowDto>(value)
        .map(RecoveryCodeCredentialData::from)
        .map_err(corrupt)
}

pub(crate) fn encode_passkey_record(
    record: &PasskeyRecord,
) -> Result<Value, UserCredentialRepositoryError> {
    let key: Value = serde_json::from_slice(record.key.as_bytes()).map_err(corrupt)?;
    serde_json::to_value(PasskeyRowDto {
        name: record.summary.name.as_str().to_owned(),
        credential_id: record.summary.credential_id.as_str().to_owned(),
        key,
    })
    .map_err(corrupt)
}

pub(crate) fn decode_passkey_data(
    value: Value,
) -> Result<PasskeyCredentialData, UserCredentialRepositoryError> {
    let dto = serde_json::from_value::<PasskeyRowDto>(value).map_err(corrupt)?;
    let name = PasskeyName::new(dto.name).map_err(corrupt)?;
    let credential_id = PasskeyCredentialId::new(dto.credential_id).map_err(corrupt)?;
    let key = serde_json::to_vec(&dto.key).map_err(corrupt)?;
    Ok(PasskeyCredentialData {
        name,
        credential_id,
        key: OpaquePasskeyKey::new(key),
    })
}

pub(crate) fn decode_passkey_record(
    oid: Uuid,
    value: Value,
) -> Result<PasskeyRecord, UserCredentialRepositoryError> {
    let data = decode_passkey_data(value)?;
    Ok(PasskeyRecord {
        summary: PasskeySummary {
            oid: PasskeyOid::from_uuid(oid),
            credential_id: data.credential_id,
            name: data.name,
        },
        key: data.key,
    })
}

pub(crate) fn decode_passkey_summary(
    oid: Uuid,
    name: Option<String>,
    credential_id: Option<String>,
) -> Result<PasskeySummary, UserCredentialRepositoryError> {
    let name = name
        .ok_or_else(|| corrupt("missing passkey name"))
        .and_then(|value| PasskeyName::new(value).map_err(corrupt))?;
    let credential_id = credential_id
        .ok_or_else(|| corrupt("missing passkey credential_id"))
        .and_then(|value| PasskeyCredentialId::new(value).map_err(corrupt))?;
    Ok(PasskeySummary {
        oid: PasskeyOid::from_uuid(oid),
        credential_id,
        name,
    })
}

/// A stored credential. `secrets` are the secrets stored for it; a TOTP
/// credential holds the one its seed references, if it is among them.
pub(crate) fn decode_credential_data(
    credential_type: CredentialType,
    value: Value,
    secrets: Vec<SealedSecret>,
) -> Result<CredentialData, UserCredentialRepositoryError> {
    match credential_type {
        CredentialType::Password => decode_password(value).map(CredentialData::Password),
        CredentialType::Otp => decode_otp(value).map(|otp| {
            let seed = otp.secret;
            let sealed = secrets.into_iter().find(|sealed| sealed.reference == seed);
            let held = HeldSecret::new(seed, sealed);
            CredentialData::Otp(OtpCredentialData {
                secret: held,
                digits: otp.digits,
                period: otp.period,
                algorithm: otp.algorithm,
                last_used_counter: otp.last_used_counter,
            })
        }),
        CredentialType::RecoveryCode | CredentialType::EmailOtp => {
            decode_recovery_code(value).map(CredentialData::RecoveryCode)
        }
        CredentialType::Passkey => decode_passkey_data(value).map(CredentialData::Passkey),
    }
}

#[cfg(test)]
mod tests {
    use identity_domain::user::{
        Argon2Variant, Argon2Version, CredentialType, OtpAlgorithm, Password,
        repository::UserCredentialRepositoryError,
    };
    use serde_json::json;
    use uuid::Uuid;

    use super::{
        decode_credential_data, decode_otp, decode_passkey_record, decode_password,
        decode_recovery_code, encode_passkey_record, encode_password, encode_recovery_code,
        encode_temporary_password,
    };

    #[test]
    fn password_jsonb_round_trips_legacy_and_temporary_formats() {
        let legacy = json!({
            "algorithm": "argon2",
            "hash": "$argon2id$v=19$m=65536,t=3,p=4$salt$hash",
            "salt": "salt",
            "options": {
                "variant": "id",
                "version": "1.3",
                "time_cost": 3,
                "memory_cost": 65536,
                "parallelism": 4
            }
        });
        let decoded = decode_password(legacy.clone()).unwrap();
        let Password::Argon2(ref inner) = decoded;
        assert_eq!(inner.options.variant, Argon2Variant::Argon2id);
        assert_eq!(inner.options.version, Argon2Version::Argon2013);
        assert_eq!(encode_password(&decoded).unwrap(), legacy);

        let temporary = encode_temporary_password(&decoded).unwrap();
        assert_eq!(temporary["temporary"], json!(true));
        assert_eq!(decode_password(temporary).unwrap(), decoded);
    }

    #[test]
    fn otp_jsonb_holds_a_seed_reference_and_fills_defaults() {
        let seed = Uuid::new_v4();
        let full = json!({
            "secret": {"secret_ref": seed},
            "digits": 6,
            "period": 60,
            "algorithm": "SHA512",
            "last_used_counter": 42
        });
        let decoded = decode_otp(full).unwrap();
        assert_eq!(decoded.secret.as_uuid(), seed);
        assert_eq!(decoded.algorithm, OtpAlgorithm::Sha512);
        assert_eq!(decoded.period, 60);
        assert_eq!(decoded.last_used_counter, Some(42));

        let minimal = json!({
            "secret": {"secret_ref": seed},
            "digits": 6
        });
        let minimal_decoded = decode_otp(minimal).unwrap();
        assert_eq!(minimal_decoded.period, 30);
        assert_eq!(minimal_decoded.algorithm, OtpAlgorithm::Sha256);
        assert_eq!(minimal_decoded.last_used_counter, None);
    }

    #[test]
    fn otp_jsonb_with_a_plaintext_seed_is_corrupt() {
        let plaintext = json!({"secret": "JBSWY3DPEHPK3PXP", "digits": 6});

        assert!(matches!(
            decode_otp(plaintext),
            Err(UserCredentialRepositoryError::CorruptedData { .. })
        ));
    }

    #[test]
    fn recovery_code_jsonb_round_trips_legacy_format() {
        let legacy = json!({
            "secret": {
                "algorithm": "argon2",
                "hash": "recovery-hash",
                "salt": "recovery-salt",
                "options": {
                    "variant": "i",
                    "version": "1.0",
                    "time_cost": 2,
                    "memory_cost": 19456,
                    "parallelism": 1
                }
            }
        });
        let decoded = decode_recovery_code(legacy.clone()).unwrap();
        assert_eq!(encode_recovery_code(&decoded).unwrap(), legacy);
    }

    #[test]
    fn passkey_jsonb_round_trips_preserving_nested_key_verbatim() {
        let oid = Uuid::new_v4();
        let legacy = json!({
            "name": "YubiKey 5",
            "credential_id": "abc_123-XYZ",
            "key": {
                "cred": {
                    "cred_id": [1, 2, 3],
                    "counter": 7,
                    "type_": "ES256"
                }
            }
        });
        let record = decode_passkey_record(oid, legacy.clone()).unwrap();
        assert_eq!(record.summary.oid.as_uuid(), oid);
        assert_eq!(record.summary.name.as_str(), "YubiKey 5");
        assert_eq!(record.summary.credential_id.as_str(), "abc_123-XYZ");
        assert_eq!(encode_passkey_record(&record).unwrap(), legacy);
    }

    #[test]
    fn corrupt_credential_jsonb_maps_to_corrupted_data() {
        let err = decode_credential_data(
            CredentialType::Password,
            json!({"unexpected": true}),
            Vec::new(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            UserCredentialRepositoryError::CorruptedData { .. }
        ));
    }
}
