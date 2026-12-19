//! Private JSONB and row codecs for `client` persistence.

use std::str::FromStr;

use identity_application::key::jwk_wire::PublicJwkWire;
use identity_domain::{
    authorization::LocalizedText,
    client::{
        AccessTokenFormat, Client, ClientCredentialData, ClientCredentialOid,
        ClientCredentialRecord, ClientCredentialSummary, ClientCredentialType, ClientOid,
        ClientRepositoryError, OAuthProtocolVersion, OpenIdConnectClientMetadata,
        OpenIdConnectClientPlatform, OpenIdConnectClientPlatformType, OpenIdConnectClientSettings,
    },
    key::PublicJwk,
    secret::{HeldSecret, HoldsSecret, Sealed, SealedSecret, SecretRef},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, from_value, json, to_value};
use url::Url;

use super::credential::CredentialMetadataRow;
use crate::database::{
    entity::{
        client, client_openid_connect, client_openid_connect_credential,
        client_openid_connect_platform,
    },
    repository::{localized, secret::reference::SecretRefJson, shared::decode_nonnullable_expiry},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum OAuthProtocolVersionRowDto {
    #[serde(rename = "2.0")]
    V2_0,
    #[serde(rename = "2.1")]
    V2_1,
}

impl From<OAuthProtocolVersion> for OAuthProtocolVersionRowDto {
    fn from(value: OAuthProtocolVersion) -> Self {
        match value {
            OAuthProtocolVersion::V2_0 => Self::V2_0,
            OAuthProtocolVersion::V2_1 => Self::V2_1,
        }
    }
}

impl From<OAuthProtocolVersionRowDto> for OAuthProtocolVersion {
    fn from(value: OAuthProtocolVersionRowDto) -> Self {
        match value {
            OAuthProtocolVersionRowDto::V2_0 => Self::V2_0,
            OAuthProtocolVersionRowDto::V2_1 => Self::V2_1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum AccessTokenFormatRowDto {
    Jwt,
    Opaque,
}

impl From<AccessTokenFormat> for AccessTokenFormatRowDto {
    fn from(value: AccessTokenFormat) -> Self {
        match value {
            AccessTokenFormat::Jwt => Self::Jwt,
            AccessTokenFormat::Opaque => Self::Opaque,
        }
    }
}

impl From<AccessTokenFormatRowDto> for AccessTokenFormat {
    fn from(value: AccessTokenFormatRowDto) -> Self {
        match value {
            AccessTokenFormatRowDto::Jwt => Self::Jwt,
            AccessTokenFormatRowDto::Opaque => Self::Opaque,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ClientSettingsRowDto {
    #[serde(default)]
    require_pushed_authorization_requests: bool,
    #[serde(default)]
    skip_consent: bool,
    #[serde(default)]
    allow_public_client_flow: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    oauth_version: Option<OAuthProtocolVersionRowDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    access_token_format: Option<AccessTokenFormatRowDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    access_token_signed_response_algs: Vec<String>,
    #[serde(default)]
    cors_enabled: bool,
    #[serde(default)]
    include_scoped_claims_in_id_token: bool,
    #[serde(default)]
    include_scoped_claims_in_access_token: bool,
}

impl From<&OpenIdConnectClientSettings> for ClientSettingsRowDto {
    fn from(value: &OpenIdConnectClientSettings) -> Self {
        Self {
            require_pushed_authorization_requests: value.require_pushed_authorization_requests,
            skip_consent: value.skip_consent,
            allow_public_client_flow: value.allow_public_client_flow,
            oauth_version: value.oauth_version.map(Into::into),
            access_token_format: value.access_token_format.map(Into::into),
            access_token_signed_response_algs: value
                .access_token_signed_response_algs
                .iter()
                .map(ToString::to_string)
                .collect(),
            cors_enabled: value.cors_enabled,
            include_scoped_claims_in_id_token: value.include_scoped_claims_in_id_token,
            include_scoped_claims_in_access_token: value.include_scoped_claims_in_access_token,
        }
    }
}

impl TryFrom<ClientSettingsRowDto> for OpenIdConnectClientSettings {
    type Error = ClientRepositoryError;

    fn try_from(value: ClientSettingsRowDto) -> Result<Self, Self::Error> {
        Ok(Self {
            require_pushed_authorization_requests: value.require_pushed_authorization_requests,
            skip_consent: value.skip_consent,
            allow_public_client_flow: value.allow_public_client_flow,
            oauth_version: value.oauth_version.map(Into::into),
            access_token_format: value.access_token_format.map(Into::into),
            access_token_signed_response_algs: parse_algorithms(
                "access_token_signed_response_algs",
                Some(value.access_token_signed_response_algs),
            )?
            .unwrap_or_default(),
            cors_enabled: value.cors_enabled,
            include_scoped_claims_in_id_token: value.include_scoped_claims_in_id_token,
            include_scoped_claims_in_access_token: value.include_scoped_claims_in_access_token,
        })
    }
}

pub(super) fn decode_settings(
    raw: Value,
) -> Result<OpenIdConnectClientSettings, ClientRepositoryError> {
    from_value::<ClientSettingsRowDto>(raw)
        .map_err(|_| ClientRepositoryError::CorruptRecord)?
        .try_into()
}

pub(super) fn encode_settings(
    settings: &OpenIdConnectClientSettings,
) -> Result<Value, ClientRepositoryError> {
    to_value(ClientSettingsRowDto::from(settings)).map_err(|_| ClientRepositoryError::CorruptRecord)
}

fn deserialize_optional_string_vec(
    raw: Option<&Value>,
) -> Result<Option<Vec<String>>, ClientRepositoryError> {
    raw.cloned()
        .map(from_value::<Vec<String>>)
        .transpose()
        .map_err(|_| ClientRepositoryError::CorruptRecord)
}

/// Client display translations are a locale-to-text object. Registrations
/// created before translations existed stored an empty array; both empty forms
/// mean no translations.
pub(super) fn decode_client_text(
    raw: Option<Value>,
) -> Result<Vec<LocalizedText>, ClientRepositoryError> {
    match raw {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) if items.is_empty() => Ok(Vec::new()),
        Some(value) => {
            localized::decode_text(value).map_err(|_| ClientRepositoryError::CorruptRecord)
        }
    }
}

fn parse_optional_url(raw: Option<&str>) -> Result<Option<Url>, ClientRepositoryError> {
    raw.map(Url::parse)
        .transpose()
        .map_err(ClientRepositoryError::ParseUrl)
}

pub(super) fn parse_optional_urls(
    raw: Option<&Value>,
) -> Result<Option<Vec<Url>>, ClientRepositoryError> {
    deserialize_optional_string_vec(raw)?
        .map(|values| {
            values
                .into_iter()
                .map(|value| Url::parse(&value))
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()
        .map_err(ClientRepositoryError::ParseUrl)
}

fn parse_optional_redirect_uris(raw: Option<&Value>) -> Result<Vec<String>, ClientRepositoryError> {
    let values = deserialize_optional_string_vec(raw)?.unwrap_or_default();
    for value in &values {
        Url::parse(value).map_err(ClientRepositoryError::ParseUrl)?;
    }
    Ok(values)
}

fn parse_metadata_values<T: FromStr>(
    field: &'static str,
    values: Option<Vec<String>>,
) -> Result<Option<Vec<T>>, ClientRepositoryError> {
    values
        .map(|values| {
            values
                .into_iter()
                .map(|value| {
                    value
                        .parse()
                        .map_err(|_| ClientRepositoryError::InvalidMetadataValue { field, value })
                })
                .collect()
        })
        .transpose()
}

/// JOSE algorithm preferences and allow-lists. An empty list registers no
/// choice, so it reads as unset and the provider's automatic behaviour
/// applies, rather than an allow-list that admits nothing.
fn parse_algorithms<T: FromStr>(
    field: &'static str,
    values: Option<Vec<String>>,
) -> Result<Option<Vec<T>>, ClientRepositoryError> {
    parse_metadata_values(field, values.filter(|values| !values.is_empty()))
}

pub(super) fn to_client(model: client::Model) -> Result<Client, ClientRepositoryError> {
    Ok(Client {
        oid: ClientOid::from_uuid(model.oid),
        protocol: model
            .protocol
            .parse()
            .map_err(ClientRepositoryError::ParseClientProtocol)?,
        name: model.name,
        names: decode_client_text(model.names)?,
        description: model.description,
        descriptions: decode_client_text(model.descriptions)?,
        built_in: model.built_in,
        enabled: model.enabled,
        version: model.version,
        created_at: model.created_at.instant(),
        updated_at: model.updated_at.map(|v| v.instant()),
    })
}

pub(super) fn to_metadata(
    model: client_openid_connect::Model,
) -> Result<OpenIdConnectClientMetadata, ClientRepositoryError> {
    let settings = decode_settings(model.settings)?;

    Ok(OpenIdConnectClientMetadata {
        post_logout_redirect_uris: parse_optional_urls(model.post_logout_redirect_uris.as_ref())?,
        frontchannel_logout_uri: parse_optional_url(model.frontchannel_logout_uri.as_deref())?,
        frontchannel_logout_session_required: model.frontchannel_logout_session_required,
        backchannel_logout_uri: parse_optional_url(model.backchannel_logout_uri.as_deref())?,
        backchannel_logout_session_required: model.backchannel_logout_session_required,
        response_types: parse_metadata_values(
            "response_types",
            deserialize_optional_string_vec(model.response_types.as_ref())?,
        )?,
        grant_types: parse_metadata_values(
            "grant_types",
            deserialize_optional_string_vec(model.grant_types.as_ref())?,
        )?,
        contacts: deserialize_optional_string_vec(model.contacts.as_ref())?,
        logo_uri: parse_optional_url(model.logo_uri.as_deref())?,
        client_uri: parse_optional_url(model.client_uri.as_deref())?,
        policy_uri: parse_optional_url(model.policy_uri.as_deref())?,
        tos_uri: parse_optional_url(model.tos_uri.as_deref())?,
        sector_identifier_uri: parse_optional_url(model.sector_identifier_uri.as_deref())?,
        subject_type: model
            .subject_type
            .as_deref()
            .map(str::parse)
            .transpose()
            .map_err(ClientRepositoryError::ParseSubjectType)?,
        id_token_signed_response_algs: parse_algorithms(
            "id_token_signed_response_algs",
            deserialize_optional_string_vec(model.id_token_signed_response_algs.as_ref())?,
        )?,
        id_token_encrypted_response_algs: parse_algorithms(
            "id_token_encrypted_response_algs",
            deserialize_optional_string_vec(model.id_token_encrypted_response_algs.as_ref())?,
        )?,
        id_token_encrypted_response_encs: parse_algorithms(
            "id_token_encrypted_response_encs",
            deserialize_optional_string_vec(model.id_token_encrypted_response_encs.as_ref())?,
        )?,
        userinfo_signed_response_algs: parse_algorithms(
            "userinfo_signed_response_algs",
            deserialize_optional_string_vec(model.userinfo_signed_response_algs.as_ref())?,
        )?,
        userinfo_encrypted_response_algs: parse_algorithms(
            "userinfo_encrypted_response_algs",
            deserialize_optional_string_vec(model.userinfo_encrypted_response_algs.as_ref())?,
        )?,
        userinfo_encrypted_response_encs: parse_algorithms(
            "userinfo_encrypted_response_encs",
            deserialize_optional_string_vec(model.userinfo_encrypted_response_encs.as_ref())?,
        )?,
        request_object_signing_algs: parse_algorithms(
            "request_object_signing_algs",
            deserialize_optional_string_vec(model.request_object_signing_algs.as_ref())?,
        )?,
        request_object_encryption_algs: parse_algorithms(
            "request_object_encryption_algs",
            deserialize_optional_string_vec(model.request_object_encryption_algs.as_ref())?,
        )?,
        request_object_encryption_encs: parse_algorithms(
            "request_object_encryption_encs",
            deserialize_optional_string_vec(model.request_object_encryption_encs.as_ref())?,
        )?,
        token_endpoint_auth_methods: parse_metadata_values(
            "token_endpoint_auth_methods",
            deserialize_optional_string_vec(model.token_endpoint_auth_methods.as_ref())?,
        )?,
        token_endpoint_auth_signing_algs: parse_algorithms(
            "token_endpoint_auth_signing_algs",
            deserialize_optional_string_vec(model.token_endpoint_auth_signing_algs.as_ref())?,
        )?,
        default_max_age: model.default_max_age,
        require_auth_time: model.require_auth_time,
        default_acr_values: parse_algorithms(
            "default_acr_values",
            deserialize_optional_string_vec(model.default_acr_values.as_ref())?,
        )?,
        initiate_login_uri: parse_optional_url(model.initiate_login_uri.as_deref())?,
        request_uris: parse_optional_urls(model.request_uris.as_ref())?,
        settings,
    })
}

pub(super) fn to_platform(
    model: client_openid_connect_platform::Model,
) -> Result<OpenIdConnectClientPlatform, ClientRepositoryError> {
    Ok(OpenIdConnectClientPlatform {
        platform: model
            .platform
            .parse::<OpenIdConnectClientPlatformType>()
            .map_err(ClientRepositoryError::ParseClientPlatform)?,
        redirect_uris: parse_optional_redirect_uris(model.redirect_uris.as_ref())?,
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClientSecretData {
    secret: SecretRefJson,
}

#[derive(Debug, Deserialize)]
struct RawClientPublicKeyData {
    public_key: String,
    #[serde(default)]
    jwk: Option<PublicJwkWire>,
}

#[derive(Debug, Deserialize)]
struct RawClientJsonWebKeySetData {
    jwks_uri: String,
    last_updated: String,
    expires_at: String,
    public_keys: Vec<String>,
    #[serde(default)]
    jwks: Vec<PublicJwkWire>,
}

pub(crate) struct SerializedCredentialData {
    pub type_: String,
    pub data: Value,
}

/// A credential's row data: a secret is held by reference, keys in full.
pub(crate) fn serialize_credential_data(
    credential: &Sealed<ClientCredentialData>,
) -> SerializedCredentialData {
    let data = match credential {
        ClientCredentialData::ClientSecret { secret } => {
            json!({ "secret": SecretRefJson::from(secret.reference) })
        }
        ClientCredentialData::ClientPublicKey { public_key, jwk } => json!({
            "public_key": public_key,
            "jwk": jwk.as_ref().map(PublicJwkWire::from),
        }),
        ClientCredentialData::ClientJsonWebKeySet {
            jwks_uri,
            last_updated,
            expires_at,
            public_keys,
            jwks,
        } => json!({
            "jwks_uri": jwks_uri,
            "last_updated": last_updated,
            "expires_at": expires_at,
            "public_keys": public_keys,
            "jwks": jwks.iter().map(PublicJwkWire::from).collect::<Vec<_>>(),
        }),
    };
    SerializedCredentialData {
        type_: credential.kind().to_string(),
        data,
    }
}

pub(super) fn deserialize_credential_data(
    kind: &ClientCredentialType,
    raw: &Value,
) -> Result<ClientCredentialData<SecretRef>, ClientRepositoryError> {
    match kind {
        ClientCredentialType::ClientSecret => from_value::<RawClientSecretData>(raw.clone())
            .map(|data| ClientCredentialData::ClientSecret {
                secret: data.secret.into(),
            })
            .map_err(|_| ClientRepositoryError::CorruptRecord),
        ClientCredentialType::ClientPublicKey => from_value::<RawClientPublicKeyData>(raw.clone())
            .map(|data| ClientCredentialData::ClientPublicKey {
                public_key: data.public_key,
                jwk: data.jwk.map(PublicJwk::from),
            })
            .map_err(|_| ClientRepositoryError::CorruptRecord),
        ClientCredentialType::ClientJsonWebKeySet => {
            from_value::<RawClientJsonWebKeySetData>(raw.clone())
                .map_err(|_| ClientRepositoryError::CorruptRecord)
                .and_then(|data| {
                    let jwks_uri =
                        Url::parse(&data.jwks_uri).map_err(ClientRepositoryError::ParseUrl)?;
                    let last_updated = data
                        .last_updated
                        .parse()
                        .map_err(|_| ClientRepositoryError::CorruptRecord)?;
                    let expires_at = data
                        .expires_at
                        .parse()
                        .map_err(|_| ClientRepositoryError::CorruptRecord)?;
                    Ok(ClientCredentialData::ClientJsonWebKeySet {
                        jwks_uri,
                        last_updated,
                        expires_at,
                        public_keys: data.public_keys,
                        jwks: data.jwks.into_iter().map(PublicJwk::from).collect(),
                    })
                })
        }
    }
}

pub(super) fn credential_summary_from_row(
    client_oid: ClientOid,
    row: CredentialMetadataRow,
) -> Result<ClientCredentialSummary, ClientRepositoryError> {
    let kind = row
        .r#type
        .parse::<ClientCredentialType>()
        .map_err(ClientRepositoryError::ParseCredentialType)?;
    Ok(ClientCredentialSummary {
        oid: ClientCredentialOid::from_uuid(row.oid),
        client_oid,
        kind,
        // Older secret hints were stored with a mask prefix; the presentation
        // masks now, so only the identifying characters are returned.
        hint: row.hint.trim_start_matches('•').to_owned(),
        expires_at: decode_nonnullable_expiry(row.expires_at),
        revoked_at: row.revoked_at.map(|value| value.instant()),
        created_at: row.created_at.instant(),
        updated_at: row.updated_at.map(|value| value.instant()),
    })
}

pub(super) fn credential_summary_from_model(
    client_oid: ClientOid,
    model: client_openid_connect_credential::Model,
) -> Result<ClientCredentialSummary, ClientRepositoryError> {
    credential_summary_from_row(
        client_oid,
        CredentialMetadataRow {
            id: model.id,
            oid: model.oid,
            r#type: model.r#type,
            hint: model.hint,
            expires_at: model.expires_at,
            revoked_at: model.revoked_at,
            created_at: model.created_at,
            updated_at: model.updated_at,
        },
    )
}

/// A credential row with the secret it references, picked from `secrets`
/// stored for it.
pub(super) fn credential_record_from_model(
    client_oid: ClientOid,
    model: client_openid_connect_credential::Model,
    secrets: Vec<SealedSecret>,
) -> Result<ClientCredentialRecord, ClientRepositoryError> {
    let kind = model
        .r#type
        .parse::<ClientCredentialType>()
        .map_err(ClientRepositoryError::ParseCredentialType)?;
    let data = deserialize_credential_data(&kind, &model.data)?
        .try_map_secrets(|_, reference| {
            let sealed = secrets
                .iter()
                .find(|sealed| sealed.reference == reference)
                .cloned();
            Ok::<_, std::convert::Infallible>(HeldSecret::new(reference, sealed))
        })
        .unwrap_or_else(|never| match never {});
    let summary = credential_summary_from_model(client_oid, model)?;
    Ok(ClientCredentialRecord { summary, data })
}

#[cfg(test)]
mod tests {
    use identity_domain::{
        authorization::LocalizedText,
        client::{
            AccessTokenFormat, ClientCredentialData, ClientCredentialType, ClientRepositoryError,
            OAuthProtocolVersion, OpenIdConnectClientPlatform, OpenIdConnectClientPlatformType,
            OpenIdConnectClientSettings, cors_origins_for_client,
        },
        key::PublicJwk,
        secret::{KekId, SealedSecret, SecretPurpose, SecretRef, SecretScheme},
    };
    use jiff::{SignedDuration, Timestamp};
    use serde_json::{from_value, json};

    use super::{
        decode_client_text, decode_settings, deserialize_credential_data, encode_settings,
        parse_optional_urls, serialize_credential_data, to_metadata,
    };
    use crate::database::entity::client_openid_connect;
    use identity_application::key::jwk_wire::PublicJwkWire;

    #[test]
    fn localized_names_handle_null_legacy_array_and_locale_map() {
        assert!(decode_client_text(None).unwrap().is_empty());
        assert!(decode_client_text(Some(json!(null))).unwrap().is_empty());
        assert!(decode_client_text(Some(json!([]))).unwrap().is_empty());

        let decoded = decode_client_text(Some(json!({ "zh-CN": "订单服务" }))).unwrap();
        assert_eq!(
            decoded,
            vec![LocalizedText {
                locale: "zh-CN".to_owned(),
                value: "订单服务".to_owned(),
            }]
        );
    }

    #[test]
    fn settings_jsonb_round_trips_legacy_empty_and_explicit_fields() {
        let legacy = decode_settings(json!({})).unwrap();
        assert_eq!(legacy, OpenIdConnectClientSettings::default());
        let encoded_default = encode_settings(&OpenIdConnectClientSettings::default()).unwrap();
        assert!(encoded_default.get("oauth_version").is_none());
        assert!(encoded_default.get("access_token_format").is_none());
        assert!(
            encoded_default
                .get("access_token_signed_response_algs")
                .is_none()
        );

        let configured = OpenIdConnectClientSettings {
            require_pushed_authorization_requests: true,
            skip_consent: true,
            allow_public_client_flow: true,
            oauth_version: Some(OAuthProtocolVersion::V2_1),
            access_token_format: Some(AccessTokenFormat::Opaque),
            access_token_signed_response_algs: vec![
                "ML-DSA-65".parse().unwrap(),
                "ES256".parse().unwrap(),
            ],
            cors_enabled: true,
            include_scoped_claims_in_id_token: true,
            include_scoped_claims_in_access_token: true,
        };
        let encoded = encode_settings(&configured).unwrap();
        assert_eq!(encoded["oauth_version"], json!("2.1"));
        assert_eq!(encoded["access_token_format"], json!("opaque"));
        assert_eq!(
            encoded["access_token_signed_response_algs"],
            json!(["ML-DSA-65", "ES256"])
        );
        assert_eq!(decode_settings(encoded).unwrap(), configured);
        assert!(
            decode_settings(json!({ "access_token_signed_response_algs": ["NOT_AN_ALG"] }))
                .is_err()
        );
    }

    #[test]
    fn a_secret_row_holds_only_a_reference_and_keys_round_trip() {
        let reference = SecretRef::generate();
        let owner = SecretPurpose::ClientSecret.owner(uuid::Uuid::new_v4());
        let sealed = SealedSecret {
            reference,
            owner,
            purpose: SecretPurpose::ClientSecret,
            scheme: SecretScheme::XChaCha20Poly1305Envelope1,
            kid: KekId::new("k1").unwrap(),
            wrapped_dek: vec![1],
            dek_nonce: [2; 24],
            nonce: [3; 24],
            ciphertext: vec![4],
        };
        let secret = serialize_credential_data(&ClientCredentialData::ClientSecret {
            secret: sealed.clone(),
        });
        assert_eq!(
            secret.data,
            json!({"secret": {"secret_ref": reference.as_uuid()}})
        );
        assert_eq!(
            deserialize_credential_data(&ClientCredentialType::ClientSecret, &secret.data).unwrap(),
            ClientCredentialData::ClientSecret { secret: reference }
        );
        // A plaintext secret left in a row is corrupt, never a credential.
        assert!(matches!(
            deserialize_credential_data(
                &ClientCredentialType::ClientSecret,
                &json!({"secret": "plaintext-secret"})
            ),
            Err(ClientRepositoryError::CorruptRecord)
        ));

        let wire: PublicJwkWire =
            from_value(json!({"kty":"RSA","use":"sig","kid":"k1","n":"AQAB","e":"AQAB"})).unwrap();
        let jwk = PublicJwk::from(wire);
        let pub_key = serialize_credential_data(&ClientCredentialData::ClientPublicKey {
            public_key: "pem-data".to_owned(),
            jwk: Some(jwk.clone()),
        });
        let decoded_pub =
            deserialize_credential_data(&ClientCredentialType::ClientPublicKey, &pub_key.data)
                .unwrap();
        assert!(matches!(
            decoded_pub,
            ClientCredentialData::ClientPublicKey { public_key, jwk: Some(_) } if public_key == "pem-data"
        ));

        let now = "2026-01-01T00:00:00Z".parse::<Timestamp>().unwrap();
        let jwks = serialize_credential_data(&ClientCredentialData::ClientJsonWebKeySet {
            jwks_uri: "https://rp.example.com/jwks.json".parse().unwrap(),
            last_updated: now,
            expires_at: now + SignedDuration::from_hours(1),
            public_keys: vec!["pem-1".to_owned()],
            jwks: vec![jwk],
        });
        let decoded_jwks =
            deserialize_credential_data(&ClientCredentialType::ClientJsonWebKeySet, &jwks.data)
                .unwrap();
        assert!(matches!(
            decoded_jwks,
            ClientCredentialData::ClientJsonWebKeySet {
                jwks_uri,
                public_keys,
                jwks,
                ..
            } if jwks_uri.as_str() == "https://rp.example.com/jwks.json"
                && public_keys == vec!["pem-1".to_owned()]
                && jwks.len() == 1
        ));
    }

    #[test]
    fn materialized_cors_origins_follow_client_settings_and_redirects() {
        let platforms = vec![
            OpenIdConnectClientPlatform {
                platform: OpenIdConnectClientPlatformType::Web,
                redirect_uris: [
                    "https://rp.example.com/callback",
                    "https://rp.example.com/another",
                    "http://localhost:3000/callback",
                ]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            },
            OpenIdConnectClientPlatform {
                platform: OpenIdConnectClientPlatformType::Native,
                redirect_uris: vec!["com.example.app:/callback".to_owned()],
            },
        ];
        let mut settings = OpenIdConnectClientSettings::default();
        assert!(cors_origins_for_client(&settings, &platforms).is_empty());

        settings.cors_enabled = true;
        assert_eq!(
            cors_origins_for_client(&settings, &platforms),
            ["http://localhost:3000", "https://rp.example.com"]
        );
    }

    #[test]
    fn parses_url_arrays_without_dropping_entries() {
        let urls = parse_optional_urls(Some(&json!([
            "https://example.com/a",
            "https://example.com/b"
        ])))
        .unwrap();
        assert_eq!(urls.unwrap().len(), 2);
    }

    #[test]
    fn maps_logout_and_multivalue_metadata_and_rejects_invalid_algorithm() {
        let metadata = to_metadata(client_openid_connect::Model {
            id: 1,
            client_id: 2,
            post_logout_redirect_uris: None,
            frontchannel_logout_uri: Some("https://rp.example.com/frontchannel_logout".to_owned()),
            frontchannel_logout_session_required: Some(true),
            backchannel_logout_uri: Some("https://rp.example.com/backchannel_logout".to_owned()),
            backchannel_logout_session_required: Some(true),
            response_types: None,
            grant_types: None,
            contacts: None,
            logo_uri: None,
            client_uri: None,
            policy_uri: None,
            tos_uri: None,
            sector_identifier_uri: None,
            subject_type: None,
            id_token_signed_response_algs: Some(json!(["RS256", "ES256"])),
            id_token_encrypted_response_algs: None,
            id_token_encrypted_response_encs: None,
            userinfo_signed_response_algs: None,
            userinfo_encrypted_response_algs: None,
            userinfo_encrypted_response_encs: None,
            request_object_signing_algs: None,
            request_object_encryption_algs: None,
            request_object_encryption_encs: None,
            token_endpoint_auth_methods: Some(json!(["client_secret_basic", "none"])),
            token_endpoint_auth_signing_algs: None,
            default_max_age: None,
            require_auth_time: None,
            default_acr_values: None,
            initiate_login_uri: None,
            request_uris: None,
            settings: json!({}),
            created_at: Timestamp::now().into(),
            updated_at: None,
        })
        .unwrap();

        assert_eq!(
            metadata.frontchannel_logout_uri.unwrap().as_str(),
            "https://rp.example.com/frontchannel_logout"
        );
        assert_eq!(metadata.frontchannel_logout_session_required, Some(true));
        assert_eq!(
            metadata.backchannel_logout_uri.unwrap().as_str(),
            "https://rp.example.com/backchannel_logout"
        );
        assert_eq!(metadata.backchannel_logout_session_required, Some(true));
        assert_eq!(metadata.id_token_signed_response_algs.unwrap().len(), 2);
        assert_eq!(metadata.token_endpoint_auth_methods.unwrap().len(), 2);

        let err = to_metadata(client_openid_connect::Model {
            id: 1,
            client_id: 2,
            post_logout_redirect_uris: None,
            frontchannel_logout_uri: None,
            frontchannel_logout_session_required: None,
            backchannel_logout_uri: None,
            backchannel_logout_session_required: None,
            response_types: None,
            grant_types: None,
            contacts: None,
            logo_uri: None,
            client_uri: None,
            policy_uri: None,
            tos_uri: None,
            sector_identifier_uri: None,
            subject_type: None,
            id_token_signed_response_algs: Some(json!(["NOT_AN_ALG"])),
            id_token_encrypted_response_algs: None,
            id_token_encrypted_response_encs: None,
            userinfo_signed_response_algs: None,
            userinfo_encrypted_response_algs: None,
            userinfo_encrypted_response_encs: None,
            request_object_signing_algs: None,
            request_object_encryption_algs: None,
            request_object_encryption_encs: None,
            token_endpoint_auth_methods: None,
            token_endpoint_auth_signing_algs: None,
            default_max_age: None,
            require_auth_time: None,
            default_acr_values: None,
            initiate_login_uri: None,
            request_uris: None,
            settings: json!({}),
            created_at: Timestamp::now().into(),
            updated_at: None,
        })
        .unwrap_err();
        assert!(matches!(
            err,
            ClientRepositoryError::InvalidMetadataValue {
                field: "id_token_signed_response_algs",
                ..
            }
        ));
    }
}
