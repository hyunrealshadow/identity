use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize, de::Error};
use serde_json::Value;
use url::Url;

use crate::key::jwk_wire::PublicJwkWire;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct DynamicClientRegistrationRequest {
    #[serde(default, deserialize_with = "deserialize_redirect_uris")]
    pub redirect_uris: Vec<String>,
    pub response_types: Option<Vec<String>>,
    pub grant_types: Option<Vec<String>>,
    pub application_type: Option<String>,
    pub contacts: Option<Vec<String>>,
    pub client_name: Option<String>,
    pub logo_uri: Option<Url>,
    pub client_uri: Option<Url>,
    pub policy_uri: Option<Url>,
    pub tos_uri: Option<Url>,
    pub sector_identifier_uri: Option<Url>,
    pub subject_type: Option<String>,
    pub id_token_signed_response_alg: Option<String>,
    pub id_token_encrypted_response_alg: Option<String>,
    pub id_token_encrypted_response_enc: Option<String>,
    pub userinfo_signed_response_alg: Option<String>,
    pub userinfo_encrypted_response_alg: Option<String>,
    pub userinfo_encrypted_response_enc: Option<String>,
    pub request_object_signing_alg: Option<String>,
    pub request_object_encryption_alg: Option<String>,
    pub request_object_encryption_enc: Option<String>,
    pub token_endpoint_auth_method: Option<String>,
    pub token_endpoint_auth_signing_alg: Option<String>,
    pub jwks: Option<DynamicClientJwks>,
    pub jwks_uri: Option<Url>,
    pub default_max_age: Option<i32>,
    pub require_auth_time: Option<bool>,
    pub require_pushed_authorization_requests: Option<bool>,
    pub default_acr_values: Option<Vec<String>>,
    pub initiate_login_uri: Option<Url>,
    pub request_uris: Option<Vec<Url>>,
    pub post_logout_redirect_uris: Option<Vec<Url>>,
    pub frontchannel_logout_uri: Option<Url>,
    pub frontchannel_logout_session_required: Option<bool>,
    pub backchannel_logout_uri: Option<Url>,
    pub backchannel_logout_session_required: Option<bool>,
    pub scope: Option<String>,
}

fn deserialize_redirect_uris<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw_uris = Vec::<String>::deserialize(deserializer)?;
    for raw in &raw_uris {
        Url::parse(raw).map_err(Error::custom)?;
    }
    Ok(raw_uris)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicClientJwks {
    pub keys: Vec<PublicJwkWire>,
}

#[cfg(test)]
mod redirect_uri_tests {
    use serde_json::{from_value, json};

    use super::DynamicClientRegistrationRequest;

    #[test]
    fn registration_preserves_redirect_uri_spelling() {
        let raw = json!({
            "redirect_uris": ["http://localhost:53000", "https://RP.example.com:443/callback"]
        });
        let request = from_value::<DynamicClientRegistrationRequest>(raw).unwrap();
        assert_eq!(request.redirect_uris[0], "http://localhost:53000");
        assert_eq!(
            request.redirect_uris[1],
            "https://RP.example.com:443/callback"
        );
    }
}

/// Server-managed fields are rejected even when explicitly supplied as null.
#[derive(Debug, Clone, Deserialize)]
pub struct DynamicClientUpdateRequest {
    pub client_id: String,
    pub client_secret: Option<String>,
    #[serde(flatten)]
    pub metadata: DynamicClientRegistrationRequest,
    #[serde(flatten)]
    pub forbidden_fields: BTreeMap<String, Value>,
}
