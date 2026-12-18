//! Request Object decryption, signature verification, and verified payload decoding.

use super::super::AuthorizeService;
use crate::error::{AppError, codes::authorize};
use crate::openid_connect::jose::{
    REQUEST_OBJECT_CONTENT_ENCRYPTION_ALGORITHMS, REQUEST_OBJECT_ENCRYPTION_ALGORITHMS,
    asymmetric_verifier_from_pem, asymmetric_verifier_from_public_jwk, decode_with_verifier,
    decrypt_compact_with_private_pem,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use identity_domain::{
    client::OpenIdConnectClient,
    client::{ClientCredentialData, ClientCredentialType},
    key::{JwaEncryptionAlgorithm, JwkAlgorithm, JwsAlgorithm, KeyData, PublicJwk},
    protocol::claim::JwtClaimNames,
};
use josekit::{jwe::JweHeader, jwt};
use serde_json::{Map, Value};

impl AuthorizeService {
    pub(in super::super) async fn parse_request_object_payload(
        &self,
        client: &OpenIdConnectClient,
        raw: &str,
    ) -> Result<Value, AppError> {
        let requires_encryption = client
            .metadata()
            .request_object_encryption_algs
            .as_ref()
            .is_some_and(|algs| !algs.is_empty());
        let raw = if raw.split('.').count() == 5 {
            self.decrypt_request_object(client, raw).await?
        } else if requires_encryption {
            return Err(authorize::error::RequestObjectVerifyFailed.into_error());
        } else {
            raw.to_owned()
        };

        let header = jwt::decode_header(&raw)
            .map_err(authorize::error::RequestObjectHeaderInvalid::map_source())?;

        let algorithm = header
            .claim(JwtClaimNames::ALG)
            .and_then(Value::as_str)
            .ok_or_else(|| authorize::error::RequestObjectVerifyFailed.into_error())?
            .parse::<JwsAlgorithm>()
            .map_err(authorize::error::RequestObjectVerifyFailed::map_source())?;
        if algorithm == JwsAlgorithm::None && !cfg!(feature = "allow-none-alg") {
            return Err(authorize::error::RequestObjectVerifyFailed.into_error());
        }
        if let Some(registered_algorithms) = &client.metadata().request_object_signing_algs
            && !registered_algorithms.contains(&algorithm)
        {
            return Err(authorize::error::RequestObjectVerifyFailed.into_error());
        }

        let payload = match algorithm {
            JwsAlgorithm::None => jwt::decode_unsecured(&raw)
                .map(|(payload, _)| payload)
                .map_err(authorize::error::RequestObjectPayloadInvalid::map_source())?,
            _ => {
                self.verify_signed_request_object(client, &raw, algorithm)
                    .await?
            }
        };

        if payload.claim("request").is_some() || payload.claim("request_uri").is_some() {
            return Err(authorize::error::RequestObjectPayloadInvalid.into_error());
        }
        let mut value = Map::new();
        for claim in [
            "response_type",
            "response_mode",
            "client_id",
            "redirect_uri",
            "scope",
            "resource",
            "state",
            "nonce",
            "display",
            "prompt",
            "max_age",
            "ui_locales",
            "claims_locales",
            "id_token_hint",
            "login_hint",
            "acr_values",
            "claims",
            "code_challenge",
            "code_challenge_method",
            "iss",
            "aud",
            "exp",
            "nbf",
            "iat",
        ] {
            if let Some(claim_value) = payload.claim(claim) {
                value.insert(claim.to_string(), claim_value.clone());
            }
        }

        Ok(Value::Object(value))
    }

    async fn decrypt_request_object(
        &self,
        client: &OpenIdConnectClient,
        raw: &str,
    ) -> Result<String, AppError> {
        let protected = raw
            .split('.')
            .next()
            .ok_or_else(|| authorize::error::RequestObjectHeaderInvalid.into_error())?;
        let protected = URL_SAFE_NO_PAD
            .decode(protected)
            .map_err(authorize::error::RequestObjectHeaderInvalid::map_source())?;
        let header = JweHeader::from_bytes(&protected)
            .map_err(authorize::error::RequestObjectHeaderInvalid::map_source())?;
        let algorithm = header
            .algorithm()
            .ok_or_else(|| authorize::error::RequestObjectHeaderInvalid.into_error())?;
        let content_encryption = header
            .content_encryption()
            .ok_or_else(|| authorize::error::RequestObjectHeaderInvalid.into_error())?;

        if !REQUEST_OBJECT_ENCRYPTION_ALGORITHMS.contains(&algorithm)
            || !REQUEST_OBJECT_CONTENT_ENCRYPTION_ALGORITHMS.contains(&content_encryption)
        {
            return Err(authorize::error::RequestObjectEncryptionUnsupported.into_error());
        }
        let encryption = algorithm
            .parse::<JwaEncryptionAlgorithm>()
            .map_err(|_| authorize::error::RequestObjectEncryptionUnsupported.into_error())?;
        let is_hpke_integrated = encryption.is_hpke_integrated();
        if (is_hpke_integrated && content_encryption != "int")
            || (!is_hpke_integrated && content_encryption == "int")
        {
            return Err(authorize::error::RequestObjectEncryptionUnsupported.into_error());
        }
        if client
            .metadata()
            .request_object_encryption_algs
            .as_ref()
            .is_some_and(|registered| !registered.iter().any(|value| value.as_str() == algorithm))
            || client
                .metadata()
                .request_object_encryption_encs
                .as_ref()
                .is_some_and(|registered| {
                    !registered
                        .iter()
                        .any(|value| value.as_str() == content_encryption)
                })
        {
            return Err(authorize::error::RequestObjectEncryptionUnsupported.into_error());
        }

        // Only a key published for this algorithm may decrypt: a signing key
        // is never tried.
        let kid = header.key_id();
        let candidates = self
            .crypto
            .key_repo
            .list_active_jwks()
            .await
            .map_err(authorize::error::LoadRequestFailed::map_source())?
            .into_iter()
            .filter(|binding| binding.algorithm == JwkAlgorithm::Encryption(encryption))
            .filter(|binding| kid.is_none() || binding.jwk.key_id() == kid)
            .map(|binding| binding.key_oid)
            .collect::<Vec<_>>();
        // Decryption keys come opened from the runtime key ring.
        let ring = self
            .crypto
            .runtime_key_ring
            .as_ref()
            .map(|provider| provider.current_value());
        let keys = candidates
            .into_iter()
            .filter_map(|oid| ring.as_ref()?.asymmetric_key(oid).cloned())
            .collect::<Vec<_>>();

        for key in &keys {
            let KeyData::Asymmetric(data) = &key.data else {
                continue;
            };
            if let Ok((bytes, authenticated_header)) =
                decrypt_compact_with_private_pem(raw, data.private_key.as_bytes(), algorithm)
                && authenticated_header.algorithm() == Some(algorithm)
                && authenticated_header.content_encryption() == Some(content_encryption)
                && let Ok(payload) = String::from_utf8(bytes)
            {
                return Ok(payload);
            }
        }

        Err(authorize::error::RequestObjectEncryptionUnsupported.into_error())
    }

    async fn verify_signed_request_object(
        &self,
        client: &OpenIdConnectClient,
        raw: &str,
        algorithm: JwsAlgorithm,
    ) -> Result<jwt::JwtPayload, AppError> {
        let credentials = self
            .credential_repo
            .find_active_by_client_oid_and_type(
                client.client().oid,
                ClientCredentialType::ClientPublicKey,
            )
            .await
            .map_err(authorize::error::CredentialLookupFailed::map_source())?;

        for credential in credentials {
            if let ClientCredentialData::ClientPublicKey { public_key, jwk } = credential.data {
                if let Some(jwk) = jwk
                    && let Ok(payload) = decode_request_object_with_jwk(raw, algorithm, &jwk)
                {
                    return Ok(payload);
                }
                if let Ok(payload) = decode_request_object(raw, algorithm, public_key.as_bytes()) {
                    return Ok(payload);
                }
            }
        }

        let jwks_credentials = self
            .credential_repo
            .find_active_by_client_oid_and_type(
                client.client().oid,
                ClientCredentialType::ClientJsonWebKeySet,
            )
            .await
            .map_err(authorize::error::CredentialLookupFailed::map_source())?;

        for credential in jwks_credentials {
            if let ClientCredentialData::ClientJsonWebKeySet {
                public_keys, jwks, ..
            } = credential.data
            {
                for jwk in jwks {
                    if let Ok(payload) = decode_request_object_with_jwk(raw, algorithm, &jwk) {
                        return Ok(payload);
                    }
                }
                for public_key in public_keys {
                    if let Ok(payload) =
                        decode_request_object(raw, algorithm, public_key.as_bytes())
                    {
                        return Ok(payload);
                    }
                }
            }
        }

        Err(authorize::error::RequestObjectVerifyFailed.into_error())
    }
}

fn decode_request_object_with_jwk(
    raw: &str,
    alg: JwsAlgorithm,
    jwk: &PublicJwk,
) -> Result<jwt::JwtPayload, AppError> {
    let verifier = asymmetric_verifier_from_public_jwk(alg.as_str(), jwk)
        .map_err(authorize::error::RequestObjectKeyInvalid::map_source())?;
    decode_with_verifier(raw, verifier.as_ref())
        .map_err(authorize::error::RequestObjectVerifyFailed::map_source())
}

fn decode_request_object(
    raw: &str,
    alg: JwsAlgorithm,
    public_key_pem: &[u8],
) -> Result<jwt::JwtPayload, AppError> {
    let verifier = asymmetric_verifier_from_pem(alg.as_str(), public_key_pem)
        .map_err(authorize::error::RequestObjectKeyInvalid::map_source())?;
    decode_with_verifier(raw, verifier.as_ref())
        .map_err(authorize::error::RequestObjectVerifyFailed::map_source())
}
