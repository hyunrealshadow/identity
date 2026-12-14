use identity_domain::{
    client::{
        ClientCredentialData, ClientCredentialRepository, ClientCredentialType, ClientOid,
        ClientRepositoryError,
    },
    key::{JwaEncryptionAlgorithm, JweContentEncryption, PublicJwk},
};

use super::jose::encrypt_compact_with_public_jwk_with_content_type;

#[derive(Debug)]
pub(super) enum ClientEncryptionError {
    KeyLookup(ClientRepositoryError),
    KeyNotFound,
    EncryptionFailed,
}

pub(super) async fn encrypt_for_client(
    credential_repo: &dyn ClientCredentialRepository,
    client_oid: ClientOid,
    payload: &[u8],
    algorithms: &[JwaEncryptionAlgorithm],
    content_encryptions: Option<&[JweContentEncryption]>,
    content_type: Option<&str>,
) -> Result<String, ClientEncryptionError> {
    let default_content_encryption = [JweContentEncryption::A128CbcHs256];
    let default_integrated_encryption = [JweContentEncryption::Int];
    let mut found_key = false;
    for algorithm in algorithms {
        let Some(public_jwk) =
            select_client_encryption_jwk(credential_repo, client_oid, algorithm.as_str())
                .await
                .map_err(ClientEncryptionError::KeyLookup)?
        else {
            continue;
        };
        found_key = true;
        let candidates = if algorithm.is_hpke_integrated() {
            match content_encryptions {
                Some(encs) if encs.contains(&JweContentEncryption::Int) => {
                    &default_integrated_encryption[..]
                }
                Some(_) => continue,
                None => &default_integrated_encryption[..],
            }
        } else {
            content_encryptions.unwrap_or(&default_content_encryption)
        };
        for content_encryption in candidates {
            if !algorithm.is_hpke_integrated() && content_encryption.is_integrated() {
                continue;
            }
            if let Ok(encrypted) = encrypt_compact_with_public_jwk_with_content_type(
                payload,
                &public_jwk,
                algorithm.as_str(),
                content_encryption.as_str(),
                content_type,
            ) {
                return Ok(encrypted);
            }
        }
    }
    Err(if found_key {
        ClientEncryptionError::EncryptionFailed
    } else {
        ClientEncryptionError::KeyNotFound
    })
}

pub(super) async fn select_client_encryption_jwk(
    repository: &dyn ClientCredentialRepository,
    client_oid: ClientOid,
    algorithm: &str,
) -> Result<Option<PublicJwk>, ClientRepositoryError> {
    let mut candidates = Vec::new();
    for credential_type in [
        ClientCredentialType::ClientPublicKey,
        ClientCredentialType::ClientJsonWebKeySet,
    ] {
        for credential in repository
            .find_active_by_client_oid_and_type(client_oid, credential_type)
            .await?
        {
            match credential.data {
                ClientCredentialData::ClientPublicKey { jwk: Some(jwk), .. } => {
                    candidates.push(jwk);
                }
                ClientCredentialData::ClientJsonWebKeySet { jwks, .. } => {
                    candidates.extend(jwks);
                }
                _ => {}
            }
        }
    }

    Ok(candidates
        .iter()
        .find(|jwk| jwk.algorithm() == Some(algorithm) && supports_encryption(jwk, algorithm))
        .or_else(|| {
            candidates
                .iter()
                .find(|jwk| jwk.algorithm().is_none() && supports_encryption(jwk, algorithm))
        })
        .cloned())
}

fn supports_encryption(jwk: &PublicJwk, algorithm: &str) -> bool {
    let key_use = match jwk {
        PublicJwk::Rsa { key_use, .. }
        | PublicJwk::Ec { key_use, .. }
        | PublicJwk::Okp { key_use, .. }
        | PublicJwk::Akp { key_use, .. } => key_use.as_deref(),
    };
    if key_use.is_some_and(|value| value != "enc") {
        return false;
    }
    match jwk {
        PublicJwk::Rsa { .. } => matches!(algorithm, "RSA-OAEP" | "RSA-OAEP-256"),
        PublicJwk::Ec { .. } | PublicJwk::Okp { .. } => {
            matches!(algorithm, "ECDH-ES" | "ECDH-ES+A128KW" | "ECDH-ES+A256KW")
        }
        PublicJwk::Akp { .. } => matches!(
            algorithm,
            "HPKE-9" | "HPKE-9-KE" | "HPKE-12" | "HPKE-12-KE" | "HPKE-13" | "HPKE-13-KE"
        ),
    }
}

#[cfg(test)]
mod tests {
    use identity_domain::client::{
        ClientCredentialOid, ClientCredentialRecord, ClientCredentialSummary,
    };
    use jiff::{SignedDuration, Timestamp};
    use serde_json::{from_value, json};

    use crate::openid_connect::tests::fixtures::mocks::MockClientCredentialRepository;

    use super::*;

    #[tokio::test]
    async fn selects_matching_algorithm_from_a_client_jwks() {
        let jwks = from_value::<Vec<crate::key::jwk_wire::PublicJwkWire>>(json!([
            {"kty":"RSA","use":"enc","alg":"RSA-OAEP","kid":"rsa","n":"AQAB","e":"AQAB"},
            {"kty":"EC","use":"enc","alg":"ECDH-ES","kid":"ec","crv":"P-256","x":"AQAB","y":"AQAB"}
        ]))
        .unwrap()
        .into_iter()
        .map(PublicJwk::from)
        .collect();
        let client_oid = ClientOid::generate();
        let credential = ClientCredentialRecord {
            summary: ClientCredentialSummary {
                oid: ClientCredentialOid::generate(),
                client_oid,
                kind: ClientCredentialType::ClientJsonWebKeySet,
                hint: "jwks".to_owned(),
                expires_at: Some(Timestamp::now() + SignedDuration::from_hours(1)),
                revoked_at: None,
                created_at: Timestamp::now(),
                updated_at: None,
            },
            data: ClientCredentialData::ClientJsonWebKeySet {
                jwks_uri: "https://client.example/jwks".parse().unwrap(),
                last_updated: Timestamp::now(),
                expires_at: Timestamp::now() + SignedDuration::from_hours(1),
                public_keys: Vec::new(),
                jwks,
            },
        };
        let mut repository = MockClientCredentialRepository::new();
        repository
            .expect_find_active_by_client_oid_and_type()
            .returning(move |_, credential_type| {
                Ok(
                    if credential_type == ClientCredentialType::ClientJsonWebKeySet {
                        vec![credential.clone()]
                    } else {
                        Vec::new()
                    },
                )
            });

        let selected = select_client_encryption_jwk(&repository, client_oid, "ECDH-ES")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(selected.key_id(), Some("ec"));
        assert!(
            select_client_encryption_jwk(&repository, client_oid, "RSA-OAEP-256")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn selects_akp_encryption_jwk_for_hpke_algorithms() {
        let jwks = from_value::<Vec<crate::key::jwk_wire::PublicJwkWire>>(json!([
            {"kty":"AKP","use":"enc","alg":"HPKE-12","kid":"kem-1","pub":"AQAB"},
            {"kty":"AKP","use":"sig","alg":"ML-DSA-65","kid":"sig-1","pub":"AQAB"}
        ]))
        .unwrap()
        .into_iter()
        .map(PublicJwk::from)
        .collect();
        let client_oid = ClientOid::generate();
        let credential = ClientCredentialRecord {
            summary: ClientCredentialSummary {
                oid: ClientCredentialOid::generate(),
                client_oid,
                kind: ClientCredentialType::ClientJsonWebKeySet,
                hint: "jwks".to_owned(),
                expires_at: Some(Timestamp::now() + SignedDuration::from_hours(1)),
                revoked_at: None,
                created_at: Timestamp::now(),
                updated_at: None,
            },
            data: ClientCredentialData::ClientJsonWebKeySet {
                jwks_uri: "https://client.example/jwks".parse().unwrap(),
                last_updated: Timestamp::now(),
                expires_at: Timestamp::now() + SignedDuration::from_hours(1),
                public_keys: Vec::new(),
                jwks,
            },
        };
        let mut repository = MockClientCredentialRepository::new();
        repository
            .expect_find_active_by_client_oid_and_type()
            .returning(move |_, credential_type| {
                Ok(
                    if credential_type == ClientCredentialType::ClientJsonWebKeySet {
                        vec![credential.clone()]
                    } else {
                        Vec::new()
                    },
                )
            });

        let selected = select_client_encryption_jwk(&repository, client_oid, "HPKE-12")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(selected.key_id(), Some("kem-1"));
        assert!(
            select_client_encryption_jwk(&repository, client_oid, "ML-DSA-65")
                .await
                .unwrap()
                .is_none()
        );
    }
}
