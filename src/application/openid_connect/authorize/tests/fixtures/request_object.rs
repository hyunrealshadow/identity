use crate::openid_connect::tests::fixtures::key_ring::opened_key_ring;
use crate::openid_connect::tests::fixtures::{
    rbac::TestAuthorityQueryRepository, sessions::own_sessions,
};
use crate::secret::testing::stored_without_secret;
use jiff::Timestamp;
use serde_json::Value;

use crate::openid_connect::{
    authorize::tests::fixtures::repositories::{
        ClientAuthorizationState, mock_grant_artifact_repo_with_state,
        mock_user_consent_repo_with_state,
    },
    remote::test_remote_fetcher,
    tests::fixtures::mocks::{MockClientCredentialRepository, MockKeyRepository},
};

use super::*;

pub(in crate::openid_connect) fn signing_keypair() -> (Vec<u8>, Vec<u8>) {
    let rsa = RsaKeyPair::generate(2048).unwrap();
    (
        rsa.to_traditional_pem_private_key(),
        rsa.to_pem_public_key(),
    )
}

pub(in crate::openid_connect) fn authorize_service_with_public_key(
    public_key: Vec<u8>,
) -> AuthorizeService {
    let creds = vec![ClientCredentialRecord {
        summary: ClientCredentialSummary {
            oid: ClientCredentialOid::generate(),
            client_oid: ClientOid::from_uuid(TEST_CLIENT_ID),
            kind: ClientCredentialType::ClientPublicKey,
            hint: "request_object".to_string(),
            expires_at: Some(Timestamp::now()),
            revoked_at: None,
            created_at: Timestamp::now(),
            updated_at: None,
        },
        data: ClientCredentialData::ClientPublicKey {
            public_key: String::from_utf8(public_key).unwrap(),
            jwk: None,
        },
    }];
    let mut credential_repo = MockClientCredentialRepository::new();
    credential_repo
        .expect_find_active_by_client_oid_and_type()
        .returning(move |_, _| Ok(creds.clone()));

    AuthorizeService::new(AuthorizeServiceDependencies {
        authority_repo: Arc::new(TestAuthorityQueryRepository::default()),
        session_repo: own_sessions(),
        client_repo: Arc::new(FoundClientRepository),
        credential_repo: Arc::new(credential_repo),
        grant_artifact_repo: Arc::new(mock_grant_artifact_repo_with_state(Arc::new(
            ClientAuthorizationState::default(),
        ))),
        user_consent_repo: Arc::new(mock_user_consent_repo_with_state(Arc::new(
            ClientAuthorizationState::default(),
        ))),
        login_repo: Arc::new(mock_login_repo()),
        user_repo: Arc::new(stub_user_repo()),
        key_repo: Arc::new(stub_key_repo()),
        provider_service: provider_service(),
        data_protector: test_data_protector(),
        remote_fetcher: test_remote_fetcher(),
    })
}

pub(in crate::openid_connect) fn authorize_service_with_request_object_encryption_key(
    client_signing_public_key: Vec<u8>,
    encryption_private_key: Vec<u8>,
    encryption_public_key: Vec<u8>,
    kid: &str,
    encryption_alg: &str,
) -> AuthorizeService {
    let creds = vec![ClientCredentialRecord {
        summary: ClientCredentialSummary {
            oid: ClientCredentialOid::generate(),
            client_oid: ClientOid::from_uuid(TEST_CLIENT_ID),
            kind: ClientCredentialType::ClientPublicKey,
            hint: "request_object".to_string(),
            expires_at: Some(Timestamp::now()),
            revoked_at: None,
            created_at: Timestamp::now(),
            updated_at: None,
        },
        data: ClientCredentialData::ClientPublicKey {
            public_key: String::from_utf8(client_signing_public_key).unwrap(),
            jwk: None,
        },
    }];
    let mut credential_repo = MockClientCredentialRepository::new();
    credential_repo
        .expect_find_active_by_client_oid_and_type()
        .returning(move |_, _| Ok(creds.clone()));

    let key_oid = KeyOid::generate();
    let key = KeyWithMaterial {
        descriptor: KeyDescriptor {
            oid: key_oid,
            key_type: KeyType::Asymmetric,
            key_use: KeyUse::Signing,
            algorithms: vec![],
            key_ids: vec![],
            has_certificate: false,
            rotated_from: None,
            created_at: Timestamp::now(),
            expires_at: None,
            rotated_at: None,
            revoked_at: None,
            updated_at: None,
        },
        data: KeyData::Asymmetric(AsymmetricKeyData {
            public_key: String::from_utf8(encryption_public_key).unwrap(),
            private_key: String::from_utf8(encryption_private_key).unwrap(),
            certificate: None,
        }),
    };
    let mut key_repo = MockKeyRepository::new();
    let found_key = key.clone();
    key_repo.expect_find_by_oid().returning(move |oid| {
        Ok((oid == key_oid).then(|| stored_without_secret(found_key.clone())))
    });
    let available_key = key.clone();
    key_repo
        .expect_list_active_asymmetric()
        .returning(move || Ok(vec![stored_without_secret(available_key.clone())]));
    key_repo
        .expect_list_decryptable_symmetric()
        .returning(|| Ok(vec![]));

    let kid = kid.to_owned();
    let binding_oid = KeyJwkOid::from_uuid(Uuid::parse_str(&kid).unwrap());
    let public_jwk = if encryption_alg.starts_with("RSA") {
        PublicJwk::Rsa {
            key_use: Some("enc".to_owned()),
            alg: Some(encryption_alg.to_owned()),
            kid: Some(kid),
            n: "test".to_owned(),
            e: "AQAB".to_owned(),
            x5c: None,
            x5t: None,
            x5t_s256: None,
        }
    } else {
        PublicJwk::Ec {
            key_use: Some("enc".to_owned()),
            alg: Some(encryption_alg.to_owned()),
            kid: Some(kid),
            crv: "P-256".to_owned(),
            x: "test".to_owned(),
            y: "test".to_owned(),
            x5c: None,
            x5t: None,
            x5t_s256: None,
        }
    };
    let binding = KeyJwk {
        oid: binding_oid,
        key_oid,
        algorithm: encryption_alg.parse().unwrap(),
        jwk: public_jwk,
        created_at: Timestamp::now(),
    };
    let key_ring = opened_key_ring(std::slice::from_ref(&key), std::slice::from_ref(&binding));
    key_repo
        .expect_list_active_jwks()
        .returning(move || Ok(vec![binding.clone()]));

    AuthorizeService::new(AuthorizeServiceDependencies {
        authority_repo: Arc::new(TestAuthorityQueryRepository::default()),
        session_repo: own_sessions(),
        client_repo: Arc::new(FoundClientRepository),
        credential_repo: Arc::new(credential_repo),
        grant_artifact_repo: Arc::new(mock_grant_artifact_repo_with_state(Arc::new(
            ClientAuthorizationState::default(),
        ))),
        user_consent_repo: Arc::new(mock_user_consent_repo_with_state(Arc::new(
            ClientAuthorizationState::default(),
        ))),
        login_repo: Arc::new(mock_login_repo()),
        user_repo: Arc::new(stub_user_repo()),
        key_repo: Arc::new(key_repo),
        provider_service: provider_service(),
        data_protector: test_data_protector(),
        remote_fetcher: test_remote_fetcher(),
    })
    .with_runtime_key_ring(key_ring)
}

pub(in crate::openid_connect) fn authorize_service_with_request_uri(
    request_uri: &str,
) -> AuthorizeService {
    AuthorizeService::new(AuthorizeServiceDependencies {
        authority_repo: Arc::new(TestAuthorityQueryRepository::default()),
        session_repo: own_sessions(),
        client_repo: Arc::new(RequestUriClientRepository {
            request_uris: vec![Url::parse(request_uri).unwrap()],
        }),
        credential_repo: Arc::new(empty_cred_repo()),
        grant_artifact_repo: Arc::new(mock_grant_artifact_repo_with_state(Arc::new(
            ClientAuthorizationState::default(),
        ))),
        user_consent_repo: Arc::new(mock_user_consent_repo_with_state(Arc::new(
            ClientAuthorizationState::default(),
        ))),
        login_repo: Arc::new(mock_login_repo()),
        user_repo: Arc::new(stub_user_repo()),
        key_repo: Arc::new(stub_key_repo()),
        provider_service: provider_service(),
        data_protector: test_data_protector(),
        remote_fetcher: test_remote_fetcher(),
    })
}

pub(in crate::openid_connect) fn signed_request_object(
    private_key: &[u8],
    fields: impl IntoIterator<Item = (&'static str, Value)>,
) -> String {
    let mut header = JwsHeader::new();
    header.set_token_type("JWT");

    let mut payload = JwtPayload::new();
    for (name, value) in fields {
        payload.set_claim(name, Some(value)).unwrap();
    }

    let signer = RS256.signer_from_pem(private_key).unwrap();
    jwt::encode_with_signer(&payload, &header, &signer).unwrap()
}
