use identity_domain::{
    client::GrantType,
    key::{JwaSigningAlgorithm, JwsAlgorithm},
    protocol::TokenEndpointAuthMethod,
};

use crate::openid_connect::tests::fixtures::client::{
    impl_lookup_client_repository, test_client, test_metadata, test_platforms, test_scopes,
};

use super::*;

pub(in crate::openid_connect) struct InMemoryClientRepository;
/// A client whose exact persisted scope ceiling is supplied by the test.
pub(in crate::openid_connect) struct AssignedScopesClientRepository {
    pub(in crate::openid_connect) scopes: Vec<String>,
}
pub(in crate::openid_connect) struct IdTokenAlgorithmClientRepository {
    pub(in crate::openid_connect) algorithm: JwaSigningAlgorithm,
}
/// A client that asks for signed userinfo responses with one algorithm.
pub(in crate::openid_connect) struct UserInfoAlgorithmClientRepository {
    pub(in crate::openid_connect) algorithm: JwaSigningAlgorithm,
}
pub(in crate::openid_connect) struct ScopedClaimsClientRepository;
pub(in crate::openid_connect) struct AccessClaimsClientRepository;
pub(in crate::openid_connect) struct RestrictedGrantClientRepository {
    pub(in crate::openid_connect) grant_types: Vec<GrantType>,
}

/// A client whose registration declares `token_endpoint_auth_method: none`.
pub(in crate::openid_connect) struct RegisteredPublicClientRepository;
pub(in crate::openid_connect) struct MixedClientRepository;
pub(in crate::openid_connect) struct MachineClientRepository;
pub(in crate::openid_connect) struct MachineAlgorithmClientRepository {
    pub(in crate::openid_connect) algorithm: JwaSigningAlgorithm,
    pub(in crate::openid_connect) include_access_claims: bool,
}
pub(in crate::openid_connect) struct AuthMethodClientRepository {
    pub(in crate::openid_connect) method: &'static str,
    pub(in crate::openid_connect) signing_alg: Option<&'static str>,
}

impl_lookup_client_repository!(InMemoryClientRepository, |self, oid| {
    Ok(Some(
        OpenIdConnectClient::new(
            test_client(oid),
            test_metadata(None, Some("client_secret_basic")),
            test_platforms(),
            test_scopes(),
        )
        .unwrap(),
    ))
});

impl_lookup_client_repository!(AssignedScopesClientRepository, |self, oid| {
    Ok(Some(
        OpenIdConnectClient::new(
            test_client(oid),
            test_metadata(None, Some("client_secret_basic")),
            test_platforms(),
            self.scopes.clone(),
        )
        .unwrap(),
    ))
});

impl_lookup_client_repository!(IdTokenAlgorithmClientRepository, |self, oid| {
    let mut metadata = test_metadata(None, Some("client_secret_basic"));
    metadata.id_token_signed_response_algs = Some(vec![JwsAlgorithm::Asymmetric(self.algorithm)]);
    Ok(Some(
        OpenIdConnectClient::new(test_client(oid), metadata, test_platforms(), test_scopes())
            .unwrap(),
    ))
});

impl_lookup_client_repository!(UserInfoAlgorithmClientRepository, |self, oid| {
    let mut metadata = test_metadata(None, Some("client_secret_basic"));
    metadata.userinfo_signed_response_algs = Some(vec![JwsAlgorithm::Asymmetric(self.algorithm)]);
    Ok(Some(
        OpenIdConnectClient::new(test_client(oid), metadata, test_platforms(), test_scopes())
            .unwrap(),
    ))
});

impl_lookup_client_repository!(RestrictedGrantClientRepository, |self, oid| {
    let mut metadata = test_metadata(None, Some("client_secret_basic"));
    metadata.grant_types = Some(self.grant_types.clone());

    Ok(Some(
        OpenIdConnectClient::new(test_client(oid), metadata, test_platforms(), test_scopes())
            .unwrap(),
    ))
});

impl_lookup_client_repository!(RegisteredPublicClientRepository, |self, oid| {
    let mut metadata = test_metadata(None, Some("none"));
    metadata.settings.allow_public_client_flow = true;

    Ok(Some(
        OpenIdConnectClient::new(test_client(oid), metadata, test_platforms(), test_scopes())
            .unwrap(),
    ))
});

impl_lookup_client_repository!(MixedClientRepository, |self, oid| {
    let mut metadata = test_metadata(None, Some("client_secret_basic"));
    metadata.settings.allow_public_client_flow = true;
    metadata.token_endpoint_auth_methods = Some(vec![
        TokenEndpointAuthMethod::ClientSecretBasic,
        TokenEndpointAuthMethod::None,
    ]);
    Ok(Some(
        OpenIdConnectClient::new(test_client(oid), metadata, test_platforms(), test_scopes())
            .unwrap(),
    ))
});

impl_lookup_client_repository!(MachineClientRepository, |self, oid| {
    let mut metadata = test_metadata(None, Some("client_secret_basic"));
    metadata.grant_types = Some(vec![GrantType::ClientCredentials]);
    Ok(Some(
        OpenIdConnectClient::new(
            test_client(oid),
            metadata,
            test_platforms(),
            vec![
                "self.read".to_owned(),
                "self.session.read".to_owned(),
                "orders.read".to_owned(),
            ],
        )
        .unwrap(),
    ))
});

impl_lookup_client_repository!(MachineAlgorithmClientRepository, |self, oid| {
    let mut metadata = test_metadata(None, Some("client_secret_basic"));
    metadata.grant_types = Some(vec![GrantType::ClientCredentials]);
    metadata.id_token_signed_response_algs = Some(vec![JwsAlgorithm::Asymmetric(self.algorithm)]);
    metadata.settings.include_scoped_claims_in_access_token = self.include_access_claims;
    Ok(Some(
        OpenIdConnectClient::new(
            test_client(oid),
            metadata,
            test_platforms(),
            vec!["self.read".to_owned(), "orders.read".to_owned()],
        )
        .unwrap(),
    ))
});

impl_lookup_client_repository!(ScopedClaimsClientRepository, |self, oid| {
    let mut metadata = test_metadata(None, Some("client_secret_basic"));
    metadata.settings.include_scoped_claims_in_id_token = true;

    Ok(Some(
        OpenIdConnectClient::new(test_client(oid), metadata, test_platforms(), test_scopes())
            .unwrap(),
    ))
});

impl_lookup_client_repository!(AccessClaimsClientRepository, |self, oid| {
    let mut metadata = test_metadata(None, Some("client_secret_basic"));
    metadata.settings.include_scoped_claims_in_access_token = true;

    Ok(Some(
        OpenIdConnectClient::new(test_client(oid), metadata, test_platforms(), test_scopes())
            .unwrap(),
    ))
});

impl_lookup_client_repository!(AuthMethodClientRepository, |self, oid| {
    let mut metadata = test_metadata(None, Some(self.method));
    metadata.token_endpoint_auth_signing_algs =
        self.signing_alg.map(|value| vec![value.parse().unwrap()]);

    Ok(Some(
        OpenIdConnectClient::new(test_client(oid), metadata, test_platforms(), test_scopes())
            .unwrap(),
    ))
});
