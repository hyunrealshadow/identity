use identity_domain::{
    authentication::AuthenticationContextClass,
    client::{GrantType, OAuthProtocolVersion},
    protocol::TokenEndpointAuthMethod,
};

use crate::openid_connect::tests::fixtures::client::{
    impl_lookup_client_repository, test_client, test_metadata, test_platforms, test_scopes,
};

use super::*;

pub(in crate::openid_connect) struct MissingClientRepository;

pub(in crate::openid_connect) struct FoundClientRepository;
pub(in crate::openid_connect) struct DefaultsClientRepository;
pub(in crate::openid_connect) struct LegacyClientRepository;

pub(in crate::openid_connect) struct PublicClientRepository;
pub(in crate::openid_connect) struct OAuth20PublicClientRepository;

pub(in crate::openid_connect) struct RequestUriClientRepository {
    pub(in crate::openid_connect) request_uris: Vec<Url>,
}

pub(in crate::openid_connect) struct InitiateLoginClientRepository {
    pub(in crate::openid_connect) initiate_login_uri: Url,
}

pub(in crate::openid_connect) struct ScopedClientRepository {
    pub(in crate::openid_connect) assigned_scopes: Vec<String>,
}

pub(in crate::openid_connect) struct RestrictedGrantClientRepository {
    pub(in crate::openid_connect) grant_types: Vec<GrantType>,
}

pub(in crate::openid_connect) const TEST_CLIENT_ID: Uuid = Uuid::nil();

impl_lookup_client_repository!(MissingClientRepository, |self, _oid| Ok(None));

impl_lookup_client_repository!(RestrictedGrantClientRepository, |self, oid| {
    let mut metadata = test_metadata(None, None);
    metadata.grant_types = Some(self.grant_types.clone());

    Ok(Some(
        OpenIdConnectClient::new(test_client(oid), metadata, test_platforms(), test_scopes())
            .unwrap(),
    ))
});

impl_lookup_client_repository!(FoundClientRepository, |self, oid| {
    let mut metadata = test_metadata(None, None);
    metadata.settings.oauth_version = Some(OAuthProtocolVersion::V2_1);
    Ok(Some(
        OpenIdConnectClient::new(test_client(oid), metadata, test_platforms(), test_scopes())
            .unwrap(),
    ))
});

impl_lookup_client_repository!(DefaultsClientRepository, |self, oid| {
    let mut metadata = test_metadata(None, None);
    metadata.default_max_age = Some(300);
    metadata.default_acr_values = Some(vec![AuthenticationContextClass::MultiFactor]);
    Ok(Some(
        OpenIdConnectClient::new(test_client(oid), metadata, test_platforms(), test_scopes())
            .unwrap(),
    ))
});

impl_lookup_client_repository!(LegacyClientRepository, |self, oid| {
    Ok(Some(
        OpenIdConnectClient::new(
            test_client(oid),
            test_metadata(None, None),
            test_platforms(),
            test_scopes(),
        )
        .unwrap(),
    ))
});

impl_lookup_client_repository!(PublicClientRepository, |self, oid| {
    let mut metadata = test_metadata(None, None);
    metadata.settings.allow_public_client_flow = true;
    metadata.token_endpoint_auth_methods = Some(vec![TokenEndpointAuthMethod::None]);
    metadata.settings.oauth_version = Some(OAuthProtocolVersion::V2_1);
    Ok(Some(
        OpenIdConnectClient::new(test_client(oid), metadata, test_platforms(), test_scopes())
            .unwrap(),
    ))
});

impl_lookup_client_repository!(OAuth20PublicClientRepository, |self, oid| {
    let mut metadata = test_metadata(None, None);
    metadata.settings.allow_public_client_flow = true;
    metadata.token_endpoint_auth_methods = Some(vec![TokenEndpointAuthMethod::None]);
    Ok(Some(
        OpenIdConnectClient::new(test_client(oid), metadata, test_platforms(), test_scopes())
            .unwrap(),
    ))
});

impl_lookup_client_repository!(ScopedClientRepository, |self, oid| {
    Ok(Some(
        OpenIdConnectClient::new(
            test_client(oid),
            test_metadata(None, None),
            test_platforms(),
            self.assigned_scopes.clone(),
        )
        .unwrap(),
    ))
});

impl_lookup_client_repository!(RequestUriClientRepository, |self, oid| {
    Ok(Some(
        OpenIdConnectClient::new(
            test_client(oid),
            test_metadata(Some(self.request_uris.clone()), None),
            test_platforms(),
            test_scopes(),
        )
        .unwrap(),
    ))
});

impl_lookup_client_repository!(InitiateLoginClientRepository, |self, oid| {
    let mut metadata = test_metadata(None, None);
    metadata.initiate_login_uri = Some(self.initiate_login_uri.clone());
    Ok(Some(
        OpenIdConnectClient::new(test_client(oid), metadata, test_platforms(), test_scopes())
            .unwrap(),
    ))
});
