use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

use identity_domain::{
    authentication::AuthenticationContextClass,
    key::{JwaSigningAlgorithm, JwkAlgorithm, JwsAlgorithm},
};
use jiff::Timestamp;
use josekit::{jws::JwsHeader, jwt, jwt::JwtPayload};
use serde_json::{from_value, to_string, to_value};
use tracing::Span;
use uuid::Uuid;

use crate::{
    application::{
        error::{
            AppError,
            codes::{common, openid_connect},
        },
        key::asymmetric::AsymmetricKeyService,
        openid_connect::{dto::UserInfoClaims, provider::OpenIdProviderService},
    },
    domain::{
        authentication::{SessionOid, repository::SessionRepository},
        authorization::ManagementAuthorityRepository,
        client::{ClientCredentialRepository, ClientOid, ClientRepository},
        client_authorization::{
            AccessTokenPrincipal, ClientAuthorizationData, ClientAuthorizationRepository,
            ClientAuthorizationType, DeviceAuthorizationRepository,
        },
        key::KeyData,
        openid_connect::{ClaimsRequest, ScopeSet, model::claim::JwtClaimNames},
        rbac::RbacAuthorizationRepository,
        user::{UserOid, repository::UserRepository},
    },
};

pub struct UserInfoService {
    user_repo: Arc<dyn UserRepository>,
    client_repo: Arc<dyn ClientRepository>,
    credential_repo: Arc<dyn ClientCredentialRepository>,
    client_authorization_repo: Arc<dyn ClientAuthorizationRepository>,
    key_service: Arc<AsymmetricKeyService>,
    provider_service: Arc<OpenIdProviderService>,
    /// Device authorizations, so online validation follows the relation a
    /// device issued token belongs to.
    device_repo: Arc<dyn DeviceAuthorizationRepository>,
    /// Live browser sessions, so a token cannot outlive a revoked, expired or
    /// mismatched session.
    session_repo: Arc<dyn SessionRepository>,
    /// Live business RBAC state.
    rbac_authorization_repo: Arc<dyn RbacAuthorizationRepository>,
    /// Live management permissions for user principals.
    management_authority_repo: Arc<dyn ManagementAuthorityRepository>,
}

pub struct UserInfoServiceDependencies {
    pub user_repo: Arc<dyn UserRepository>,
    pub client_repo: Arc<dyn ClientRepository>,
    pub credential_repo: Arc<dyn ClientCredentialRepository>,
    pub client_authorization_repo: Arc<dyn ClientAuthorizationRepository>,
    pub key_service: Arc<AsymmetricKeyService>,
    pub provider_service: Arc<OpenIdProviderService>,
    pub device_repo: Arc<dyn DeviceAuthorizationRepository>,
    pub session_repo: Arc<dyn SessionRepository>,
    pub rbac_authorization_repo: Arc<dyn RbacAuthorizationRepository>,
    pub management_authority_repo: Arc<dyn ManagementAuthorityRepository>,
}

/// Explicit principal returned to protocol consumers such as GraphQL. A
/// machine token has `user_oid = None`, a client subject and no session.
#[derive(Debug, Clone)]
pub struct PrincipalClaims {
    pub principal: AccessTokenPrincipal,
    pub user_oid: Option<UserOid>,
    pub client_oid: Uuid,
    pub session_oid: Option<SessionOid>,
    pub scope: ScopeSet,
    pub claims: Option<ClaimsRequest>,
    pub audience: Vec<String>,
    pub auth_time: Option<i64>,
    pub acr: Option<AuthenticationContextClass>,
    pub amr: Vec<String>,
}

pub struct TokenClaims {
    pub user_oid: UserOid,
    pub client_oid: Uuid,
    /// Browser session behind the access token; `None` for device issued
    /// tokens, whose lifecycle follows a device authorization relation.
    pub session_oid: Option<SessionOid>,
    pub scope: ScopeSet,
    pub claims: Option<ClaimsRequest>,
    pub audience: Vec<String>,
    pub auth_time: Option<i64>,
    pub acr: Option<AuthenticationContextClass>,
    pub amr: Vec<String>,
}

impl UserInfoService {
    #[must_use]
    pub fn new(deps: UserInfoServiceDependencies) -> Self {
        Self {
            user_repo: deps.user_repo,
            client_repo: deps.client_repo,
            credential_repo: deps.credential_repo,
            client_authorization_repo: deps.client_authorization_repo,
            key_service: deps.key_service,
            provider_service: deps.provider_service,
            device_repo: deps.device_repo,
            session_repo: deps.session_repo,
            rbac_authorization_repo: deps.rbac_authorization_repo,
            management_authority_repo: deps.management_authority_repo,
        }
    }

    #[cfg(test)]
    #[must_use]
    pub fn with_session_repo(mut self, session_repo: Arc<dyn SessionRepository>) -> Self {
        self.session_repo = session_repo;
        self
    }

    pub async fn get_user_info(
        &self,
        user_oid: UserOid,
        client_oid: Uuid,
        scope: &ScopeSet,
        claims_request: Option<&ClaimsRequest>,
    ) -> Result<UserInfoClaims, AppError> {
        let user = self
            .user_repo
            .find_by_oid(user_oid)
            .await?
            .ok_or_else(|| openid_connect::error::UserNotFound.into_error())?;

        let issuer = self.provider_service.issuer()?;
        let mut claims = UserInfoClaims::from_user_with_profile_base(&user, issuer.as_str());
        let client = self
            .client_repo
            .find_by_oid(ClientOid::from_uuid(client_oid))
            .await
            .map_err(openid_connect::error::InvalidToken::map_source())?
            .ok_or_else(|| openid_connect::error::InvalidToken.into_error())?;
        claims.sub = client.subject_identifier(Uuid::from(user.oid), &issuer);
        claims.apply_scope_filter(scope, claims_request);
        Ok(claims)
    }

    pub async fn sign_user_info(
        &self,
        client_oid: Uuid,
        claims: &UserInfoClaims,
    ) -> Result<Option<String>, AppError> {
        let client = self
            .client_repo
            .find_by_oid(ClientOid::from_uuid(client_oid))
            .await
            .map_err(openid_connect::error::InvalidToken::map_source())?
            .ok_or_else(|| openid_connect::error::InvalidToken.into_error())?;

        let Some(algorithms) = client.metadata().userinfo_signed_response_algs.as_deref() else {
            return Ok(None);
        };
        let (alg, key_id, private_key) = self.load_signing_key_for_algs(algorithms).await?;
        let mut header = JwsHeader::new();
        header.set_token_type("JWT");
        header.set_key_id(&key_id);

        let mut payload = user_info_payload(claims)?;
        let issuer = self.provider_service.issuer()?;
        let now = SystemTime::now();
        payload.set_issuer(issuer.as_str());
        payload.set_audience(vec![
            identity_domain::openid_connect::identifier::client_id(client.client().oid.as_uuid()),
        ]);
        payload.set_issued_at(&now);

        let token = super::signing::encode_asymmetric_jwt(payload, header, &private_key, alg)
            .await
            .map_err(AppError::internal)?;

        Ok(Some(token))
    }

    pub async fn encrypt_user_info(
        &self,
        client_oid: Uuid,
        claims: &UserInfoClaims,
        signed_response: Option<&str>,
    ) -> Result<Option<String>, AppError> {
        let client = self
            .client_repo
            .find_by_oid(ClientOid::from_uuid(client_oid))
            .await
            .map_err(openid_connect::error::InvalidToken::map_source())?
            .ok_or_else(|| openid_connect::error::InvalidToken.into_error())?;

        let Some(algorithms) = client
            .metadata()
            .userinfo_encrypted_response_algs
            .as_deref()
        else {
            return Ok(None);
        };
        let json_body = match signed_response {
            Some(signed) => signed.to_owned(),
            None => to_string(claims).map_err(AppError::internal)?,
        };
        super::client_encryption::encrypt_for_client(
            &*self.credential_repo,
            client.client().oid,
            json_body.as_bytes(),
            algorithms,
            client
                .metadata()
                .userinfo_encrypted_response_encs
                .as_deref(),
            signed_response.map(|_| "JWT"),
        )
        .await
        .map(Some)
        .map_err(|error| match error {
            super::client_encryption::ClientEncryptionError::KeyLookup(source) => {
                AppError::internal(source)
            }
            super::client_encryption::ClientEncryptionError::KeyNotFound
            | super::client_encryption::ClientEncryptionError::EncryptionFailed => {
                common::error::InternalError.into_error()
            }
        })
    }

    /// UserInfo-only validation. Machine tokens never satisfy it: the endpoint
    /// requires a human principal plus `openid`.
    pub async fn validate_access_token(&self, raw_token: &str) -> Result<TokenClaims, AppError> {
        let validated = self.validate_principal_access_token(raw_token).await?;
        if validated.principal != AccessTokenPrincipal::User {
            return Err(openid_connect::error::InvalidToken.into_error());
        }
        let user_oid = validated
            .user_oid
            .ok_or_else(|| openid_connect::error::InvalidToken.into_error())?;
        if !validated.scope.openid {
            return Err(openid_connect::error::InsufficientScope.into_error());
        }
        Ok(TokenClaims {
            user_oid,
            client_oid: validated.client_oid,
            session_oid: validated.session_oid,
            scope: validated.scope,
            claims: validated.claims,
            audience: validated.audience,
            auth_time: validated.auth_time,
            acr: validated.acr,
            amr: validated.amr,
        })
    }

    /// Common principal-aware bearer validation for resource servers such as
    /// GraphQL. The returned scope is limited to what the client, and for
    /// business scopes the user, may use now.
    #[tracing::instrument(
        skip_all,
        name = "access_token.validate_principal",
        fields(
            principal = tracing::field::Empty,
            management = tracing::field::Empty
        )
    )]
    pub async fn validate_principal_access_token(
        &self,
        raw_token: &str,
    ) -> Result<PrincipalClaims, AppError> {
        let (alg, kid) = super::token_validation::decode_access_token_header_kid_alg(raw_token)
            .ok_or_else(|| openid_connect::error::InvalidToken.into_error())?;
        let key = self
            .key_service
            .find_active_signing_key_by_kid(&kid, alg)
            .await?
            .ok_or_else(|| openid_connect::error::InvalidToken.into_error())?;
        let issuer = self.provider_service.issuer()?;
        let (payload, _) = super::token_validation::verify_jwt_with_key_and_expected_issuer(
            raw_token,
            &key,
            alg,
            issuer.as_str(),
        )
        .ok_or_else(|| openid_connect::error::InvalidToken.into_error())?;

        let expires_at = payload
            .expires_at()
            .ok_or_else(|| openid_connect::error::InvalidToken.into_error())?;
        if expires_at <= SystemTime::now() {
            return Err(openid_connect::error::InvalidToken.into_error());
        }
        let issued_at = payload
            .issued_at()
            .ok_or_else(|| openid_connect::error::InvalidToken.into_error())?;
        if issued_at > SystemTime::now() + Duration::from_secs(60) {
            return Err(openid_connect::error::InvalidToken.into_error());
        }
        let audience = payload
            .audience()
            .ok_or_else(|| openid_connect::error::InvalidToken.into_error())?
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let sub = payload
            .claim(JwtClaimNames::SUB)
            .and_then(|v| v.as_str())
            .ok_or_else(|| openid_connect::error::InvalidToken.into_error())?;
        let jti = payload
            .jwt_id()
            .ok_or_else(|| openid_connect::error::InvalidToken.into_error())?;
        let access_token_oid =
            identity_domain::openid_connect::identifier::parse_access_token_id(jti)
                .map_err(|_| openid_connect::error::InvalidToken.into_error())?;
        let access_token_record = self
            .client_authorization_repo
            .find_by_oid(access_token_oid)
            .await
            .map_err(openid_connect::error::InvalidToken::map_source())?
            .ok_or_else(|| openid_connect::error::InvalidToken.into_error())?;
        let now = Timestamp::now();
        if access_token_record.type_ != ClientAuthorizationType::AccessToken
            || access_token_record.revoked_at.is_some()
            || access_token_record.expires_at <= now
        {
            return Err(openid_connect::error::InvalidToken.into_error());
        }
        let ClientAuthorizationData::AccessToken(access_token_data) = &access_token_record.data
        else {
            return Err(openid_connect::error::InvalidToken.into_error());
        };
        Span::current().record("principal", access_token_data.principal.as_str());

        let client_id = payload
            .claim(JwtClaimNames::CLIENT_ID)
            .and_then(|value| value.as_str())
            .ok_or_else(|| openid_connect::error::InvalidToken.into_error())?;
        if client_id
            != identity_domain::openid_connect::identifier::client_id(
                access_token_record.client_oid.as_uuid(),
            )
        {
            return Err(openid_connect::error::InvalidToken.into_error());
        }
        let presented_scope = payload
            .claim(JwtClaimNames::SCOPE)
            .and_then(|value| value.as_str())
            .unwrap_or("");

        let verified = super::token_validation::verify_live_token_authorization(
            super::token_validation::LiveTokenPorts {
                client_repo: &*self.client_repo,
                user_repo: &*self.user_repo,
                session_repo: &self.session_repo,
                device_repo: &self.device_repo,
                management_authority_repo: &self.management_authority_repo,
                rbac_authorization_repo: &self.rbac_authorization_repo,
                provider_service: &self.provider_service,
            },
            super::token_validation::LiveAccessTokenCheck::from_access_token(
                access_token_record.client_oid.as_uuid(),
                access_token_data,
                sub,
                Some(presented_scope),
                &audience,
                now,
            ),
        )
        .await
        .map_err(|error| match error {
            super::token_validation::LiveTokenError::Authority(app) => app,
            super::token_validation::LiveTokenError::SessionLookup
            | super::token_validation::LiveTokenError::Inactive => {
                openid_connect::error::InvalidToken.into_error()
            }
            other => openid_connect::error::InvalidToken::map_source()(other),
        })?;

        let management = verified.principal == AccessTokenPrincipal::User
            && verified.scope.has_management_scopes();
        Span::current().record("management", management);

        let claims = access_token_data.claims.clone();
        let auth_time = payload
            .claim(JwtClaimNames::AUTH_TIME)
            .and_then(|value| value.as_i64());
        let mut acr = payload
            .claim(JwtClaimNames::ACR)
            .and_then(|value| value.as_str())
            .and_then(|value| value.parse::<AuthenticationContextClass>().ok());
        let elevated_max_age = i64::try_from(
            self.provider_service
                .session_settings()
                .elevated_authentication_lifetime()
                .as_secs(),
        )
        .unwrap_or(i64::MAX);
        if acr.is_some_and(AuthenticationContextClass::is_multi_factor)
            && (verified.session_is_multi_factor == Some(false)
                || !auth_time
                    .is_some_and(|time| (0..=elevated_max_age).contains(&(now.as_second() - time))))
        {
            acr = Some(AuthenticationContextClass::SingleFactor);
        }
        let amr = payload
            .claim(JwtClaimNames::AMR)
            .cloned()
            .map(from_value)
            .transpose()
            .map_err(|_| openid_connect::error::InvalidToken.into_error())?
            .unwrap_or_default();

        Ok(PrincipalClaims {
            principal: verified.principal,
            user_oid: verified.user_oid,
            client_oid: access_token_record.client_oid.as_uuid(),
            session_oid: access_token_data.session_oid,
            scope: verified.scope,
            claims,
            audience,
            auth_time,
            acr,
            amr,
        })
    }

    async fn load_signing_key_for_algs(
        &self,
        algorithms: &[JwsAlgorithm],
    ) -> Result<(JwaSigningAlgorithm, String, String), AppError> {
        let keys = self.key_service.list_available().await?;
        let bindings = self.key_service.list_available_jwks().await?;

        for requested in algorithms {
            let JwsAlgorithm::Asymmetric(alg) = requested else {
                continue;
            };
            for binding in bindings
                .iter()
                .filter(|binding| binding.algorithm == JwkAlgorithm::Signing(*alg))
            {
                let Some(key) = keys
                    .iter()
                    .find(|key| key.descriptor.oid == binding.key_oid)
                else {
                    continue;
                };
                let KeyData::Asymmetric(data) = &key.data else {
                    continue;
                };
                let key_id = binding.jwk.key_id().map(str::to_owned).unwrap_or_else(|| {
                    identity_domain::openid_connect::identifier::key_id(binding.oid)
                });
                return Ok((*alg, key_id, data.private_key.clone()));
            }
        }

        Err(common::error::InternalError.into_error())
    }
}

fn user_info_payload(claims: &UserInfoClaims) -> Result<jwt::JwtPayload, AppError> {
    let value = to_value(claims).map_err(AppError::internal)?;
    let object = value
        .as_object()
        .ok_or_else(|| common::error::InternalError.into_error())?;
    let mut payload = JwtPayload::new();
    for (name, value) in object {
        payload
            .set_claim(name, Some(value.clone()))
            .map_err(AppError::internal)?;
    }
    Ok(payload)
}
