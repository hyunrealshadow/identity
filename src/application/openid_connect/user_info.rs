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
        data_protection::DataProtector,
        error::{
            AppError,
            codes::{common, openid_connect},
        },
        key::asymmetric::AsymmetricKeyService,
        openid_connect::{dto::UserInfoClaims, provider::OpenIdProviderService},
    },
    domain::{
        authentication::{SessionOid, repository::SessionRepository},
        authorization::AuthorityQueryRepository,
        client::{ClientCredentialRepository, ClientOid, ClientRepository},
        key::KeyData,
        oauth_grant::ClaimsRequest,
        oauth_grant::{
            AccessTokenData, AccessTokenPrincipal, ClientAuthorizationData, ClientAuthorizationOid,
            ClientAuthorizationType, GrantArtifactRepository,
        },
        protocol::{ScopeSet, claim::JwtClaimNames},
        user::{UserOid, repository::UserRepository},
    },
};

pub struct UserInfoService {
    user_repo: Arc<dyn UserRepository>,
    client_repo: Arc<dyn ClientRepository>,
    credential_repo: Arc<dyn ClientCredentialRepository>,
    grant_artifact_repo: Arc<dyn GrantArtifactRepository>,
    key_service: Arc<AsymmetricKeyService>,
    provider_service: Arc<OpenIdProviderService>,
    /// Live browser sessions, so a token cannot outlive a revoked, expired or
    /// mismatched session.
    session_repo: Arc<dyn SessionRepository>,
    /// Live authorization and permission state.
    authority_repo: Arc<dyn AuthorityQueryRepository>,
    data_protector: Arc<dyn DataProtector>,
}

pub struct UserInfoServiceDependencies {
    pub user_repo: Arc<dyn UserRepository>,
    pub client_repo: Arc<dyn ClientRepository>,
    pub credential_repo: Arc<dyn ClientCredentialRepository>,
    pub grant_artifact_repo: Arc<dyn GrantArtifactRepository>,
    pub key_service: Arc<AsymmetricKeyService>,
    pub provider_service: Arc<OpenIdProviderService>,
    pub session_repo: Arc<dyn SessionRepository>,
    pub authority_repo: Arc<dyn AuthorityQueryRepository>,
    pub data_protector: Arc<dyn DataProtector>,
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

/// What a presented access token states, read from the JWT itself or, for an
/// opaque token, from the record it names.
struct PresentedClaims {
    subject: String,
    scope: String,
    audience: Vec<String>,
    auth_time: Option<i64>,
    acr: Option<AuthenticationContextClass>,
    amr: Vec<String>,
}

impl PresentedClaims {
    /// `None` when a required claim is missing or names another client.
    fn from_jwt(payload: &JwtPayload, client_oid: ClientOid) -> Option<Self> {
        let text = |name: &str| payload.claim(name).and_then(|value| value.as_str());
        if text(JwtClaimNames::CLIENT_ID)?
            != identity_domain::protocol::identifier::client_id(client_oid.as_uuid())
        {
            return None;
        }
        Some(Self {
            subject: text(JwtClaimNames::SUB)?.to_owned(),
            scope: text(JwtClaimNames::SCOPE).unwrap_or_default().to_owned(),
            audience: payload.audience()?.into_iter().map(str::to_owned).collect(),
            auth_time: payload
                .claim(JwtClaimNames::AUTH_TIME)
                .and_then(|value| value.as_i64()),
            acr: text(JwtClaimNames::ACR).and_then(|value| value.parse().ok()),
            amr: match payload.claim(JwtClaimNames::AMR) {
                Some(value) => from_value(value.clone()).ok()?,
                None => Vec::new(),
            },
        })
    }

    fn from_record(client_oid: ClientOid, data: &AccessTokenData) -> Option<Self> {
        let (subject, audience) =
            super::token_validation::recorded_subject_and_audience(client_oid, data)?;
        Some(Self {
            subject,
            scope: data.scope.clone(),
            audience,
            auth_time: data.auth_time,
            acr: data.acr,
            amr: data.amr.clone(),
        })
    }
}

impl UserInfoService {
    #[must_use]
    pub fn new(deps: UserInfoServiceDependencies) -> Self {
        Self {
            user_repo: deps.user_repo,
            client_repo: deps.client_repo,
            credential_repo: deps.credential_repo,
            grant_artifact_repo: deps.grant_artifact_repo,
            key_service: deps.key_service,
            provider_service: deps.provider_service,
            session_repo: deps.session_repo,
            authority_repo: deps.authority_repo,
            data_protector: deps.data_protector,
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
        payload.set_issuer(issuer.as_str());
        payload.set_audience(vec![identity_domain::protocol::identifier::client_id(
            client.client().oid.as_uuid(),
        )]);
        super::signing::set_token_times(&mut payload, None).map_err(AppError::internal)?;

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
        let opaque =
            super::token_validation::opaque_access_token_oid(&*self.data_protector, raw_token)
                .await?;
        let (access_token_oid, payload) = match opaque {
            Some(oid) => (oid, None),
            None => {
                let (oid, payload) = self.verify_access_token_jwt(raw_token).await?;
                (oid, Some(payload))
            }
        };
        let access_token_record = self
            .grant_artifact_repo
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

        let presented = match &payload {
            Some(payload) => PresentedClaims::from_jwt(payload, access_token_record.client_oid),
            None => PresentedClaims::from_record(access_token_record.client_oid, access_token_data),
        }
        .ok_or_else(|| openid_connect::error::InvalidToken.into_error())?;

        let verified = super::token_validation::verify_live_token_authorization(
            super::token_validation::LiveTokenPorts {
                client_repo: &*self.client_repo,
                user_repo: &*self.user_repo,
                session_repo: &self.session_repo,
                grant_artifact_repo: &self.grant_artifact_repo,
                authority_repo: &self.authority_repo,
                provider_service: &self.provider_service,
            },
            super::token_validation::LiveAccessTokenCheck::from_access_token(
                access_token_record.client_oid.as_uuid(),
                access_token_data,
                &presented.subject,
                Some(&presented.scope),
                &presented.audience,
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
        let auth_time = presented.auth_time;
        let mut acr = presented.acr;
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
        Ok(PrincipalClaims {
            principal: verified.principal,
            user_oid: verified.user_oid,
            client_oid: access_token_record.client_oid.as_uuid(),
            session_oid: access_token_data.session_oid,
            scope: verified.scope,
            claims,
            audience: presented.audience,
            auth_time,
            acr,
            amr: presented.amr,
        })
    }

    /// Verify a JWT access token's signature, issuer and lifetime, and return
    /// the record it names.
    async fn verify_access_token_jwt(
        &self,
        raw_token: &str,
    ) -> Result<(ClientAuthorizationOid, JwtPayload), AppError> {
        let invalid = || openid_connect::error::InvalidToken.into_error();
        let (alg, kid) = super::token_validation::decode_access_token_header_kid_alg(raw_token)
            .ok_or_else(invalid)?;
        let key = self
            .key_service
            .find_active_signing_key_by_kid(&kid, alg)
            .await?
            .ok_or_else(invalid)?;
        let issuer = self.provider_service.issuer()?;
        let (payload, _) = super::token_validation::verify_jwt_with_key_and_expected_issuer(
            raw_token,
            &key,
            alg,
            issuer.as_str(),
        )
        .ok_or_else(invalid)?;
        if payload.expires_at().ok_or_else(invalid)? <= SystemTime::now()
            || payload.issued_at().ok_or_else(invalid)?
                > SystemTime::now() + Duration::from_secs(60)
        {
            return Err(invalid());
        }
        let oid = payload
            .jwt_id()
            .and_then(|jti| identity_domain::protocol::identifier::parse_access_token_id(jti).ok())
            .map(|oid| ClientAuthorizationOid::from_uuid(oid.as_uuid()))
            .ok_or_else(invalid)?;
        Ok((oid, payload))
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
                let key_id =
                    binding.jwk.key_id().map(str::to_owned).unwrap_or_else(|| {
                        identity_domain::protocol::identifier::key_id(binding.oid)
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
