use std::sync::Arc;

use identity_domain::{
    authentication::{
        AuthenticationContextClass, SessionOid, SessionStatus, repository::SessionRepository,
    },
    authorization::{AuthorityQueryRepository, valid_resource_uri},
    client::{ClientOid, ClientRepository, ClientRepositoryError},
    key::{DataProtectionError, JwaSigningAlgorithm, KeyData, KeyWithMaterial},
    oauth_grant::{
        AccessTokenData, AccessTokenOid, AccessTokenPrincipal, ClientAuthorizationOid,
        GrantArtifactRepository, GrantArtifactRepositoryError,
    },
    protocol::{
        API_RESOURCE, ScopeSet,
        claim::{JwtClaimNames, JwtTokenType},
        identifier::{client_id, parse_client_id, parse_user_subject, user_subject},
    },
    user::{
        UserOid,
        repository::{UserRepository, UserRepositoryError},
    },
};
use jiff::Timestamp;
use josekit::{
    jws::JwsHeader,
    jwt::{self, JwtPayload},
};
use uuid::Uuid;

use crate::{
    data_protection::DataProtector,
    error::AppError,
    openid_connect::{
        jose::asymmetric_verifier_from_pem,
        provider::OpenIdProviderService,
        rbac::{LiveScopePorts, ScopeSubject, current_scope},
    },
};

const ACCESS_TOKEN_PURPOSE: &str = "access-token";

/// The opaque form of an access token: a protected reference to its record.
pub(super) async fn protect_access_token(
    protector: &dyn DataProtector,
    token_oid: AccessTokenOid,
) -> Result<String, DataProtectionError> {
    protector
        .protect(ACCESS_TOKEN_PURPOSE, token_oid.as_uuid().as_bytes())
        .await
}

/// The record an opaque access token names, or `None` for any other value.
/// JWTs contain `.`, which never occurs in a protected payload. Unreadable key
/// material is an error rather than an unknown token.
pub(super) async fn opaque_access_token_oid(
    protector: &dyn DataProtector,
    token: &str,
) -> Result<Option<ClientAuthorizationOid>, DataProtectionError> {
    if token.contains('.') {
        return Ok(None);
    }
    match protector.unprotect(ACCESS_TOKEN_PURPOSE, token).await {
        Ok(bytes) => Ok(Uuid::from_slice(&bytes)
            .ok()
            .map(ClientAuthorizationOid::from_uuid)),
        Err(DataProtectionError::InvalidProtectedPayload) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The subject and audience a recorded access token stands for, equal to the
/// `sub` and `aud` its JWT form states.
pub(super) fn recorded_subject_and_audience(
    client_oid: ClientOid,
    data: &AccessTokenData,
) -> Option<(String, Vec<String>)> {
    let subject = match data.principal {
        AccessTokenPrincipal::User => user_subject(data.user_oid?),
        AccessTokenPrincipal::Client => client_id(client_oid),
    };
    let audience = if data.resources.is_empty() {
        let scope = ScopeSet::parse(&data.scope).ok()?;
        vec![if scope.has_api_scopes() || scope.has_management_scopes() {
            API_RESOURCE.to_owned()
        } else {
            client_id(client_oid)
        }]
    } else {
        data.resources.clone()
    };
    Some((subject, audience))
}

pub(super) fn decode_access_token_header_kid_alg(
    token: &str,
) -> Option<(JwaSigningAlgorithm, String)> {
    let header = jwt::decode_header(token).ok()?;
    let alg = header
        .claim(JwtClaimNames::ALG)
        .and_then(|value| value.as_str())
        .and_then(|value| value.parse::<JwaSigningAlgorithm>().ok())?;
    let kid = header
        .claim(JwtClaimNames::KID)
        .and_then(|value| value.as_str())?
        .to_owned();
    Some((alg, kid))
}

/// Verifies with the key's public key only, so a stored key need not be
/// opened.
pub(super) fn verify_jwt_with_key_and_expected_issuer<S>(
    token: &str,
    key: &KeyWithMaterial<S>,
    alg: JwaSigningAlgorithm,
    expected_issuer: &str,
) -> Option<(JwtPayload, JwsHeader)> {
    let KeyData::Asymmetric(data) = &key.data else {
        return None;
    };
    let verifier = asymmetric_verifier_from_pem(alg.as_str(), data.public_key.as_bytes()).ok()?;
    let (payload, verified_header) = jwt::decode_with_verifier(token, verifier.as_ref()).ok()?;
    if !matches!(
        verified_header
            .claim(JwtClaimNames::TYP)
            .and_then(|value| value.as_str()),
        Some(JwtTokenType::ACCESS_TOKEN | JwtTokenType::ACCESS_TOKEN_FULL)
    ) || payload.issuer() != Some(expected_issuer)
    {
        return None;
    }
    Some((payload, verified_header))
}

pub(super) struct LiveTokenPorts<'a> {
    pub client_repo: &'a dyn ClientRepository,
    pub user_repo: &'a dyn UserRepository,
    pub session_repo: &'a Arc<dyn SessionRepository>,
    pub grant_artifact_repo: &'a Arc<dyn GrantArtifactRepository>,
    /// See [`LiveScopePorts::authority`].
    pub authority_repo: &'a Arc<dyn AuthorityQueryRepository>,
    pub provider_service: &'a Arc<OpenIdProviderService>,
}

pub(super) struct LiveAccessTokenCheck<'a> {
    pub record_client_oid: Uuid,
    pub subject: &'a str,
    pub principal: AccessTokenPrincipal,
    pub user_oid: Option<UserOid>,
    pub session_oid: Option<SessionOid>,
    pub protected_session_id: Option<&'a str>,
    pub device_authorization_oid: Option<ClientAuthorizationOid>,
    pub persisted_scope: &'a str,
    pub presented_scope: Option<&'a str>,
    pub audience: &'a [String],
    pub now: Timestamp,
}

impl<'a> LiveAccessTokenCheck<'a> {
    pub(super) fn from_access_token(
        record_client_oid: Uuid,
        data: &'a AccessTokenData,
        subject: &'a str,
        presented_scope: Option<&'a str>,
        audience: &'a [String],
        now: Timestamp,
    ) -> Self {
        Self {
            record_client_oid,
            subject,
            principal: data.principal,
            user_oid: data.user_oid,
            session_oid: data.session_oid,
            protected_session_id: data.protected_session_id.as_deref(),
            device_authorization_oid: data.device_authorization_oid,
            persisted_scope: &data.scope,
            presented_scope,
            audience,
            now,
        }
    }
}

pub(super) struct VerifiedLiveToken {
    pub principal: AccessTokenPrincipal,
    pub user_oid: Option<UserOid>,
    /// The token's scope that is usable now.
    pub scope: ScopeSet,
    pub session_is_multi_factor: Option<bool>,
}

#[derive(Debug, thiserror::Error)]
pub(super) enum LiveTokenError {
    #[error("token is inactive")]
    Inactive,
    #[error(transparent)]
    UserLookup(#[from] UserRepositoryError),
    #[error(transparent)]
    ClientLookup(#[from] ClientRepositoryError),
    #[error(transparent)]
    DeviceLookup(#[from] GrantArtifactRepositoryError),
    #[error(transparent)]
    Authority(AppError),
    #[error("session lookup failed")]
    SessionLookup,
}

pub(super) async fn verify_live_token_authorization(
    ports: LiveTokenPorts<'_>,
    check: LiveAccessTokenCheck<'_>,
) -> Result<VerifiedLiveToken, LiveTokenError> {
    let user_oid = match check.principal {
        AccessTokenPrincipal::User => {
            let parsed_sub =
                parse_user_subject(check.subject).map_err(|_| LiveTokenError::Inactive)?;
            if check.user_oid.map(|id| id.as_uuid()) != Some(parsed_sub) {
                return Err(LiveTokenError::Inactive);
            }
            Some(UserOid::from_uuid(parsed_sub))
        }
        AccessTokenPrincipal::Client => {
            let parsed_sub =
                parse_client_id(check.subject).map_err(|_| LiveTokenError::Inactive)?;
            if parsed_sub != check.record_client_oid
                || check.user_oid.is_some()
                || check.session_oid.is_some()
                || check.protected_session_id.is_some()
                || check.device_authorization_oid.is_some()
            {
                return Err(LiveTokenError::Inactive);
            }
            None
        }
    };

    let live_client = ports
        .client_repo
        .find_by_oid(ClientOid::from_uuid(check.record_client_oid))
        .await
        .map_err(LiveTokenError::ClientLookup)?
        .ok_or(LiveTokenError::Inactive)?;

    let device_oid = check.device_authorization_oid;
    let device_linked = device_oid.is_some();

    let mut session_is_multi_factor = None;
    if let Some(user_oid) = user_oid {
        let user = ports
            .user_repo
            .find_by_oid(user_oid)
            .await
            .map_err(LiveTokenError::UserLookup)?
            .ok_or(LiveTokenError::Inactive)?;
        if !user.enabled || user.is_effectively_locked(check.now) {
            return Err(LiveTokenError::Inactive);
        }

        match check.session_oid {
            Some(session_oid) => {
                let session = ports
                    .session_repo
                    .find_by_oid(session_oid)
                    .await
                    .map_err(|_| LiveTokenError::SessionLookup)?
                    .ok_or(LiveTokenError::Inactive)?;
                let active = session.revoked_at.is_none()
                    && session.status == SessionStatus::ACTIVE
                    && session.expires_at.is_none_or(|expiry| expiry > check.now)
                    && session.user_oid == user_oid;
                if !active {
                    return Err(LiveTokenError::Inactive);
                }
                session_is_multi_factor = Some(
                    session
                        .effective_acr(check.now)
                        .is_some_and(AuthenticationContextClass::is_multi_factor),
                );
            }
            None if !device_linked => {
                return Err(LiveTokenError::Inactive);
            }
            None => {}
        }
    }

    if let Some(device_oid) = device_oid {
        let active = ports
            .grant_artifact_repo
            .find_device_authorization_by_oid(device_oid)
            .await
            .map_err(LiveTokenError::DeviceLookup)?
            .is_some_and(|relation| {
                relation.revoked_at.is_none() && relation.expires_at > check.now
            });
        if !active {
            return Err(LiveTokenError::Inactive);
        }
    }

    let scope_source = check.presented_scope.unwrap_or(check.persisted_scope);
    let resources = check
        .audience
        .iter()
        .filter(|uri| valid_resource_uri(uri))
        .cloned()
        .collect::<Vec<_>>();
    let scope = ScopeSet::parse_for_resources(scope_source, &resources)
        .map_err(|_| LiveTokenError::Inactive)?;
    if check.presented_scope.is_some() && scope.to_scope_string() != check.persisted_scope {
        return Err(LiveTokenError::Inactive);
    }

    if check.principal == AccessTokenPrincipal::Client && scope.has_api_scopes() {
        return Err(LiveTokenError::Inactive);
    }
    let usable = current_scope(
        &LiveScopePorts {
            authority: ports.authority_repo,
            provider: ports.provider_service,
        },
        &live_client,
        user_oid.map_or(ScopeSubject::Client, ScopeSubject::User),
        &resources,
        &scope,
    )
    .await
    .map_err(LiveTokenError::Authority)?;
    if usable.names().is_empty() && !scope.names().is_empty() {
        return Err(LiveTokenError::Inactive);
    }

    Ok(VerifiedLiveToken {
        principal: check.principal,
        user_oid,
        scope: usable,
        session_is_multi_factor,
    })
}
