use std::sync::Arc;

use chrono::{DateTime, Utc};
use identity_domain::{
    auth::{AuthenticationContextClass, SessionOid, SessionStatus, repository::SessionRepository},
    authorization::ManagementAuthorityRepository,
    client_authorization::{
        AccessTokenData, AccessTokenPrincipal, AuthorizationSnapshotData,
        BusinessAuthorizationSnapshotData, DeviceAuthorizationRepository,
        DeviceAuthorizationRepositoryError, ManagementAuthorizationSnapshotData,
    },
    key::{JwaSigningAlgorithm, Key, KeyData},
    openid_connect::{
        OpenIdConnectClientRepository, OpenIdConnectClientRepositoryError, ScopeSet,
        identifier::{parse_client_id, parse_user_subject},
        model::claim::{JwtClaimNames, JwtTokenType},
        resource::valid_resource_uri,
    },
    rbac::RbacAuthorizationRepository,
    user::{
        UserOid,
        repository::{UserRepository, UserRepositoryError},
    },
};
use josekit::{
    jws::JwsHeader,
    jwt::{self, JwtPayload},
};
use uuid::Uuid;

use crate::{
    error::AppError,
    openid_connect::{
        jose::asymmetric_verifier_from_pem,
        management::{ManagementLivePorts, validate_management_authorization},
        provider::OpenIdProviderService,
        rbac as shared,
    },
};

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

pub(super) fn verify_jwt_with_key_and_expected_issuer(
    token: &str,
    key: &Key,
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
    pub client_repo: &'a dyn OpenIdConnectClientRepository,
    pub user_repo: &'a dyn UserRepository,
    pub session_repo: Option<&'a Arc<dyn SessionRepository>>,
    pub device_repo: Option<&'a Arc<dyn DeviceAuthorizationRepository>>,
    pub management_authority_repo: Option<&'a Arc<dyn ManagementAuthorityRepository>>,
    pub rbac_authorization_repo: Option<&'a Arc<dyn RbacAuthorizationRepository>>,
    pub provider_service: &'a Arc<OpenIdProviderService>,
}

pub(super) struct LiveAccessTokenCheck<'a> {
    pub record_client_oid: Uuid,
    pub subject: &'a str,
    pub principal: AccessTokenPrincipal,
    pub user_oid: Option<&'a str>,
    pub session_oid: Option<SessionOid>,
    pub protected_session_id: Option<&'a str>,
    pub device_authorization_oid: Option<&'a str>,
    pub persisted_scope: &'a str,
    pub presented_scope: Option<&'a str>,
    pub management: Option<&'a AuthorizationSnapshotData>,
    pub audience: &'a [String],
    pub require_resource_scope_match: bool,
    pub now: DateTime<Utc>,
}

impl<'a> LiveAccessTokenCheck<'a> {
    pub(super) fn from_access_token(
        record_client_oid: Uuid,
        data: &'a AccessTokenData,
        subject: &'a str,
        presented_scope: Option<&'a str>,
        audience: &'a [String],
        require_resource_scope_match: bool,
        now: DateTime<Utc>,
    ) -> Self {
        Self {
            record_client_oid,
            subject,
            principal: data.principal,
            user_oid: data.user_oid.as_deref(),
            session_oid: data.session_oid,
            protected_session_id: data.protected_session_id.as_deref(),
            device_authorization_oid: data.device_authorization_oid.as_deref(),
            persisted_scope: &data.scope,
            presented_scope,
            management: data.management.as_ref(),
            audience,
            require_resource_scope_match,
            now,
        }
    }
}

pub(super) struct VerifiedLiveToken {
    pub principal: AccessTokenPrincipal,
    pub user_oid: Option<UserOid>,
    pub scope: ScopeSet,
    pub session_is_multi_factor: Option<bool>,
    pub persisted_management: Option<ManagementAuthorizationSnapshotData>,
    pub persisted_business: Option<BusinessAuthorizationSnapshotData>,
}

#[derive(Debug, thiserror::Error)]
pub(super) enum LiveTokenError {
    #[error("token is inactive")]
    Inactive,
    #[error(transparent)]
    UserLookup(#[from] UserRepositoryError),
    #[error(transparent)]
    ClientLookup(#[from] OpenIdConnectClientRepositoryError),
    #[error(transparent)]
    DeviceLookup(#[from] DeviceAuthorizationRepositoryError),
    #[error(transparent)]
    Provider(#[from] AppError),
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
            if check.user_oid.and_then(|oid| Uuid::parse_str(oid).ok()) != Some(parsed_sub) {
                return Err(LiveTokenError::Inactive);
            }
            Some(UserOid(parsed_sub))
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
        .find_by_oid(check.record_client_oid)
        .await
        .map_err(LiveTokenError::ClientLookup)?
        .ok_or(LiveTokenError::Inactive)?;

    let device_oid = match check.device_authorization_oid {
        Some(raw) => Some(Uuid::parse_str(raw).map_err(|_| LiveTokenError::Inactive)?),
        None => None,
    };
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
                if let Some(session_repo) = ports.session_repo {
                    let session = session_repo
                        .find_by_oid(session_oid)
                        .await
                        .map_err(|_| LiveTokenError::SessionLookup)?
                        .ok_or(LiveTokenError::Inactive)?;
                    let active = session.revoked_at.is_none()
                        && session.status == SessionStatus::ACTIVE
                        && session.expires_at.is_none_or(|expiry| expiry > check.now)
                        && session.user_oid == Uuid::from(user_oid);
                    if !active {
                        return Err(LiveTokenError::Inactive);
                    }
                    session_is_multi_factor = Some(
                        session
                            .effective_acr(check.now)
                            .is_some_and(AuthenticationContextClass::is_multi_factor),
                    );
                }
            }
            None if !device_linked => {
                return Err(LiveTokenError::Inactive);
            }
            None => {}
        }
    }

    if let Some(device_oid) = device_oid {
        let Some(device_repo) = ports.device_repo else {
            return Err(LiveTokenError::Inactive);
        };
        let active = device_repo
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
    let scope = ScopeSet::parse(scope_source).map_err(|_| LiveTokenError::Inactive)?;
    if check.presented_scope.is_some() && scope.to_scope_string() != check.persisted_scope {
        return Err(LiveTokenError::Inactive);
    }

    let resource_audience = check
        .audience
        .iter()
        .filter(|uri| valid_resource_uri(uri))
        .cloned()
        .collect::<Vec<_>>();
    if check.require_resource_scope_match
        && scope.has_resource_permissions()
        && !resource_audience.is_empty()
    {
        let selection = ports
            .provider_service
            .select_resources(
                &resource_audience,
                &resource_audience,
                check.persisted_scope,
            )
            .await
            .map_err(LiveTokenError::Provider)?;
        if ScopeSet::parse(&selection.scope).ok().as_ref() != Some(&scope) {
            return Err(LiveTokenError::Inactive);
        }
    }

    let persisted_management = shared::management_snapshot(check.management);
    let persisted_business = shared::business_snapshot(check.management);
    if check.principal == AccessTokenPrincipal::Client
        && scope.has_management_scopes()
        && persisted_business.is_none()
    {
        return Err(LiveTokenError::Inactive);
    }

    let management = persisted_management.is_some()
        || (check.principal == AccessTokenPrincipal::User && scope.has_management_scopes());
    if management {
        let persisted = persisted_management.ok_or(LiveTokenError::Inactive)?;
        validate_management_authorization(
            ManagementLivePorts {
                binding_repo: ports.management_authority_repo,
                provider_service: ports.provider_service,
            },
            &live_client,
            persisted,
            check.persisted_scope,
            &scope,
            check.principal,
        )
        .await
        .map_err(LiveTokenError::Authority)?;
    }

    let resource_is_rbac = if resource_audience.is_empty() {
        false
    } else {
        ports
            .provider_service
            .has_rbac_resource(&resource_audience)
            .await
            .map_err(LiveTokenError::Provider)?
    };
    if let Some(persisted) = persisted_business {
        shared::validate_business_authorization(
            shared::BusinessLivePorts {
                repository: ports.rbac_authorization_repo,
                provider_service: ports.provider_service,
            },
            shared::BusinessTokenAuthorization {
                live_client: &live_client,
                persisted,
                persisted_scope: check.persisted_scope,
                scope: &scope,
                principal: check.principal,
                subject_user_oid: user_oid,
                audience: check.audience,
            },
        )
        .await
        .map_err(LiveTokenError::Authority)?;
    } else if resource_is_rbac {
        return Err(LiveTokenError::Inactive);
    }

    Ok(VerifiedLiveToken {
        principal: check.principal,
        user_oid,
        scope,
        session_is_multi_factor,
        persisted_management: persisted_management.cloned(),
        persisted_business: persisted_business.cloned(),
    })
}
