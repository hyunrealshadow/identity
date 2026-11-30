use chrono::Utc;
use identity_domain::client_authorization::{
    AccessTokenPrincipal, ClientAuthorizationData, ClientAuthorizationType,
};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{TokenIntrospectionParams, TokenService, resolve_client_id};
use crate::{
    error::{AppError, codes::token},
    openid_connect::{
        jwt_checks::validate_required_exp_and_optional_window,
        token_validation::{
            LiveAccessTokenCheck, LiveTokenError, LiveTokenPorts, verify_live_token_authorization,
        },
    },
};

impl TokenService {
    /// RFC 7662. Disclosure is restricted to the authenticated issuing client.
    /// A hint is intentionally ignored: both token formats are always checked.
    #[tracing::instrument(skip_all, name = "token.introspect")]
    pub async fn introspect_token(
        &self,
        params: TokenIntrospectionParams,
    ) -> Result<Value, AppError> {
        if params.client_secret.is_none() && params.client_assertion.is_none() {
            return Err(token::error::ClientAuthRequired.into_error());
        }
        let client_id = resolve_client_id(
            params.client_id,
            params.client_assertion_type,
            params.client_assertion.as_deref(),
        )?;
        let client = self
            .client_authentication
            .authenticate_client_request(
                &client_id,
                params.client_secret.as_deref(),
                params.client_secret_basic,
                params.client_assertion_type,
                params.client_assertion.as_deref(),
            )
            .await?;
        let mut access = false;
        let mut jwt_payload = None;
        let oid = if let Ok(bytes) = self
            .data_protector
            .unprotect("refresh-token", &params.token)
            .await
            && let Ok(oid) = Uuid::from_slice(&bytes)
        {
            oid
        } else if let Some(payload) = self.verified_access_token_payload(&params.token).await? {
            if validate_required_exp_and_optional_window(&payload, Utc::now().timestamp()).is_err()
            {
                return Ok(json!({"active": false}));
            }
            let Some(owner) = payload
                .claim("client_id")
                .and_then(Value::as_str)
                .and_then(|id| {
                    identity_domain::openid_connect::identifier::parse_client_id(id).ok()
                })
            else {
                return Ok(json!({"active": false}));
            };
            let Some(oid) = payload.jwt_id().and_then(|id| {
                identity_domain::openid_connect::identifier::parse_access_token_id(id).ok()
            }) else {
                return Ok(json!({"active": false}));
            };
            if owner != client.client().oid {
                return Ok(json!({"active": false}));
            }
            access = true;
            jwt_payload = Some(payload);
            oid
        } else {
            return Ok(json!({"active": false}));
        };
        let record = self
            .client_authorization_repo
            .find_by_oid(oid)
            .await
            .map_err(token::error::RefreshTokenLookupFailed::map_source())?;
        let Some(record) = record else {
            return Ok(json!({"active": false}));
        };
        let now = Utc::now();
        if record.client_oid != client.client().oid
            || record.revoked_at.is_some()
            || record.expires_at <= now
            || record.created_at > now
            || (access && record.type_ != ClientAuthorizationType::AccessToken)
            || (!access
                && (record.type_ != ClientAuthorizationType::RefreshToken
                    || record.completed_at.is_some()))
        {
            return Ok(json!({"active": false}));
        }
        let (scope, subject, user_oid, session, protected_session_id, device, issuance, principal) =
            match &record.data {
                ClientAuthorizationData::AccessToken(data) if access => {
                    let subject = match data.principal {
                        AccessTokenPrincipal::User => {
                            let Some(user_oid) = &data.user_oid else {
                                return Ok(json!({"active": false}));
                            };
                            let Some(parsed) = Uuid::parse_str(user_oid).ok() else {
                                return Ok(json!({"active": false}));
                            };
                            identity_domain::openid_connect::identifier::user_subject(parsed)
                        }
                        AccessTokenPrincipal::Client => {
                            identity_domain::openid_connect::identifier::client_id(
                                record.client_oid,
                            )
                        }
                    };
                    (
                        &data.scope,
                        subject,
                        data.user_oid.as_deref(),
                        data.session_oid,
                        data.protected_session_id.as_deref(),
                        data.device_authorization_oid.as_deref(),
                        data.management.as_ref(),
                        data.principal,
                    )
                }
                ClientAuthorizationData::RefreshToken(data) if !access => {
                    let Some(parsed) = Uuid::parse_str(&data.user_oid).ok() else {
                        return Ok(json!({"active": false}));
                    };
                    (
                        &data.scope,
                        identity_domain::openid_connect::identifier::user_subject(parsed),
                        Some(data.user_oid.as_str()),
                        data.session_oid,
                        None,
                        data.device_authorization_oid.as_deref(),
                        data.management.as_ref(),
                        AccessTokenPrincipal::User,
                    )
                }
                _ => return Ok(json!({"active": false})),
            };

        let audience = if let Some(payload) = jwt_payload.as_ref() {
            payload
                .audience()
                .unwrap_or_default()
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        } else {
            match &record.data {
                ClientAuthorizationData::RefreshToken(data) => data.resources.clone(),
                _ => Vec::new(),
            }
        };

        match verify_live_token_authorization(
            LiveTokenPorts {
                client_repo: &*self.client_repo,
                user_repo: &*self.user_repo,
                session_repo: self.session_repo.as_ref(),
                device_repo: Some(&self.device_repo),
                management_authority_repo: self.management_authority_repo.as_ref(),
                rbac_authorization_repo: self.rbac_authorization_repo.as_ref(),
                provider_service: &self.provider_service,
            },
            LiveAccessTokenCheck {
                record_client_oid: record.client_oid,
                subject: &subject,
                principal,
                user_oid,
                session_oid: session,
                protected_session_id,
                device_authorization_oid: device,
                persisted_scope: scope,
                presented_scope: None,
                management: issuance,
                audience: &audience,
                require_resource_scope_match: false,
                now,
            },
        )
        .await
        {
            Ok(_) => {}
            Err(LiveTokenError::Inactive | LiveTokenError::Authority(_)) => {
                return Ok(json!({"active": false}));
            }
            Err(LiveTokenError::DeviceLookup(source)) => {
                return Err(token::error::DeviceRelationLookupFailed::map_source()(
                    source,
                ));
            }
            Err(LiveTokenError::UserLookup(source)) => {
                return Err(token::error::RefreshTokenLookupFailed::map_source()(source));
            }
            Err(LiveTokenError::ClientLookup(source)) => {
                return Err(token::error::ClientLookupFailed::map_source()(source));
            }
            Err(LiveTokenError::Provider(app)) => {
                return Err(token::error::ClientLookupFailed::map_source()(app));
            }
            Err(LiveTokenError::SessionLookup) => {
                return Err(token::error::RefreshTokenLookupFailed.into_error());
            }
        }

        let mut response = json!({
            "active": true, "scope": scope, "client_id": identity_domain::openid_connect::identifier::client_id(record.client_oid),
            "sub": subject, "iss": self.provider_service.issuer()?.as_str(),
            "exp": record.expires_at.timestamp(), "iat": record.created_at.timestamp(),
            "jti": identity_domain::openid_connect::identifier::access_token_id(record.oid)
        });
        if access {
            response["token_type"] = json!("Bearer");
        }
        if let Some(payload) = jwt_payload {
            for name in ["sub", "aud", "exp", "iat", "nbf"] {
                if let Some(value) = payload.claim(name) {
                    response[name] = value.clone();
                }
            }
        }
        Ok(response)
    }
}
