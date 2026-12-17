use identity_domain::oauth_grant::{
    AccessTokenOid, AccessTokenPrincipal, ClientAuthorizationData, ClientAuthorizationOid,
    ClientAuthorizationType,
};
use jiff::Timestamp;
use serde_json::{Value, json};

use super::{TokenIntrospectionParams, TokenService, resolve_client_id};
use crate::{
    error::{AppError, codes::token},
    openid_connect::{
        jwt_checks::validate_required_exp_and_optional_window,
        token_validation::{
            LiveAccessTokenCheck, LiveTokenError, LiveTokenPorts, opaque_access_token_oid,
            recorded_subject_and_audience, verify_live_token_authorization,
        },
    },
};

impl TokenService {
    /// RFC 7662. Disclosure is restricted to the authenticated issuing client.
    /// A hint is intentionally ignored: the token format decides.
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
        let oid = if let Some(oid) = self.presented_refresh_token_oid(&params.token).await? {
            oid
        } else if let Some(oid) =
            opaque_access_token_oid(&*self.data_protector, &params.token).await?
        {
            access = true;
            oid
        } else if let Some(payload) = self.verified_access_token_payload(&params.token).await? {
            if validate_required_exp_and_optional_window(&payload, Timestamp::now().as_second())
                .is_err()
            {
                return Ok(json!({"active": false}));
            }
            let Some(owner) = payload
                .claim("client_id")
                .and_then(Value::as_str)
                .and_then(|id| identity_domain::protocol::identifier::parse_client_id(id).ok())
            else {
                return Ok(json!({"active": false}));
            };
            let Some(oid) = payload.jwt_id().and_then(|id| {
                identity_domain::protocol::identifier::parse_access_token_id(id)
                    .ok()
                    .map(|id| ClientAuthorizationOid::from_uuid(id.as_uuid()))
            }) else {
                return Ok(json!({"active": false}));
            };
            if owner != client.client().oid.as_uuid() {
                return Ok(json!({"active": false}));
            }
            access = true;
            jwt_payload = Some(payload);
            oid
        } else {
            return Ok(json!({"active": false}));
        };
        let record = self
            .grant_artifact_repo
            .find_by_oid(oid)
            .await
            .map_err(token::error::RefreshTokenLookupFailed::map_source())?;
        let Some(record) = record else {
            return Ok(json!({"active": false}));
        };
        let now = Timestamp::now();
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
        let (scope, subject, user_oid, session, protected_session_id, device, principal) =
            match &record.data {
                ClientAuthorizationData::AccessToken(data) if access => {
                    let subject = match data.principal {
                        AccessTokenPrincipal::User => {
                            let Some(user_oid) = data.user_oid else {
                                return Ok(json!({"active": false}));
                            };
                            identity_domain::protocol::identifier::user_subject(user_oid)
                        }
                        AccessTokenPrincipal::Client => {
                            identity_domain::protocol::identifier::client_id(record.client_oid)
                        }
                    };
                    (
                        &data.scope,
                        subject,
                        data.user_oid,
                        data.session_oid,
                        data.protected_session_id.as_deref(),
                        data.device_authorization_oid,
                        data.principal,
                    )
                }
                ClientAuthorizationData::RefreshToken(data) if !access => (
                    &data.scope,
                    identity_domain::protocol::identifier::user_subject(data.user_oid),
                    Some(data.user_oid),
                    data.session_oid,
                    None,
                    data.device_authorization_oid,
                    AccessTokenPrincipal::User,
                ),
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
                ClientAuthorizationData::AccessToken(data) => {
                    recorded_subject_and_audience(record.client_oid, data)
                        .map(|(_, audience)| audience)
                        .unwrap_or_default()
                }
                _ => Vec::new(),
            }
        };

        let live_scope = match verify_live_token_authorization(
            LiveTokenPorts {
                client_repo: &*self.client_repo,
                user_repo: &*self.user_repo,
                session_repo: &self.session_repo,
                grant_artifact_repo: &self.grant_artifact_repo,
                authority_repo: &self.authority_repo,
                provider_service: &self.provider_service,
            },
            LiveAccessTokenCheck {
                record_client_oid: record.client_oid.as_uuid(),
                subject: &subject,
                principal,
                user_oid,
                session_oid: session,
                protected_session_id,
                device_authorization_oid: device,
                persisted_scope: scope,
                presented_scope: None,
                audience: &audience,
                now,
            },
        )
        .await
        {
            Ok(verified) => verified.scope.to_scope_string(),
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
            Err(LiveTokenError::SessionLookup) => {
                return Err(token::error::RefreshTokenLookupFailed.into_error());
            }
        };

        let mut response = json!({
            "active": true, "scope": live_scope, "client_id": identity_domain::protocol::identifier::client_id(record.client_oid),
            "sub": subject, "iss": self.provider_service.issuer()?.as_str(),
            "exp": record.expires_at.as_second(), "iat": record.created_at.as_second(),
            "jti": identity_domain::protocol::identifier::access_token_id(AccessTokenOid::from_uuid(record.oid.as_uuid()))
        });
        if access {
            response["token_type"] = json!("Bearer");
        }
        if jwt_payload.is_none()
            && let ClientAuthorizationData::AccessToken(data) = &record.data
        {
            // An opaque token states nothing itself, so the response carries
            // what a resource server would otherwise read from the JWT.
            response["aud"] = json!(audience);
            if let Some(auth_time) = data.auth_time {
                response["auth_time"] = json!(auth_time);
            }
            if let Some(acr) = data.acr {
                response["acr"] = json!(acr.as_str());
            }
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
