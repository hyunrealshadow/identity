use chrono::{Duration, Utc};
use identity_domain::{
    auth::reported_acr,
    client_authorization::{
        AccessTokenPrincipal, ClientAuthenticationMode, PreparedAuthorizationRecord,
        RefreshRotation, SpentRefreshToken,
    },
    openid_connect::{API_RESOURCE, ScopeSet, TokenEndpointAuthMethod},
};

use super::{
    exchange::{issuance_result, resolve_client_id},
    signing::{id_token_standard_claims_scope, validate_id_token_auth_time},
};
use crate::{
    domain::auth::SessionStatus,
    error::codes::token,
    observability::{BusinessEvent, EventValue},
    openid_connect::signing::{AccessTokenJwtInput, IdTokenJwtInput},
};

use super::*;
use crate::openid_connect::rbac::scope_denial;

impl TokenService {
    #[tracing::instrument(skip_all, name = "token.refresh")]
    pub async fn exchange_refresh_token(
        &self,
        params: RefreshTokenGrantParams,
    ) -> Result<TokenResponse, AppError> {
        let mut event = BusinessEvent::business("token.refresh.result");
        let result = self.exchange_refresh_token_inner(params, &mut event).await;
        if let Err(error) = &result {
            let (outcome, reason) = issuance_result(error);
            self.events.emit(
                event
                    .outcome(outcome)
                    .reason(reason)
                    .attribute("error_code", EventValue::Integer(i64::from(error.code()))),
            );
        }
        result
    }

    async fn exchange_refresh_token_inner(
        &self,
        params: RefreshTokenGrantParams,
        event: &mut BusinessEvent,
    ) -> Result<TokenResponse, AppError> {
        let client_authentication_mode = ClientAuthenticationMode::from_credentials(
            params.client_secret.is_some() || params.client_assertion.is_some(),
        );
        let client_id = resolve_client_id(
            params.client_id,
            params.client_assertion_type,
            params.client_assertion.as_deref(),
        )?;
        let authenticated_client_oid = self
            .client_authentication
            .authenticate_client(
                &client_id,
                params.client_secret.as_deref(),
                params.client_secret_basic,
                params.client_assertion_type,
                params.client_assertion.as_deref(),
            )
            .await?;
        event.attributes.push((
            "client_oid",
            EventValue::Text(authenticated_client_oid.to_string()),
        ));
        let authenticated_client = self
            .client_repo
            .find_by_oid(authenticated_client_oid)
            .await
            .map_err(token::error::ClientLookupFailed::map_source())?
            .ok_or_else(|| token::error::ClientNotFound.into_error())?;

        if !authenticated_client.allows_grant(GrantType::RefreshToken) {
            return Err(token::error::ClientGrantNotAllowed.into_error());
        }

        let refresh_oid = self
            .presented_refresh_token_oid(&params.refresh_token)
            .await?
            .ok_or_else(|| token::error::RefreshTokenNotFound.into_error())?;
        event.attributes.push((
            "refresh_token_oid",
            EventValue::Text(refresh_oid.to_string()),
        ));

        let refresh_record = self
            .client_authorization_repo
            .find_by_oid(refresh_oid)
            .await
            .map_err(token::error::RefreshTokenLookupFailed::map_source())?
            .ok_or_else(|| token::error::RefreshTokenNotFound.into_error())?;
        if refresh_record.type_ != ClientAuthorizationType::RefreshToken {
            return Err(token::error::RefreshTokenNotFound.into_error());
        }
        let now = Utc::now();
        if refresh_record.client_oid != authenticated_client_oid {
            return Err(token::error::RefreshTokenClientMismatch.into_error());
        }
        if refresh_record.revoked_at.is_some() {
            let spent = self
                .client_authorization_repo
                .reject_spent_refresh_token(refresh_record.oid, authenticated_client_oid, now)
                .await
                .map_err(token::error::RevokeRefreshFailed::map_source())?;
            return Err(self.spent_refresh_token(
                spent,
                refresh_record.oid,
                authenticated_client_oid,
            ));
        }
        if refresh_record.expires_at <= now {
            return Err(token::error::RefreshTokenInvalid.into_error());
        }
        let refresh_data = match refresh_record.data {
            ClientAuthorizationData::RefreshToken(data) => data,
            _ => {
                return Err(token::error::DeserializeRefreshFailed.into_error());
            }
        };
        let issued_mode = refresh_data.client_authentication_mode.unwrap_or_else(|| {
            if authenticated_client
                .metadata()
                .effective_token_endpoint_auth_methods()
                == [TokenEndpointAuthMethod::None]
            {
                ClientAuthenticationMode::Public
            } else {
                ClientAuthenticationMode::Confidential
            }
        });
        if issued_mode != client_authentication_mode {
            return Err(token::error::RefreshTokenClientMismatch.into_error());
        }
        // A device issued refresh token follows its device authorization
        // relation instead of a browser session: revoking the relation stops
        // refreshing immediately, while a browser logout does not.
        if let Some(device_authorization_oid) = refresh_data
            .device_authorization_oid
            .as_deref()
            .and_then(|oid| Uuid::parse_str(oid).ok())
        {
            let active = self
                .device_repo
                .find_device_authorization_by_oid(device_authorization_oid)
                .await
                .map_err(token::error::DeviceRelationLookupFailed::map_source())?
                .is_some_and(|relation| relation.revoked_at.is_none() && relation.expires_at > now);
            if !active {
                return Err(token::error::RefreshTokenInvalid.into_error());
            }
        }

        let device_linked = refresh_data.device_authorization_oid.is_some();
        let (session_acr, session_amr) = match refresh_data.session_oid {
            Some(refresh_session_oid) => {
                if let Some(session_repo) = &self.session_repo {
                    let session = session_repo
                        .find_by_oid(refresh_session_oid)
                        .await
                        .map_err(token::error::RefreshTokenInvalid::map_source())?
                        .ok_or_else(|| token::error::RefreshTokenInvalid.into_error())?;
                    let session_is_active = session.status == SessionStatus::ACTIVE
                        && session.revoked_at.is_none()
                        && session.expires_at.is_none_or(|expires_at| expires_at > now)
                        && session.user_oid.to_string() == refresh_data.user_oid;
                    if !session_is_active {
                        return Err(token::error::RefreshTokenInvalid.into_error());
                    }
                    (session.effective_acr(now), session.amr)
                } else {
                    (refresh_data.acr, refresh_data.amr.clone())
                }
            }
            None if self.session_repo.is_some() && !device_linked => {
                return Err(token::error::RefreshTokenInvalid.into_error());
            }
            None => (refresh_data.acr, refresh_data.amr.clone()),
        };
        // Report the most preferred originally requested class still met.
        let session_acr = reported_acr(session_acr, &refresh_data.acr_values);
        let protected_session_id = match refresh_data.session_oid {
            Some(session_oid) => Some(
                self.protected_session_id(
                    session_oid,
                    refresh_data.protected_session_id.as_deref(),
                )
                .await?,
            ),
            None => None,
        };
        if identity_domain::openid_connect::identifier::client_id(authenticated_client_oid)
            != client_id
        {
            return Err(token::error::RefreshTokenClientMismatch.into_error());
        }

        let granted_scope = ScopeSet::parse(&refresh_data.scope)
            .map_err(token::error::DeserializeRefreshFailed::map_source())?;
        if granted_scope.has_management_scopes() {
            return Err(token::error::RefreshScopeNotAllowed.into_error());
        }
        let business = self
            .provider_service
            .has_rbac_resource(&refresh_data.resources)
            .await?;
        let resolved_scope = match params
            .scope
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            Some(scope) => Some(
                self.provider_service
                    .resolve_scope_for_resources(&refresh_data.resources, scope)
                    .await?
                    .to_scope_string(),
            ),
            None => None,
        };
        let requested_scope = refresh_scope(&granted_scope, resolved_scope.as_deref())?;
        let grant_scope = requested_scope.to_scope_string();
        // Permissions may have changed since the grant: the new access token
        // carries what is usable now, while the refresh token keeps the grant.
        let grant_resources = if refresh_data.resources.is_empty() {
            &params.resources
        } else {
            &refresh_data.resources
        };
        let usable_scope = self
            .current_user_scope(
                &authenticated_client,
                &refresh_data.user_oid,
                grant_resources,
                &requested_scope,
            )
            .await
            .map_err(scope_denial(token::error::RefreshTokenInvalid::map_source()))?;
        if !requested_scope.names().is_empty() && usable_scope.names().is_empty() {
            return Err(token::error::RefreshTokenInvalid.into_error());
        }
        if !self
            .provider_service
            .client_protocol_scopes(&authenticated_client)
            .await?
            .contains("offline_access")
        {
            return Err(token::error::RefreshTokenInvalid.into_error());
        }
        let selection = self
            .provider_service
            .select_resources(
                &params.resources,
                &refresh_data.resources,
                &usable_scope.to_scope_string(),
            )
            .await?;
        if business && selection.resources.len() != 1 {
            return Err(token::error::RefreshTokenInvalid.into_error());
        }
        let refresh_resources = if refresh_data.resources.is_empty() {
            &selection.resources
        } else {
            &refresh_data.resources
        };
        let scope = selection.scope.clone();
        let issue_id_token = usable_scope.contains_openid();
        if issue_id_token {
            validate_id_token_auth_time(&authenticated_client, refresh_data.auth_time)?;
        }
        let configured_signing_key = self
            .load_configured_signing_key(
                authenticated_client
                    .metadata()
                    .id_token_signed_response_algs
                    .as_deref(),
            )
            .await?;

        let user_oid = Uuid::parse_str(&refresh_data.user_oid)
            .map_err(token::error::RefreshTokenSubInvalid::map_source())?;
        let user = self
            .user_repo
            .find_by_oid(UserOid(user_oid))
            .await
            .map_err(token::error::UserLookupFailed::map_source())?
            .ok_or_else(|| token::error::RefreshTokenUserNotFound.into_error())?;
        if !user.enabled || user.is_effectively_locked(now) {
            return Err(token::error::RefreshTokenUserNotFound.into_error());
        }

        let issuer = self.provider_service.issuer()?;
        let (signing_key_id, signing_key_pem, signing_alg) = self
            .load_access_token_signing_key(&configured_signing_key)
            .await?;
        let access_token_audience = if ScopeSet::parse(&scope)
            .map(|scope| scope.has_api_scopes())
            .unwrap_or(false)
        {
            API_RESOURCE
        } else {
            client_id.as_str()
        };
        // Every token is prepared before the presented one is spent, so a
        // failure here leaves the grant usable.
        let access_token_oid = Uuid::new_v4();
        let subject = identity_domain::openid_connect::identifier::user_subject(user_oid);
        let access_token = self
            .sign_access_token(AccessTokenJwtInput {
                resources: &selection.resources,
                token_oid: access_token_oid,
                key_id: &signing_key_id,
                private_key_pem: &signing_key_pem,
                alg: signing_alg,
                issuer: &issuer,
                audience: access_token_audience,
                client_id: &client_id,
                subject: &subject,
                principal: AccessTokenPrincipal::User,
                client: &authenticated_client,
                user: Some(&user),
                protected_session_id: protected_session_id.as_deref(),
                scope: &scope,
                auth_time: refresh_data.auth_time,
                acr: session_acr,
                amr: &session_amr,
            })
            .await?;
        // A refresh never turns a plain OAuth grant into an OIDC one: the
        // original authorization decides, exactly like the first exchange.
        let usable_scope_string = usable_scope.to_scope_string();
        let id_token = if issue_id_token {
            let (id_key_id, id_key_pem, id_token_alg) = &configured_signing_key;
            let standard_claims_scope =
                id_token_standard_claims_scope(&authenticated_client, &usable_scope_string)?;
            let signed = self
                .sign_id_token(IdTokenJwtInput {
                    key_id: id_key_id,
                    private_key_pem: id_key_pem,
                    alg: *id_token_alg,
                    issuer: &issuer,
                    audience: &client_id,
                    client: &authenticated_client,
                    user: &user,
                    nonce: None,
                    auth_time: refresh_data.auth_time,
                    acr: session_acr,
                    amr: &session_amr,
                    access_token: Some(&access_token),
                    code: None,
                    protected_session_id: protected_session_id.as_deref(),
                    standard_claims_scope: standard_claims_scope.as_ref(),
                    claims_request: None,
                })
                .await?;

            Some(
                self.encrypt_token_for_client(&signed, &authenticated_client)
                    .await?,
            )
        } else {
            None
        };
        let rotated_refresh_oid = Uuid::new_v4();
        let refresh_token = self
            .data_protector
            .protect("refresh-token", rotated_refresh_oid.as_bytes())
            .await
            .map_err(token::error::SignRefreshTokenFailed::map_source())?;

        let authorization_code_oid = refresh_data
            .authorization_code_oid
            .as_deref()
            .and_then(|oid| oid.parse::<Uuid>().ok())
            .map(|oid| oid.to_string());
        let device_authorization_oid = refresh_data
            .device_authorization_oid
            .as_deref()
            .and_then(|oid| oid.parse::<Uuid>().ok())
            .map(|oid| oid.to_string());
        let lifetimes = self.token_lifetimes();
        let issued_at = Utc::now();
        let issued = vec![
            PreparedAuthorizationRecord {
                oid: access_token_oid,
                data: ClientAuthorizationData::AccessToken(AccessTokenData {
                    scope: scope.clone(),
                    resources: selection.resources.clone(),
                    user_oid: Some(refresh_data.user_oid.clone()),
                    principal: AccessTokenPrincipal::User,
                    session_oid: refresh_data.session_oid,
                    protected_session_id: protected_session_id.clone(),
                    authorization_code_oid: authorization_code_oid.clone(),
                    device_authorization_oid: device_authorization_oid.clone(),
                    refresh_token_oid: Some(refresh_record.oid.to_string()),
                    client_authentication_mode: Some(issued_mode),
                    claims: None,
                }),
                expires_at: issued_at + Duration::seconds(lifetimes.access_token_lifetime_seconds),
            },
            PreparedAuthorizationRecord {
                oid: rotated_refresh_oid,
                data: ClientAuthorizationData::RefreshToken(RefreshTokenData {
                    scope: grant_scope,
                    resources: refresh_resources.to_vec(),
                    user_oid: refresh_data.user_oid.clone(),
                    session_oid: refresh_data.session_oid,
                    protected_session_id,
                    auth_time: refresh_data.auth_time,
                    acr: session_acr,
                    amr: session_amr,
                    acr_values: refresh_data.acr_values.clone(),
                    rotated_from: Some(refresh_record.oid.to_string()),
                    authorization_code_oid,
                    device_authorization_oid,
                    client_authentication_mode: Some(issued_mode),
                }),
                expires_at: issued_at + Duration::days(lifetimes.refresh_token_lifetime_days),
            },
        ];
        let rotation = self
            .client_authorization_repo
            .rotate_refresh_token(
                refresh_record.oid,
                authenticated_client_oid,
                issued,
                issued_at,
            )
            .await
            .map_err(token::error::StoreRefreshFailed::map_source())?;
        if let RefreshRotation::Rejected(spent) = rotation {
            return Err(self.spent_refresh_token(
                spent,
                refresh_record.oid,
                authenticated_client_oid,
            ));
        }

        self.events.emit(
            BusinessEvent::business("token.refresh.result")
                .outcome("success")
                .attribute(
                    "refresh_token_oid",
                    EventValue::Text(refresh_record.oid.to_string()),
                )
                .attribute(
                    "rotated_refresh_token_oid",
                    EventValue::Text(rotated_refresh_oid.to_string()),
                )
                .attribute(
                    "access_token_oid",
                    EventValue::Text(access_token_oid.to_string()),
                )
                .attribute(
                    "client_oid",
                    EventValue::Text(authenticated_client_oid.to_string()),
                )
                .attribute(
                    "user_oid",
                    EventValue::Pseudonymized {
                        purpose: "user_oid",
                        value: refresh_data.user_oid.clone(),
                    },
                )
                .attribute(
                    "session_oid",
                    EventValue::Pseudonymized {
                        purpose: "session_oid",
                        value: refresh_data
                            .session_oid
                            .map(|oid| oid.0.to_string())
                            .unwrap_or_default(),
                    },
                ),
        );
        self.events.emit(
            BusinessEvent::business("refresh_token.rotated")
                .outcome("success")
                .attribute(
                    "refresh_token_oid",
                    EventValue::Text(refresh_record.oid.to_string()),
                )
                .attribute(
                    "rotated_refresh_token_oid",
                    EventValue::Text(rotated_refresh_oid.to_string()),
                )
                .attribute(
                    "client_oid",
                    EventValue::Text(authenticated_client_oid.to_string()),
                ),
        );
        Ok(TokenResponse {
            access_token,
            id_token,
            refresh_token: Some(refresh_token),
            token_type: TokenType::Bearer,
            expires_in: i32::try_from(self.token_lifetimes().access_token_lifetime_seconds.max(1))
                .unwrap_or(3_600),
            scope,
        })
    }

    /// The protocol error for a refresh token that is no longer active,
    /// reporting it when presenting it was a replay.
    fn spent_refresh_token(
        &self,
        spent: SpentRefreshToken,
        refresh_oid: Uuid,
        client_oid: Uuid,
    ) -> AppError {
        if spent == SpentRefreshToken::Replayed {
            self.events.emit(
                BusinessEvent::audit("refresh_token.reuse_detected")
                    .outcome("detected")
                    .attribute(
                        "refresh_token_oid",
                        EventValue::Text(refresh_oid.to_string()),
                    )
                    .attribute("client_oid", EventValue::Text(client_oid.to_string())),
            );
        }
        token::error::RefreshTokenInvalid.into_error()
    }

    pub(super) async fn store_refresh_token(
        &self,
        client_oid: Uuid,
        data: RefreshTokenData,
        event: &mut BusinessEvent,
    ) -> Result<(Uuid, String), AppError> {
        // Never persist a refresh token for a management scope.
        if ScopeSet::parse(&data.scope).is_ok_and(|scope| scope.has_management_scopes()) {
            return Err(token::error::RefreshScopeNotAllowed.into_error());
        }
        let record = self
            .client_authorization_repo
            .create(
                client_oid,
                ClientAuthorizationData::RefreshToken(data),
                Utc::now() + Duration::days(self.token_lifetimes().refresh_token_lifetime_days),
            )
            .await
            .map_err(token::error::StoreRefreshFailed::map_source())?;

        // Keep the persisted record identifiable even if protecting its token fails.
        event.attributes.push((
            "refresh_token_oid",
            EventValue::Text(record.oid.to_string()),
        ));
        let token = self
            .data_protector
            .protect("refresh-token", record.oid.as_bytes())
            .await
            .map_err(token::error::SignRefreshTokenFailed::map_source())?;
        Ok((record.oid, token))
    }
}

/// Applies the optional `scope` narrowing of a refresh request (RFC 6749 §6).
///
/// The request may drop scopes, but never add one — not even `openid`, which
/// would otherwise turn a plain OAuth grant into an OIDC one after the fact.
fn refresh_scope(granted: &ScopeSet, requested: Option<&str>) -> Result<ScopeSet, AppError> {
    let Some(requested) = requested.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(granted.clone());
    };
    let requested =
        ScopeSet::parse(requested).map_err(token::error::RefreshScopeNotAllowed::map_source())?;
    if !granted.covers(&requested) {
        return Err(token::error::RefreshScopeNotAllowed.into_error());
    }
    Ok(requested)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_scope_allows_hierarchical_narrowing_but_rejects_expansion() {
        let granted = ScopeSet::parse("user.* offline_access").unwrap();
        assert_eq!(
            refresh_scope(&granted, Some("user.read"))
                .unwrap()
                .to_scope_string(),
            "user.read"
        );
        assert!(refresh_scope(&granted, Some("openid user.read")).is_err());
        assert!(refresh_scope(&granted, Some("session.read")).is_err());
    }
}
