use identity_domain::{
    authentication::{AuthenticationContextClass, reported_acr},
    client::OAuthProtocolVersion,
    oauth_grant::CodeChallengeMethod,
    oauth_grant::{AccessTokenPrincipal, AuthorizationCodeData},
    protocol::{API_RESOURCE, ScopeSet},
};
use jiff::{SignedDuration, Timestamp};
use tracing::{Span, debug, field::display};

use super::{
    exchange::issuance_result,
    grant::{GrantClient, GrantIdToken, PresentedClient},
};
use crate::{
    domain::authentication::SessionStatus,
    error::codes::token,
    observability::{BusinessEvent, EventValue},
    openid_connect::{management, signing::AccessTokenJwtInput},
};

use super::*;
use crate::openid_connect::rbac::scope_denial;

impl TokenService {
    #[tracing::instrument(
        skip_all,
        fields(
            authorization_code_id = tracing::field::Empty,
            client_oid = tracing::field::Empty
        )
    )]
    pub async fn exchange_authorization_code(
        &self,
        params: AuthorizationCodeGrantParams,
    ) -> Result<TokenResponse, AppError> {
        let mut event = BusinessEvent::business("token.issuance.result");
        let result = self
            .exchange_authorization_code_inner(params, &mut event)
            .await;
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

    async fn exchange_authorization_code_inner(
        &self,
        params: AuthorizationCodeGrantParams,
        event: &mut BusinessEvent,
    ) -> Result<TokenResponse, AppError> {
        let GrantClient {
            client_id,
            oid: authenticated_client_oid,
            client: authenticated_client,
            mode: client_authentication_mode,
        } = self
            .authenticate_grant_client(
                PresentedClient {
                    client_id: params.client_id,
                    secret: params.client_secret.as_deref(),
                    secret_basic: params.client_secret_basic,
                    assertion_type: params.client_assertion_type,
                    assertion: params.client_assertion.as_deref(),
                },
                event,
            )
            .await?;

        let oauth_version = self.provider_service.oauth_version(&authenticated_client);

        if !authenticated_client.allows_grant(GrantType::AuthorizationCode) {
            return Err(token::error::ClientGrantNotAllowed.into_error());
        }

        let code_oid = self
            .presented_artifact_oid("authorization-code", &params.code)
            .await?
            .ok_or_else(|| token::error::AuthCodeNotFound.into_error())?;
        event.attributes.push((
            "authorization_code_id",
            EventValue::Text(code_oid.as_uuid().to_string()),
        ));
        Span::current().record("authorization_code_id", display(code_oid.as_uuid()));
        Span::current().record("client_oid", display(authenticated_client_oid));

        let record = self
            .grant_artifact_repo
            .find_by_oid(code_oid)
            .await
            .map_err(token::error::CodeLookupFailed::map_source())?
            .ok_or_else(|| token::error::AuthCodeNotFound.into_error())?;

        if record.type_ != ClientAuthorizationType::AuthorizationCode {
            return Err(token::error::AuthCodeNotFound.into_error());
        }

        if record.client_oid.as_uuid() != authenticated_client_oid {
            return Err(token::error::CodeClientMismatch.into_error());
        }

        let now = Timestamp::now();
        debug!(
            revoked_at = ?record.revoked_at,
            expires_at = %record.expires_at,
            "authorization code state loaded"
        );
        if record.revoked_at.is_some() {
            self.grant_artifact_repo
                .revoke_access_tokens_for_authorization_code(record.oid)
                .await
                .map_err(token::error::RevokeCodeFailed::map_source())?;
            return Err(token::error::AuthCodeRevoked.into_error());
        }

        if record.expires_at <= now {
            return Err(token::error::AuthCodeExpired.into_error());
        }

        let data = match record.data {
            ClientAuthorizationData::AuthorizationCode(data) => data,
            _ => return Err(token::error::DeserializeCodeFailed.into_error()),
        };
        let code_scope = ScopeSet::parse_for_resources(&data.scope, &data.resources)
            .map_err(token::error::DeserializeCodeFailed::map_source())?;
        let management = code_scope.has_management_scopes();
        let business = !management
            && self
                .provider_service
                .has_rbac_resource(&data.resources)
                .await?;
        validate_code_policy(
            &data,
            &code_scope,
            &authenticated_client,
            management,
            business,
        )?;
        let (session_acr, session_amr) = self.code_session_authentication(&data, now).await?;
        if management
            && !session_acr
                .is_some_and(|acr| acr.satisfies(AuthenticationContextClass::MultiFactor))
        {
            return Err(token::error::AuthCodeInvalid.into_error());
        }
        // Report the most preferred requested class the live session meets.
        let session_acr = reported_acr(session_acr, &data.acr_values);
        let protected_session_id =
            identity_domain::protocol::identifier::session_id(data.session_oid);

        validate_code_redirect_uri(
            params.redirect_uri.as_deref(),
            &data,
            &code_scope,
            &authenticated_client,
            oauth_version,
        )?;

        let verifier = params.code_verifier.as_deref();

        if params.client_secret.is_none()
            && params.client_assertion.is_none()
            && (data.code_challenge.as_deref().is_none_or(str::is_empty)
                || data.code_challenge_method != Some(CodeChallengeMethod::S256))
        {
            return Err(token::error::PkceMethodUnsupported::new(
                "S256 required for public client",
            )
            .into_error());
        }

        verify_pkce(
            data.code_challenge.as_deref(),
            data.code_challenge_method,
            verifier,
            oauth_version,
        )?;

        // The code's scope is the ceiling; the token carries the part of it the
        // client and user may use now.
        let code_resources = if data.resources.is_empty() {
            &params.resources
        } else {
            &data.resources
        };
        let usable_scope = self
            .current_user_scope(
                &authenticated_client,
                &data.user_oid.as_uuid().to_string(),
                code_resources,
                &code_scope,
            )
            .await
            .map_err(scope_denial(token::error::AuthCodeInvalid::map_source()))?;
        if !code_scope.names().is_empty() && usable_scope.names().is_empty() {
            return Err(token::error::AuthCodeInvalid.into_error());
        }
        let selection = self
            .provider_service
            .select_resources(
                &params.resources,
                &data.resources,
                &usable_scope.to_scope_string(),
            )
            .await?;
        let selected_scope_set =
            ScopeSet::parse_for_resources(&selection.scope, &selection.resources)
                .map_err(token::error::AuthCodeInvalid::map_source())?;
        self.provider_service
            .validate_client_resource_ceiling(
                &authenticated_client,
                &selection.resources,
                &selected_scope_set,
                identity_domain::oauth_grant::AccessTokenPrincipal::User,
            )
            .await
            .map_err(scope_denial(token::error::AuthCodeInvalid::map_source()))?;
        if management
            && (!management::is_single_graphql_resource(&selection.resources)
                || selected_scope_set.management_scopes() != usable_scope.management_scopes())
        {
            return Err(token::error::AuthCodeInvalid.into_error());
        }
        if business && selection.resources != data.resources {
            return Err(token::error::AuthCodeInvalid.into_error());
        }
        let refresh_resources = if data.resources.is_empty() {
            &selection.resources
        } else {
            &data.resources
        };
        let configured_signing_key = self
            .prepare_id_token_key(&authenticated_client, &usable_scope, data.auth_time)
            .await?;

        let user_oid = data.user_oid.as_uuid();
        let user = self
            .grant_user(user_oid, now, || {
                token::error::AuthCodeUserNotFound.into_error()
            })
            .await?;

        let claimed = self
            .grant_artifact_repo
            .revoke_if_active(record.oid, ClientAuthorizationType::AuthorizationCode, now)
            .await
            .map_err(token::error::RevokeCodeFailed::map_source())?;
        if !claimed {
            self.grant_artifact_repo
                .revoke_access_tokens_for_authorization_code(record.oid)
                .await
                .map_err(token::error::RevokeCodeFailed::map_source())?;
            return Err(token::error::AuthCodeClaimFailed.into_error());
        }
        self.events.emit(
            BusinessEvent::business("authorization_code.consumed")
                .outcome("success")
                .attribute(
                    "authorization_code_id",
                    EventValue::Text(record.oid.as_uuid().to_string()),
                )
                .attribute(
                    "client_oid",
                    EventValue::Text(record.client_oid.as_uuid().to_string()),
                ),
        );
        debug!("authorization code consumed; issuing tokens");

        let issuer = self.provider_service.issuer()?;
        let (signing_key_id, signing_key_pem, signing_alg) = self
            .load_access_token_signing_key(&authenticated_client)
            .await?;
        let audience = client_id.clone();
        let access_token_audience =
            if usable_scope.has_api_scopes() || usable_scope.has_management_scopes() {
                API_RESOURCE
            } else {
                audience.as_str()
            };
        let client_id_str = identity_domain::protocol::identifier::client_id(record.client_oid);
        let lifetimes = self.token_lifetimes();
        let access_token_record = self
            .grant_artifact_repo
            .create(
                record.client_oid,
                ClientAuthorizationData::AccessToken(AccessTokenData {
                    scope: selection.scope.clone(),
                    resources: selection.resources.clone(),
                    user_oid: Some(data.user_oid),
                    principal: AccessTokenPrincipal::User,
                    session_oid: Some(data.session_oid),
                    protected_session_id: Some(protected_session_id.clone()),
                    authorization_code_oid: Some(record.oid),
                    refresh_token_oid: None,
                    device_authorization_oid: None,
                    client_authentication_mode: Some(client_authentication_mode),
                    claims: data.claims.clone(),
                    auth_time: data.auth_time,
                    acr: session_acr,
                    amr: session_amr.clone(),
                }),
                Timestamp::now()
                    + SignedDuration::from_secs(lifetimes.access_token_lifetime_seconds),
            )
            .await
            .map_err(token::error::SignAccessTokenFailed::map_source())?;
        event.attributes.push((
            "access_token_oid",
            EventValue::Text(access_token_record.oid.as_uuid().to_string()),
        ));
        let subject = identity_domain::protocol::identifier::user_subject(user_oid);
        let access_token = self
            .issue_access_token(AccessTokenJwtInput {
                resources: &selection.resources,
                token_oid: AccessTokenOid::from_uuid(access_token_record.oid.as_uuid()),
                key_id: &signing_key_id,
                private_key_pem: &signing_key_pem,
                alg: signing_alg,
                issuer: &issuer,
                audience: access_token_audience,
                client_id: &client_id_str,
                subject: &subject,
                principal: AccessTokenPrincipal::User,
                client: &authenticated_client,
                user: Some(&user),
                protected_session_id: Some(&protected_session_id),
                scope: &selection.scope,
                auth_time: data.auth_time,
                acr: session_acr,
                amr: &session_amr,
            })
            .await?;
        let id_token = self
            .issue_id_token(GrantIdToken {
                signing_key: &configured_signing_key,
                issuer: &issuer,
                audience: &audience,
                client: &authenticated_client,
                user: &user,
                usable_scope: &usable_scope,
                nonce: data.nonce.as_deref(),
                auth_time: data.auth_time,
                acr: session_acr,
                amr: &session_amr,
                access_token: &access_token,
                protected_session_id: Some(&protected_session_id),
            })
            .await?;
        let refresh_scope_string = code_scope.to_scope_string();
        let refresh_token = if !management
            && authenticated_client.allows_grant(GrantType::RefreshToken)
            && usable_scope.contains_offline_access()
        {
            Some(
                self.store_refresh_token(
                    record.client_oid.as_uuid(),
                    RefreshTokenData {
                        device_authorization_oid: None,
                        scope: refresh_scope_string,
                        resources: refresh_resources.to_vec(),
                        user_oid: data.user_oid,
                        session_oid: Some(data.session_oid),
                        protected_session_id: Some(protected_session_id),
                        auth_time: data.auth_time,
                        acr: session_acr,
                        amr: session_amr,
                        acr_values: data.acr_values.clone(),
                        rotated_from: None,
                        authorization_code_oid: Some(record.oid),
                        client_authentication_mode: Some(client_authentication_mode),
                    },
                    event,
                )
                .await?,
            )
        } else {
            None
        };

        let mut issuance_event = BusinessEvent::business("token.issuance.result")
            .outcome("success")
            .attribute(
                "access_token_oid",
                EventValue::Text(access_token_record.oid.as_uuid().to_string()),
            )
            .attribute(
                "authorization_code_id",
                EventValue::Text(record.oid.as_uuid().to_string()),
            )
            .attribute(
                "client_oid",
                EventValue::Text(record.client_oid.as_uuid().to_string()),
            )
            .attribute(
                "user_oid",
                EventValue::Pseudonymized {
                    purpose: "user_oid",
                    value: data.user_oid.as_uuid().to_string(),
                },
            )
            .attribute(
                "session_oid",
                EventValue::Pseudonymized {
                    purpose: "session_oid",
                    value: data.session_oid.as_uuid().to_string(),
                },
            );
        if let Some((oid, _)) = &refresh_token {
            issuance_event =
                issuance_event.attribute("refresh_token_oid", EventValue::Text(oid.to_string()));
        }
        self.events.emit(issuance_event);
        Ok(TokenResponse {
            access_token,
            id_token,
            refresh_token: refresh_token.map(|(_, token)| token),
            token_type: TokenType::Bearer,
            expires_in: i32::try_from(lifetimes.access_token_lifetime_seconds.max(1))
                .unwrap_or(3_600),
            scope: selection.scope,
        })
    }

    /// How the live session behind a code is authenticated now.
    async fn code_session_authentication(
        &self,
        data: &AuthorizationCodeData,
        now: Timestamp,
    ) -> Result<(Option<AuthenticationContextClass>, Vec<String>), AppError> {
        let session = self
            .session_repo
            .find_by_oid(data.session_oid)
            .await
            .map_err(token::error::AuthCodeSessionLookupFailed::map_source())?
            .ok_or_else(|| token::error::AuthCodeSessionNotFound.into_error())?;
        if session.revoked_at.is_some() {
            return Err(token::error::AuthCodeSessionRevoked.into_error());
        }
        if session
            .expires_at
            .is_some_and(|expires_at| expires_at <= now)
        {
            return Err(token::error::AuthCodeSessionExpired.into_error());
        }
        if session.status != SessionStatus::ACTIVE {
            return Err(token::error::AuthCodeSessionInactive.into_error());
        }
        if session.user_oid != data.user_oid {
            return Err(token::error::AuthCodeSessionUserMismatch.into_error());
        }
        Ok((session.effective_acr(now), session.amr))
    }
}

/// What a code for management or business scopes must satisfy beyond an
/// ordinary one.
fn validate_code_policy(
    data: &AuthorizationCodeData,
    code_scope: &ScopeSet,
    client: &OpenIdConnectClient,
    management: bool,
    business: bool,
) -> Result<(), AppError> {
    if management {
        // A management code requires S256 PKCE, the single GraphQL
        // resource and no refresh grant. Anything else fails closed.
        if code_scope.contains_offline_access()
            || !management::is_single_graphql_resource(&data.resources)
        {
            return Err(token::error::AuthCodeInvalid.into_error());
        }
        if data.code_challenge.as_deref().is_none_or(str::is_empty)
            || data.code_challenge_method != Some(CodeChallengeMethod::S256)
        {
            return Err(
                token::error::PkceMethodUnsupported::new("S256 required for management")
                    .into_error(),
            );
        }
    }
    if business {
        if data.resources.len() != 1 {
            return Err(token::error::AuthCodeInvalid.into_error());
        }
        if data.code_challenge.as_deref().is_none_or(str::is_empty)
            || data.code_challenge_method != Some(CodeChallengeMethod::S256)
        {
            return Err(token::error::PkceMethodUnsupported::new("S256").into_error());
        }
        if code_scope.contains_offline_access() && !client.allows_grant(GrantType::RefreshToken) {
            return Err(token::error::AuthCodeInvalid.into_error());
        }
    }
    Ok(())
}

/// Match the redirect URI of the exchange with the one the code was issued
/// for; when it may be omitted depends on the OAuth version.
fn validate_code_redirect_uri(
    redirect_uri: Option<&str>,
    data: &AuthorizationCodeData,
    code_scope: &ScopeSet,
    client: &OpenIdConnectClient,
    oauth_version: OAuthProtocolVersion,
) -> Result<(), AppError> {
    match redirect_uri {
        Some(redirect_uri) if redirect_uri != data.redirect_uri => {
            return Err(token::error::RedirectUriMismatch.into_error());
        }
        None => {
            let oidc_with_multiple_redirects = code_scope.contains_openid()
                && client
                    .platforms()
                    .iter()
                    .map(|platform| platform.redirect_uris.len())
                    .sum::<usize>()
                    > 1;
            let may_omit = match oauth_version {
                OAuthProtocolVersion::V2_0 => {
                    !data.redirect_uri_was_supplied
                        || (code_scope.contains_openid()
                            && client
                                .single_redirect_uri()
                                .is_some_and(|uri| uri == data.redirect_uri))
                }
                OAuthProtocolVersion::V2_1 => {
                    data.code_challenge.is_some() && !oidc_with_multiple_redirects
                }
            };
            if !may_omit {
                return Err(token::error::RedirectUriMismatch.into_error());
            }
        }
        Some(_) => {}
    }
    Ok(())
}
