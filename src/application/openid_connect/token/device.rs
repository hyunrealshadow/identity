//! Device code redemption (RFC 8628 §3.4, §3.5).
//!
//! The redemption prepares everything that can fail — loading the signing key,
//! signing the tokens, encrypting the ID token — before it touches the
//! database. The repository then re-validates the request state under a row
//! lock and commits the consumption together with every token record in one
//! transaction, so an internal failure leaves the device code redeemable and a
//! second poll of an already redeemed code cannot produce a second token set
//! (ADR 0005).

use identity_domain::{
    oauth_grant::{AccessTokenPrincipal, ClientAuthenticationMode, ClientAuthorization},
    protocol::API_RESOURCE,
};
use jiff::{SignedDuration, Timestamp};
use tracing::{Span, field::display};

use super::{
    exchange::issuance_result,
    grant::{GrantIdToken, PresentedClient},
};
use crate::{
    domain::{
        client::GrantType,
        oauth_grant::{
            ClientAuthorizationData, DeviceAuthorizationApproval, DeviceConsumeOutcome,
            RefreshTokenData,
        },
    },
    error::codes::token,
    observability::{BusinessEvent, EventValue},
    openid_connect::resource::ResourceSelection,
    openid_connect::signing::AccessTokenJwtInput,
};

use super::*;
use crate::openid_connect::rbac::scope_denial;

impl TokenService {
    #[tracing::instrument(
        skip_all,
        name = "token.device_code",
        fields(client_oid = tracing::field::Empty)
    )]
    pub async fn exchange_device_code(
        &self,
        params: DeviceCodeGrantParams,
    ) -> Result<TokenResponse, AppError> {
        let mut event = BusinessEvent::business("token.device_code.result");
        let result = self.exchange_device_code_inner(params, &mut event).await;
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

    async fn exchange_device_code_inner(
        &self,
        params: DeviceCodeGrantParams,
        event: &mut BusinessEvent,
    ) -> Result<TokenResponse, AppError> {
        let grant_client = self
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
        let authenticated_client_oid = grant_client.oid;
        let client = &grant_client.client;
        let client_id = grant_client.client_id.as_str();

        // Re-check the grant at redemption: a client whose registration
        // changed after the user approved must not receive tokens.
        if !client.allows_grant(GrantType::DeviceCode) {
            return Err(token::error::ClientGrantNotAllowed.into_error());
        }

        Span::current().record("client_oid", display(authenticated_client_oid));

        let digest = device_code_digest(&params.device_code);
        let record = self
            .grant_artifact_repo
            .find_device_request_by_device_code_digest(&digest)
            .await
            .map_err(token::error::DeviceRequestLookupFailed::map_source())?
            .ok_or_else(|| token::error::DeviceCodeNotFound.into_error())?;

        if record.client_oid.as_uuid() != authenticated_client_oid {
            return Err(token::error::DeviceCodeClientMismatch.into_error());
        }
        event.attributes.push((
            "request_oid",
            EventValue::Text(record.oid.as_uuid().to_string()),
        ));

        let data = match &record.data {
            ClientAuthorizationData::DeviceAuthorizationRequest(data) => data.clone(),
            _ => return Err(token::error::DeviceCodeNotFound.into_error()),
        };
        let issued_mode = grant_client.issued_mode(data.client_authentication_mode);
        if issued_mode != grant_client.mode {
            return Err(token::error::DeviceCodeClientMismatch.into_error());
        }
        let now = Timestamp::now();
        if record.expires_at <= now {
            return Err(token::error::DeviceCodeExpired.into_error());
        }

        let approval = match data.status {
            DeviceRequestStatus::Denied => {
                return Err(token::error::DeviceCodeDenied.into_error());
            }
            DeviceRequestStatus::Consumed => {
                return Err(token::error::DeviceCodeNotFound.into_error());
            }
            DeviceRequestStatus::Pending => {
                return Err(match self.poll_schedule(&record, now).await? {
                    PollDecision::Pending => token::error::DeviceCodePending.into_error(),
                    PollDecision::SlowDown => token::error::DeviceCodeSlowDown.into_error(),
                    PollDecision::Terminal(error) => error,
                });
            }
            DeviceRequestStatus::Approved => data
                .approval
                .clone()
                .ok_or_else(|| token::error::DeviceRequestStateInvalid.into_error())?,
        };

        let device_authorization_oid = approval.device_authorization_oid;
        event.attributes.push((
            "device_authorization_oid",
            EventValue::Text(device_authorization_oid.as_uuid().to_string()),
        ));
        let relation = self
            .grant_artifact_repo
            .find_device_authorization_by_oid(device_authorization_oid)
            .await
            .map_err(token::error::DeviceRelationLookupFailed::map_source())?
            .ok_or_else(|| token::error::DeviceCodeRevoked.into_error())?;
        if relation.revoked_at.is_some() || relation.expires_at <= now {
            return Err(token::error::DeviceCodeRevoked.into_error());
        }

        let scope = ScopeSet::parse_for_resources(&approval.approved_scope, &data.resources)
            .map_err(token::error::DeviceRequestStateInvalid::map_source())?;
        if scope.has_management_scopes() {
            return Err(token::error::ClientGrantNotAllowed.into_error());
        }
        if self
            .provider_service
            .has_rbac_resource(&data.resources)
            .await?
        {
            // Business RBAC is not enabled for device authorization in this
            // release. Reject instead of issuing a permissive legacy token.
            return Err(token::error::ClientGrantNotAllowed.into_error());
        }
        let device_resources = if data.resources.is_empty() {
            &params.resources
        } else {
            &data.resources
        };
        let usable_scope = self
            .current_user_scope(
                client,
                &approval.user_oid.as_uuid().to_string(),
                device_resources,
                &scope,
            )
            .await
            .map_err(scope_denial(token::error::DeviceCodeRevoked::map_source()))?;
        if !scope.names().is_empty() && usable_scope.names().is_empty() {
            return Err(token::error::DeviceCodeRevoked.into_error());
        }
        let selection = self
            .provider_service
            .select_resources(
                &params.resources,
                &data.resources,
                &usable_scope.to_scope_string(),
            )
            .await?;
        let refresh_resources = if data.resources.is_empty() {
            &selection.resources
        } else {
            &data.resources
        };
        let user = self
            .user_repo
            .find_by_oid(approval.user_oid)
            .await
            .map_err(token::error::UserLookupFailed::map_source())?
            .ok_or_else(|| token::error::DeviceCodeUserNotFound.into_error())?;
        if !user.enabled || user.is_effectively_locked(now) {
            return Err(token::error::DeviceCodeUserNotFound.into_error());
        }

        self.issue_device_tokens(
            client,
            client_id,
            &approval,
            &scope,
            &usable_scope,
            &selection,
            refresh_resources,
            &user,
            record.oid,
            device_authorization_oid,
            now,
            issued_mode,
        )
        .await
    }

    /// Applies the persisted polling schedule to a still pending request.
    async fn poll_schedule(
        &self,
        record: &ClientAuthorization,
        now: Timestamp,
    ) -> Result<PollDecision, AppError> {
        match self
            .grant_artifact_repo
            .record_device_poll(record.oid, now)
            .await
            .map_err(token::error::DeviceRequestLookupFailed::map_source())?
        {
            DevicePollOutcome::Accepted => Ok(PollDecision::Pending),
            DevicePollOutcome::TooFrequent => Ok(PollDecision::SlowDown),
            DevicePollOutcome::NotPollable => {
                // The request left the pending state between the read and the
                // poll: report the terminal state instead of pending.
                let current = self
                    .grant_artifact_repo
                    .find_device_request_by_oid(record.oid)
                    .await
                    .map_err(token::error::DeviceRequestLookupFailed::map_source())?;
                let Some(current) = current else {
                    return Ok(PollDecision::Terminal(
                        token::error::DeviceCodeNotFound.into_error(),
                    ));
                };
                if current.expires_at <= now {
                    return Ok(PollDecision::Terminal(
                        token::error::DeviceCodeExpired.into_error(),
                    ));
                }
                match &current.data {
                    ClientAuthorizationData::DeviceAuthorizationRequest(data) => {
                        match data.status {
                            DeviceRequestStatus::Denied => Ok(PollDecision::Terminal(
                                token::error::DeviceCodeDenied.into_error(),
                            )),
                            DeviceRequestStatus::Consumed => Ok(PollDecision::Terminal(
                                token::error::DeviceCodeNotFound.into_error(),
                            )),
                            DeviceRequestStatus::Approved | DeviceRequestStatus::Pending => {
                                Ok(PollDecision::Pending)
                            }
                        }
                    }
                    _ => Ok(PollDecision::Terminal(
                        token::error::DeviceCodeNotFound.into_error(),
                    )),
                }
            }
        }
    }

    /// Prepares and signs every token, then commits consumption and issuance
    /// together. Prepared records never leave the transaction on failure.
    #[allow(clippy::too_many_arguments)]
    async fn issue_device_tokens(
        &self,
        client: &OpenIdConnectClient,
        client_id: &str,
        approval: &DeviceAuthorizationApproval,
        grant_scope: &ScopeSet,
        usable_scope: &ScopeSet,
        selection: &ResourceSelection,
        refresh_resources: &[String],
        user: &User,
        request_oid: ClientAuthorizationOid,
        device_authorization_oid: ClientAuthorizationOid,
        now: Timestamp,
        client_authentication_mode: ClientAuthenticationMode,
    ) -> Result<TokenResponse, AppError> {
        let issuer = self.provider_service.issuer()?;
        let scope_string = selection.scope.clone();
        let configured_signing_key = self
            .load_configured_signing_key(client.metadata().id_token_signed_response_algs.as_deref())
            .await?;
        let (signing_key_id, signing_key_pem, signing_alg) =
            self.load_access_token_signing_key(client).await?;
        let access_token_audience = if usable_scope.has_api_scopes() {
            API_RESOURCE
        } else {
            client_id
        };

        let access_token_oid = Uuid::new_v4();
        let subject = identity_domain::protocol::identifier::user_subject(user.oid);
        let access_token = self
            .issue_access_token(AccessTokenJwtInput {
                resources: &selection.resources,
                token_oid: AccessTokenOid::from_uuid(access_token_oid),
                key_id: &signing_key_id,
                private_key_pem: &signing_key_pem,
                alg: signing_alg,
                issuer: &issuer,
                audience: access_token_audience,
                client_id,
                subject: &subject,
                principal: AccessTokenPrincipal::User,
                client,
                user: Some(user),
                // Device tokens have no browser session and therefore no sid.
                protected_session_id: None,
                scope: &scope_string,
                auth_time: approval.auth_time,
                acr: approval.acr,
                amr: &approval.amr,
            })
            .await?;

        let id_token = self
            .issue_id_token(GrantIdToken {
                signing_key: &configured_signing_key,
                issuer: &issuer,
                audience: client_id,
                client,
                user,
                usable_scope,
                nonce: None,
                auth_time: approval.auth_time,
                acr: approval.acr,
                amr: &approval.amr,
                access_token: &access_token,
                protected_session_id: None,
            })
            .await?;

        // Device issued refresh tokens follow the long lived access semantics of
        // this deployment and therefore require the refresh_token grant, which
        // is a local policy on top of RFC 8628.
        let refresh_token_oid = Uuid::new_v4();
        let refresh_token = if usable_scope.contains_offline_access()
            && client.allows_grant(GrantType::RefreshToken)
        {
            Some(
                self.data_protector
                    .protect("refresh-token", refresh_token_oid.as_bytes())
                    .await
                    .map_err(token::error::SignRefreshTokenFailed::map_source())?,
            )
        } else {
            None
        };

        let mut records = vec![PreparedAuthorizationRecord {
            oid: ClientAuthorizationOid::from_uuid(access_token_oid),
            data: ClientAuthorizationData::AccessToken(AccessTokenData {
                scope: scope_string.clone(),
                resources: selection.resources.clone(),
                user_oid: Some(approval.user_oid),
                principal: AccessTokenPrincipal::User,
                session_oid: None,
                protected_session_id: None,
                authorization_code_oid: None,
                refresh_token_oid: None,
                device_authorization_oid: Some(device_authorization_oid),
                client_authentication_mode: Some(client_authentication_mode),
                claims: None,
                auth_time: approval.auth_time,
                acr: approval.acr,
                amr: approval.amr.clone(),
            }),
            expires_at: now
                + SignedDuration::from_secs(self.token_lifetimes().access_token_lifetime_seconds),
        }];
        if refresh_token.is_some() {
            records.push(PreparedAuthorizationRecord {
                oid: ClientAuthorizationOid::from_uuid(refresh_token_oid),
                data: ClientAuthorizationData::RefreshToken(RefreshTokenData {
                    scope: grant_scope.to_scope_string(),
                    resources: refresh_resources.to_vec(),
                    user_oid: approval.user_oid,
                    session_oid: None,
                    protected_session_id: None,
                    auth_time: approval.auth_time,
                    acr: approval.acr,
                    acr_values: Vec::new(),
                    amr: approval.amr.clone(),
                    rotated_from: None,
                    authorization_code_oid: None,
                    device_authorization_oid: Some(device_authorization_oid),
                    client_authentication_mode: Some(client_authentication_mode),
                }),
                expires_at: now
                    + SignedDuration::from_hours(
                        24 * (self.token_lifetimes().refresh_token_lifetime_days),
                    ),
            });
        }

        let outcome = self
            .grant_artifact_repo
            .consume_device_request_with_tokens(request_oid, records, Timestamp::now())
            .await
            .map_err(token::error::DeviceRedemptionFailed::map_source())?;
        match outcome {
            DeviceConsumeOutcome::Consumed => {}
            DeviceConsumeOutcome::NotRedeemable => {
                return Err(token::error::DeviceCodeNotFound.into_error());
            }
            DeviceConsumeOutcome::AuthorizationRevoked => {
                return Err(token::error::DeviceCodeRevoked.into_error());
            }
        }

        let mut event = BusinessEvent::business("token.device_code.issued")
            .outcome("success")
            .attribute("client_oid", EventValue::Text(client_id.to_owned()))
            .attribute(
                "request_oid",
                EventValue::Text(request_oid.as_uuid().to_string()),
            )
            .attribute(
                "access_token_oid",
                EventValue::Text(access_token_oid.to_string()),
            )
            .attribute(
                "device_authorization_oid",
                EventValue::Text(device_authorization_oid.as_uuid().to_string()),
            )
            .attribute(
                "user_oid",
                EventValue::Pseudonymized {
                    purpose: "user_oid",
                    value: approval.user_oid.as_uuid().to_string(),
                },
            );
        if refresh_token.is_some() {
            event = event.attribute(
                "refresh_token_oid",
                EventValue::Text(refresh_token_oid.to_string()),
            );
        }
        self.events.emit(event);

        Ok(TokenResponse {
            access_token,
            id_token,
            refresh_token,
            token_type: TokenType::Bearer,
            expires_in: i32::try_from(self.token_lifetimes().access_token_lifetime_seconds.max(1))
                .unwrap_or(3_600),
            scope: scope_string,
        })
    }
}

/// Result of matching a pending request against its polling schedule.
enum PollDecision {
    Pending,
    SlowDown,
    Terminal(AppError),
}
