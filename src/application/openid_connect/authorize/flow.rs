use super::{
    AuthorizeService, code_flow::AuthorizationCodeContext, implicit_flow::AuthenticationContext,
    management::ApprovalAuthentication,
};
use crate::{
    error::{AppError, codes::authorize},
    observability::{BusinessEvent, EventValue, error_outcome},
};
use identity_domain::{
    authentication::{AuthenticationContextClass, SessionOid, SessionStatus, reported_acr},
    oauth_grant::ClientAuthorizationOid,
    openid_connect::AuthorizationRequestData,
    user::UserOid,
};
use jiff::Timestamp;
use url::Url;
use uuid::Uuid;

#[derive(Debug)]
pub struct AuthorizationApproval {
    pub session_oid: SessionOid,
    pub user_oid: Uuid,
    pub op_browser_state: Option<String>,
    pub auth_time: Option<i64>,
    /// The session was established before this request and the user did not
    /// authenticate during its interaction, so no sign-in was audited.
    pub existing_session: bool,
}

impl AuthorizeService {
    pub(super) fn interaction_conflict() -> AppError {
        authorize::error::AuthzInteractionConflict.into_error()
    }

    pub async fn mark_authorization_request_completed(
        &self,
        authorization_request_id: ClientAuthorizationOid,
    ) -> Result<(), AppError> {
        let updated = self
            .grant_artifact_repo
            .mark_authorization_request_completed(authorization_request_id, Timestamp::now())
            .await
            .map_err(authorize::error::StoreRequestFailed::map_source())?;

        if !updated {
            return Err(Self::interaction_conflict());
        }

        Ok(())
    }

    #[tracing::instrument(skip_all, name = "authorization.approve")]
    pub async fn approve_authorization_request(
        &self,
        authorization_request_id: ClientAuthorizationOid,
        approval: AuthorizationApproval,
    ) -> Result<Url, AppError> {
        let user_oid = approval.user_oid;
        let session_oid = approval.session_oid;
        let result = self
            .approve_authorization_request_inner(authorization_request_id, approval)
            .await;
        match &result {
            Ok(_) => self.events.emit(
                BusinessEvent::business("authorization.flow.result")
                    .outcome("granted")
                    .attribute(
                        "authorization_request_id",
                        EventValue::Text(authorization_request_id.as_uuid().to_string()),
                    )
                    .attribute(
                        "user_oid",
                        EventValue::Pseudonymized {
                            purpose: "user_oid",
                            value: user_oid.to_string(),
                        },
                    )
                    .attribute(
                        "session_oid",
                        EventValue::Pseudonymized {
                            purpose: "session_oid",
                            value: session_oid.as_uuid().to_string(),
                        },
                    ),
            ),
            Err(error) => {
                let (outcome, reason) = error_outcome(error);
                self.events.emit(
                    BusinessEvent::business("authorization.flow.result")
                        .outcome(outcome)
                        .reason(reason)
                        .attribute(
                            "authorization_request_id",
                            EventValue::Text(authorization_request_id.as_uuid().to_string()),
                        )
                        .attribute(
                            "session_oid",
                            EventValue::Pseudonymized {
                                purpose: "session_oid",
                                value: session_oid.as_uuid().to_string(),
                            },
                        )
                        .attribute("error_code", EventValue::Integer(i64::from(error.code()))),
                );
            }
        }
        result
    }

    /// Approval must use a live, matching session. Its effective ACR is used so
    /// an expired AAL2 window cannot be promoted again from historical AMR.
    async fn validated_approval_authentication(
        &self,
        session_oid: SessionOid,
        user_oid: Uuid,
    ) -> Result<(Option<AuthenticationContextClass>, Vec<String>), AppError> {
        let session = self
            .session_repo
            .find_by_oid(session_oid)
            .await
            .map_err(authorize::error::LoadRequestFailed::map_source())?
            .ok_or_else(|| authorize::error::AuthzInteractionConflict.into_error())?;
        let now = Timestamp::now();
        let active = session.status == SessionStatus::ACTIVE
            && session.revoked_at.is_none()
            && session.expires_at.is_none_or(|expires_at| expires_at > now)
            && session.user_oid.as_uuid() == user_oid;
        if !active {
            return Err(authorize::error::AuthzInteractionConflict.into_error());
        }
        Ok((session.effective_acr(now), session.amr))
    }

    async fn ensure_front_channel_user_enabled(&self, user_oid: Uuid) -> Result<(), AppError> {
        let user = self
            .user_repo
            .find_by_oid(UserOid::from_uuid(user_oid))
            .await
            .map_err(authorize::error::ClientLookupFailed::map_source())?
            .ok_or_else(|| authorize::error::ImplicitUserNotFound.into_error())?;
        if !user.enabled || user.is_effectively_locked(Timestamp::now()) {
            return Err(authorize::error::ImplicitUserNotFound.into_error());
        }
        Ok(())
    }

    async fn approve_authorization_request_inner(
        &self,
        authorization_request_id: ClientAuthorizationOid,
        approval: AuthorizationApproval,
    ) -> Result<Url, AppError> {
        let AuthorizationApproval {
            session_oid,
            user_oid,
            op_browser_state,
            auth_time,
            existing_session,
        } = approval;
        let stored = self
            .load_stored_authorization_request(authorization_request_id)
            .await?;
        let request = stored.request;
        let client_oid = request.client_id;

        let (acr, amr) = self
            .validated_approval_authentication(session_oid, user_oid)
            .await?;
        let request = self
            .clip_management_for_approval(&request, user_oid, ApprovalAuthentication { acr })
            .await?;
        // Management admission above uses the class actually established;
        // the client sees the most preferred class it asked for that is met.
        let acr = reported_acr(acr, request.acr_values.as_deref().unwrap_or_default());
        let request = self.clip_rbac_for_approval(&request, user_oid).await?;
        let oidc_sid = identity_domain::openid_connect::identifier::session_id(session_oid);
        let op_browser_state = op_browser_state
            .unwrap_or_else(|| crate::openid_connect::session::op_browser_state_token(&oidc_sid));

        let response_type = request.response_type.clone();
        if response_type.is_implicit() || response_type.uses_front_channel_response() {
            self.ensure_front_channel_user_enabled(user_oid).await?;
        }

        let redirect = if response_type.is_implicit() {
            self.approve_implicit_flow(
                &request,
                session_oid,
                &oidc_sid,
                &op_browser_state,
                user_oid,
                response_type,
                AuthenticationContext {
                    auth_time,
                    acr,
                    amr: &amr,
                },
            )
            .await?
        } else if response_type.uses_front_channel_response() {
            self.approve_hybrid_flow(
                &request,
                authorization_request_id,
                session_oid,
                &oidc_sid,
                &op_browser_state,
                user_oid,
                response_type,
                AuthenticationContext {
                    auth_time,
                    acr,
                    amr: &amr,
                },
            )
            .await?
        } else {
            self.approve_code_flow(
                &request,
                AuthorizationCodeContext {
                    authorization_request_id,
                    user_oid,
                    session_oid,
                    protected_session_id: &oidc_sid,
                    op_browser_state: &op_browser_state,
                    authentication: AuthenticationContext {
                        auth_time,
                        acr,
                        amr: &amr,
                    },
                },
            )
            .await?
        };

        if existing_session {
            let completed = self
                .grant_artifact_repo
                .complete_authorization_request_with_existing_session(
                    authorization_request_id,
                    Timestamp::now(),
                    UserOid::from_uuid(user_oid),
                    client_oid,
                )
                .await
                .map_err(authorize::error::StoreRequestFailed::map_source())?;
            if !completed {
                return Err(Self::interaction_conflict());
            }
        } else {
            self.mark_authorization_request_completed(authorization_request_id)
                .await?;
        }

        Ok(redirect)
    }

    #[tracing::instrument(skip_all, name = "authorization.deny")]
    pub async fn deny_authorization_request(
        &self,
        authorization_request_id: ClientAuthorizationOid,
    ) -> Result<AuthorizationRequestData, AppError> {
        let request = self
            .load_authorization_request(authorization_request_id)
            .await?;
        Url::parse(&request.redirect_uri)
            .map_err(authorize::error::StoredRedirectUriInvalid::map_source())?;
        self.provider_service.issuer()?;

        self.mark_authorization_request_completed(authorization_request_id)
            .await?;

        self.events.emit(
            BusinessEvent::business("authorization.flow.result")
                .outcome("denied")
                .reason("access_denied")
                .attribute(
                    "authorization_request_id",
                    EventValue::Text(authorization_request_id.as_uuid().to_string()),
                ),
        );

        Ok(request)
    }
}
