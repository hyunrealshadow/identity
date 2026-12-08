use super::AuthorizeService;
use crate::error::codes::auth;
use crate::error::{AppError, codes::authorize};
use identity_domain::{
    authentication::{AuthenticationContextClass, LoginStatus, SessionOid, model::Login},
    client_authorization::{SelectionSource, StoredAuthorizationRequest},
    openid_connect::OpenIdConnectClient,
};
use jiff::{SignedDuration, Timestamp};
use uuid::Uuid;

#[derive(Debug)]
pub struct ContinueContext {
    pub login: Login,
    pub stored: StoredAuthorizationRequest,
    pub client: OpenIdConnectClient,
    pub expires_at: Timestamp,
    pub completed_at: Option<Timestamp>,
}

impl AuthorizeService {
    fn pending_login_expires_at(&self) -> Timestamp {
        let lifetime = self.provider_service.session_settings().login_lifetime();
        let duration =
            SignedDuration::try_from(lifetime).unwrap_or_else(|_| SignedDuration::from_mins(5));
        Timestamp::now() + duration
    }

    pub async fn create_login_flow(
        &self,
        client_oid: Uuid,
        authorization_request_id: Uuid,
        requested_acr_values: &[AuthenticationContextClass],
    ) -> Result<String, AppError> {
        let expires_at = self.pending_login_expires_at();
        let login = self
            .login_repo
            .create_pending(
                client_oid,
                authorization_request_id,
                requested_acr_values,
                expires_at,
            )
            .await
            .map_err(authorize::error::StoreLoginFailed::map_source())?;

        self.encrypt_login_id(login.oid).await
    }

    /// Roll the same unfinished login back to identifier entry when the user
    /// chooses a different account before authentication completes.
    pub async fn switch_login_account(
        &self,
        protected_login_oid: &str,
    ) -> Result<String, AppError> {
        let context = self
            .load_continue_context_by_login(protected_login_oid)
            .await?;
        if context.expires_at <= Timestamp::now() || context.completed_at.is_some() {
            return Err(authorize::error::InteractionUnavailable.into_error());
        }
        if context.stored.interaction.selection_source == Some(SelectionSource::Reauthentication)
            || !matches!(
                context.login.status,
                LoginStatus::IDENTIFIER_VERIFIED
                    | LoginStatus::MFA_REQUIRED
                    | LoginStatus::MFA_ENROLLMENT_REQUIRED
            )
        {
            return Err(auth::error::InvalidLoginState.into_error());
        }

        self.login_repo
            .reset_identity(context.login.oid)
            .await
            .map_err(authorize::error::StoreLoginFailed::map_source())?;
        Ok(protected_login_oid.to_owned())
    }

    /// Create a fresh login record for an authorization interaction whose
    /// credential challenge can no longer be continued.
    ///
    /// The authorization request remains the source of truth. In particular,
    /// a forced reauthentication keeps its selected subject and session so a
    /// restart cannot turn into an account switch.
    pub async fn restart_login_flow(&self, protected_login_oid: &str) -> Result<String, AppError> {
        let context = self
            .load_continue_context_by_login(protected_login_oid)
            .await?;
        if context.expires_at <= Timestamp::now() || context.completed_at.is_some() {
            return Err(authorize::error::InteractionUnavailable.into_error());
        }
        if context.login.status != LoginStatus::EXPIRED {
            return Err(auth::error::InvalidLoginState.into_error());
        }

        let reauthentication = if context.stored.interaction.selection_source
            == Some(SelectionSource::Reauthentication)
        {
            let user_oid = context
                .stored
                .interaction
                .selected_user_oid
                .as_deref()
                .and_then(|value| Uuid::parse_str(value).ok())
                .ok_or_else(Self::interaction_conflict)?;
            let session_oid = context
                .stored
                .interaction
                .selected_session_oid
                .ok_or_else(Self::interaction_conflict)?;
            Some((user_oid, session_oid))
        } else {
            None
        };

        self.create_replacement_login(&context, reauthentication)
            .await
    }

    async fn create_replacement_login(
        &self,
        context: &ContinueContext,
        reauthentication: Option<(Uuid, SessionOid)>,
    ) -> Result<String, AppError> {
        let expires_at = self.pending_login_expires_at();
        let login = self
            .login_repo
            .create_pending(
                context.login.client_oid,
                context.login.client_authorization_oid,
                &context.login.requested_acr_values,
                expires_at,
            )
            .await
            .map_err(authorize::error::StoreLoginFailed::map_source())?;

        if let Some((user_oid, session_oid)) = reauthentication {
            self.login_repo
                .bind_user(
                    login.oid,
                    identity_domain::user::UserOid::from_uuid(user_oid),
                )
                .await
                .map_err(authorize::error::StoreLoginFailed::map_source())?;
            self.login_repo
                .bind_session(login.oid, session_oid)
                .await
                .map_err(authorize::error::StoreLoginFailed::map_source())?;
        }
        self.encrypt_login_id(login.oid).await
    }

    /// Ensure an authorization interaction permits interactive account
    /// selection rather than forcing reauthentication of a bound subject.
    pub async fn ensure_account_selection_allowed(
        &self,
        protected_login_oid: &str,
    ) -> Result<(), AppError> {
        let continue_context = self
            .load_continue_context_by_login(protected_login_oid)
            .await?;
        if super::stored_request_has_prompt(
            continue_context.stored.request.prompt.as_ref(),
            identity_domain::openid_connect::PromptValue::Login,
        ) || continue_context.stored.interaction.selection_source
            == Some(SelectionSource::Reauthentication)
        {
            return Err(auth::error::InvalidLoginState.into());
        }
        Ok(())
    }

    pub async fn load_continue_context_by_login(
        &self,
        protected_login_oid: &str,
    ) -> Result<ContinueContext, AppError> {
        let login = self.load_login_by_protected_id(protected_login_oid).await?;
        let record = self
            .load_authorization_request_record(login.client_authorization_oid)
            .await?;
        let expires_at = record.expires_at;
        let completed_at = record.completed_at;
        let stored = Self::stored_authorization_request(record.data)?;
        let client_id = Uuid::parse_str(&stored.request.client_id)
            .map_err(authorize::error::StoredClientIdInvalid::map_source())?;
        let client = self
            .client_repo
            .find_by_oid(identity_domain::client::ClientOid::from_uuid(client_id))
            .await
            .map_err(authorize::error::ClientLookupFailed::map_source())?
            .ok_or_else(|| authorize::error::ClientNotFound.into_error())?;

        Ok(ContinueContext {
            login,
            stored,
            client,
            expires_at,
            completed_at,
        })
    }

    pub async fn record_selection_by_login(
        &self,
        protected_login_oid: &str,
        session_oid: SessionOid,
        user_oid: Uuid,
        protected_session_id: Option<String>,
        source: SelectionSource,
    ) -> Result<(), AppError> {
        let login = self.load_login_by_protected_id(protected_login_oid).await?;
        let stored = self
            .load_stored_authorization_request(login.client_authorization_oid)
            .await?;
        let selected_user_oid = user_oid.to_string();
        let is_reauthentication =
            stored.interaction.selection_source == Some(SelectionSource::Reauthentication);
        if is_reauthentication
            && (stored.interaction.selected_session_oid != Some(session_oid)
                || stored.interaction.selected_user_oid.as_deref()
                    != Some(selected_user_oid.as_str()))
        {
            return Err(Self::interaction_conflict());
        }
        let source = if is_reauthentication {
            SelectionSource::Reauthentication
        } else {
            source
        };
        self.record_authorization_selection(
            login.client_authorization_oid,
            session_oid,
            user_oid,
            protected_session_id,
            source,
        )
        .await?;
        // The initial forced-login selection binds the existing subject so the
        // challenge page can authenticate it.  Controllers record the selected
        // session again after a successful challenge; do not downgrade that
        // completed login back to `identifier_verified` on the second write.
        if source == SelectionSource::Reauthentication && login.status != LoginStatus::AUTHENTICATED
        {
            self.login_repo
                .bind_user(
                    login.oid,
                    identity_domain::user::UserOid::from_uuid(user_oid),
                )
                .await
                .map_err(authorize::error::StoreLoginFailed::map_source())?;
        }
        self.login_repo
            .bind_session(login.oid, session_oid)
            .await
            .map_err(authorize::error::StoreLoginFailed::map_source())
    }

    pub async fn record_authorization_selection(
        &self,
        authorization_request_id: Uuid,
        session_oid: SessionOid,
        user_oid: Uuid,
        protected_session_id: Option<String>,
        source: SelectionSource,
    ) -> Result<(), AppError> {
        let updated = self
            .client_authorization_repo
            .update_authorization_request_selection(
                authorization_request_id,
                session_oid,
                user_oid,
                protected_session_id,
                source,
            )
            .await
            .map_err(authorize::error::StoreRequestFailed::map_source())?;

        if !updated {
            return Err(Self::interaction_conflict());
        }

        Ok(())
    }

    pub async fn load_login_by_protected_id(
        &self,
        protected_login_id: &str,
    ) -> Result<Login, AppError> {
        let login_oid = self.decrypt_login_id(protected_login_id).await?;

        self.login_repo
            .find_by_oid(login_oid)
            .await
            .map_err(authorize::error::LoadLoginFailed::map_source())?
            .ok_or_else(|| authorize::error::LoginNotFound.into_error())
    }
}
