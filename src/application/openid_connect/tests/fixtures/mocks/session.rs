use identity_domain::{
    authentication::{
        AuthenticationContextClass, LoginOid, SessionOid,
        model::{ActiveSession, Session},
        repository::{
            CreateSessionInput, SessionPage, SessionPageDirection, SessionRepository,
            SessionRepositoryError, SessionSortKey,
        },
    },
    user::UserOid,
};
use jiff::Timestamp;
use mockall::mock;
use uuid::Uuid;

mock! {
    pub SessionRepository {}

    #[async_trait::async_trait]
    impl SessionRepository for SessionRepository {
        async fn complete_authentication(&self, login_oid: LoginOid, existing: Option<SessionOid>, input: CreateSessionInput) -> Result<Session, SessionRepositoryError>;

        async fn find_by_oid(
            &self,
            oid: SessionOid,
        ) -> Result<Option<Session>, SessionRepositoryError>;
        async fn find_active_accounts_by_oids(
            &self,
            oids: &[SessionOid],
        ) -> Result<Vec<ActiveSession>, SessionRepositoryError>;
        async fn create(&self, input: CreateSessionInput)
            -> Result<Session, SessionRepositoryError>;
        async fn reauthenticate_by_oid(
            &self,
            oid: SessionOid,
            expected_user_oid: UserOid,
            acr: AuthenticationContextClass,
            acr_expires_at: Timestamp,
            expires_at: Timestamp,
            amr: &[String],
        ) -> Result<Session, SessionRepositoryError>;
        async fn touch_active_by_oid(
            &self,
            oid: SessionOid,
        ) -> Result<bool, SessionRepositoryError>;
        async fn revoke_by_oid(
            &self,
            oid: SessionOid,
            revoked_at: Timestamp,
            client_oid: Option<Uuid>,
        ) -> Result<Option<Session>, SessionRepositoryError>;
        async fn list_by_user_oid(
            &self,
            user_oid: UserOid,
        ) -> Result<Vec<Session>, SessionRepositoryError>;
        async fn list_active_page_by_user_oid(
            &self,
            user_oid: UserOid,
            after: Option<SessionSortKey>,
            before: Option<SessionSortKey>,
            limit: usize,
            direction: SessionPageDirection,
        ) -> Result<SessionPage, SessionRepositoryError>;
    }
}
