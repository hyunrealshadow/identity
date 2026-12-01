use crate::database::timestamp::ToDb;
use async_trait::async_trait;
use identity_domain::audit::{AuditAction, AuditActor, AuditRecord};
use identity_domain::{
    auth::{
        AuthenticationContextClass, SessionOid, SessionStatus,
        challenge::ChallengeBinding,
        model::{ActiveSession, Session, effective_acr},
        repository::{
            CreateSessionInput, SessionPage, SessionPageDirection, SessionPageItem,
            SessionRepository, SessionRepositoryError, SessionSortKey,
        },
    },
    client_authorization::ClientAuthorizationType,
    pagination::PageWindow,
};
use jiff::Timestamp;
use sea_orm::TransactionTrait;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, DatabaseConnection, EntityTrait, QueryFilter,
    QueryOrder, SelectTwo, Set,
    sea_query::{Expr, ExprTrait},
};
use serde_json::{from_value, json};
use uuid::Uuid;

use super::{
    challenge,
    keyset::{KeysetOrder, KeysetRows, KeysetSelect},
    shared::{decode_nonnullable_expiry, encode_nonnullable_expiry, lock_session},
};
use crate::database::{
    audit,
    client_authorization_boundary::withdraw_artifacts,
    entity::{
        client_authorization,
        client_authorization::Column as ClientAuthorizationColumn,
        session,
        session::{Column as SessionColumn, Entity as SessionEntity},
        user,
        user::{Column as UserColumn, Entity as UserEntity},
    },
    query::json_text,
};

pub(super) fn decode_acr(
    value: Option<String>,
) -> Result<Option<AuthenticationContextClass>, SessionRepositoryError> {
    value
        .map(|value| value.parse())
        .transpose()
        .map_err(|_| SessionRepositoryError::InvalidStoredAcr)
}

pub(super) fn session_to_domain(
    m: session::Model,
    user_oid: Uuid,
) -> Result<Session, SessionRepositoryError> {
    let amr = from_value(m.amr.clone()).unwrap_or_default();
    let status = m
        .status
        .parse()
        .map_err(|_| SessionRepositoryError::InvalidStoredStatus)?;
    Ok(Session {
        oid: SessionOid(m.oid),
        user_oid,
        status,
        device_name: m.device_name,
        device_type: m.device_type,
        os_name: m.os_name,
        os_version: m.os_version,
        browser_name: m.browser_name,
        browser_version: m.browser_version,
        user_agent: m.user_agent,
        ip_address: m.ip_address,
        last_active_at: Some(m.last_active_at.instant()),
        expires_at: decode_nonnullable_expiry(m.expires_at),
        revoked_at: m.revoked_at.map(|value| value.instant()),
        created_at: m.created_at.instant(),
        acr: decode_acr(m.acr)?,
        acr_expires_at: m.acr_expires_at.map(|value| value.instant()),
        amr,
    })
}

pub struct SessionRepositoryImpl {
    pub(super) db: DatabaseConnection,
}

impl SessionRepositoryImpl {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "list_by_user_oid"))]
    pub async fn list_by_user_oid(
        &self,
        user_oid: Uuid,
    ) -> Result<Vec<Session>, SessionRepositoryError> {
        let Some(user) = UserEntity::find()
            .filter(UserColumn::Oid.eq(user_oid))
            .one(&self.db)
            .await
            .map_err(|error| SessionRepositoryError::QueryFailed(Box::new(error)))?
        else {
            return Ok(Vec::new());
        };

        let sessions = SessionEntity::find()
            .filter(SessionColumn::UserId.eq(user.id))
            .order_by_desc(SessionColumn::LastActiveAt)
            .order_by_desc(SessionColumn::Id)
            .all(&self.db)
            .await
            .map_err(|error| SessionRepositoryError::ListActiveFailed(Box::new(error)))?;
        sessions
            .into_iter()
            .map(|session| session_to_domain(session, user_oid))
            .collect()
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "list_active_page_by_user_oid"))]
    pub async fn list_active_page_by_user_oid(
        &self,
        user_oid: Uuid,
        after: Option<SessionSortKey>,
        before: Option<SessionSortKey>,
        limit: usize,
        direction: SessionPageDirection,
    ) -> Result<SessionPage, SessionRepositoryError> {
        let list_failed = |error| SessionRepositoryError::ListActiveFailed(Box::new(error));
        let order = KeysetOrder::new(
            (SessionEntity, SessionColumn::LastActiveAt),
            (SessionEntity, SessionColumn::Id),
            true,
        );
        let window = PageWindow {
            direction,
            after,
            before,
            limit,
        };
        let rows = active_session_page_query(user_oid)
            .keyset(&order, &window)
            .map_err(list_failed)?
            .all(&self.db)
            .await
            .map_err(list_failed)?;
        // Keep only the owning user's OID; the inner join always finds one.
        let rows = rows
            .into_iter()
            .filter_map(|(session, user)| user.map(|user| (session, user.oid)))
            .collect();
        KeysetRows::from_fetched(&window, rows).into_page(|(session, user_oid)| {
            Ok(SessionPageItem {
                cursor: SessionSortKey {
                    last_active_at: session.last_active_at.instant(),
                    id: session.id,
                },
                item: session_to_domain(session, user_oid)?,
            })
        })
    }
}

fn active_session_page_query(user_oid: Uuid) -> SelectTwo<session::Entity, user::Entity> {
    let now = Timestamp::now().to_db();
    SessionEntity::find()
        .inner_join(UserEntity)
        .select_also(UserEntity)
        .filter(UserColumn::Oid.eq(user_oid))
        .filter(SessionColumn::Status.eq(SessionStatus::ACTIVE.as_str()))
        .filter(SessionColumn::RevokedAt.is_null())
        .filter(SessionColumn::ExpiresAt.gt(now))
}

#[async_trait]
impl SessionRepository for SessionRepositoryImpl {
    async fn complete_authentication(
        &self,
        login_oid: Uuid,
        existing: Option<SessionOid>,
        input: CreateSessionInput,
    ) -> Result<Session, SessionRepositoryError> {
        self.complete_login(login_oid, existing, input).await
    }
    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "find_by_oid"))]
    async fn find_by_oid(
        &self,
        oid: SessionOid,
    ) -> Result<Option<Session>, SessionRepositoryError> {
        let Some((s_model, Some(u_model))) = SessionEntity::find()
            .filter(SessionColumn::Oid.eq(Uuid::from(oid)))
            .inner_join(UserEntity)
            .select_also(UserEntity)
            .one(&self.db)
            .await
            .map_err(|e| SessionRepositoryError::QueryFailed(Box::new(e)))?
        else {
            return Ok(None);
        };
        Ok(Some(session_to_domain(s_model, u_model.oid)?))
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "list_by_user_oid"))]
    async fn list_by_user_oid(
        &self,
        user_oid: Uuid,
    ) -> Result<Vec<Session>, SessionRepositoryError> {
        SessionRepositoryImpl::list_by_user_oid(self, user_oid).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "list_active_page_by_user_oid"))]
    async fn list_active_page_by_user_oid(
        &self,
        user_oid: Uuid,
        after: Option<SessionSortKey>,
        before: Option<SessionSortKey>,
        limit: usize,
        direction: SessionPageDirection,
    ) -> Result<SessionPage, SessionRepositoryError> {
        SessionRepositoryImpl::list_active_page_by_user_oid(
            self, user_oid, after, before, limit, direction,
        )
        .await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "find_active_accounts_by_oids"))]
    async fn find_active_accounts_by_oids(
        &self,
        oids: &[SessionOid],
    ) -> Result<Vec<ActiveSession>, SessionRepositoryError> {
        if oids.is_empty() {
            return Ok(Vec::new());
        }
        let uuids: Vec<Uuid> = oids.iter().map(|oid| Uuid::from(*oid)).collect();
        let rows: Vec<(session::Model, Option<user::Model>)> = SessionEntity::find()
            .filter(SessionColumn::Oid.is_in(uuids))
            .filter(SessionColumn::Status.eq(SessionStatus::ACTIVE.as_str()))
            .filter(SessionColumn::RevokedAt.is_null())
            .filter(SessionColumn::ExpiresAt.gt(Timestamp::now().to_db()))
            .inner_join(UserEntity)
            .select_also(UserEntity)
            .all(&self.db)
            .await
            .map_err(|e| SessionRepositoryError::ListActiveFailed(Box::new(e)))?;

        Ok(rows
            .into_iter()
            .filter_map(|(s, u)| {
                let u = u?; // inner join guarantees Some, but be safe
                let created_at = s.created_at.instant();
                let authenticated_at = s
                    .authenticated_at
                    .map(|value| value.instant())
                    .unwrap_or(created_at);
                Some(ActiveSession {
                    session_oid: SessionOid(s.oid),
                    user_oid: u.oid,
                    user_name: u.name,
                    user_email: u.email,
                    user_picture: u.picture,
                    last_active_at: Some(s.last_active_at.instant()),
                    expires_at: decode_nonnullable_expiry(s.expires_at),
                    created_at,
                    authenticated_at,
                    acr: effective_acr(
                        decode_acr(s.acr).ok()?,
                        s.acr_expires_at.map(|value| value.instant()),
                        Timestamp::now(),
                    ),
                    amr: from_value(s.amr).unwrap_or_default(),
                })
            })
            .collect())
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "create"))]
    async fn create(&self, input: CreateSessionInput) -> Result<Session, SessionRepositoryError> {
        let user = UserEntity::find()
            .filter(UserColumn::Oid.eq(input.user_oid))
            .one(&self.db)
            .await
            .map_err(|e| SessionRepositoryError::QueryFailed(Box::new(e)))?
            .ok_or(SessionRepositoryError::UserNotFound)?;

        let now = Timestamp::now();
        let active = session::ActiveModel {
            oid: Set(Uuid::new_v4()),
            user_id: Set(user.id),
            status: Set(SessionStatus::ACTIVE.to_string()),
            device_name: Set(input.device_name),
            device_type: Set(input.device_type),
            os_name: Set(input.os_name),
            os_version: Set(input.os_version),
            browser_name: Set(input.browser_name),
            browser_version: Set(input.browser_version),
            user_agent: Set(input.user_agent),
            ip_address: Set(input.ip_address),
            last_active_at: Set(now.into()),
            authenticated_at: Set(Some(now.into())),
            expires_at: Set(encode_nonnullable_expiry(input.expires_at)),
            created_at: Set(now.into()),
            updated_at: Set(None),
            acr: Set(input.acr.map(|acr| acr.to_string())),
            acr_expires_at: Set(input.acr_expires_at.map(Into::into)),
            amr: Set(json!(input.amr)),
            ..Default::default()
        };
        let transaction = self
            .db
            .begin()
            .await
            .map_err(|e| SessionRepositoryError::CreateFailed(Box::new(e)))?;
        let model = active
            .insert(&transaction)
            .await
            .map_err(|e| SessionRepositoryError::CreateFailed(Box::new(e)))?;
        transaction
            .commit()
            .await
            .map_err(|e| SessionRepositoryError::CreateFailed(Box::new(e)))?;
        session_to_domain(model, input.user_oid)
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "touch_active_by_oid"))]
    async fn touch_active_by_oid(&self, oid: SessionOid) -> Result<bool, SessionRepositoryError> {
        let now = Timestamp::now();
        let result = SessionEntity::update_many()
            .col_expr(SessionColumn::LastActiveAt, Expr::value(now.to_db()))
            .col_expr(SessionColumn::UpdatedAt, Expr::value(Some(now.to_db())))
            .filter(SessionColumn::Oid.eq(Uuid::from(oid)))
            .filter(SessionColumn::Status.eq(SessionStatus::ACTIVE.as_str()))
            .filter(SessionColumn::RevokedAt.is_null())
            .filter(SessionColumn::ExpiresAt.gt(now.to_db()))
            .exec(&self.db)
            .await
            .map_err(|e| SessionRepositoryError::TouchFailed(Box::new(e)))?;
        Ok(result.rows_affected == 1)
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "reauthenticate_by_oid"))]
    async fn reauthenticate_by_oid(
        &self,
        oid: SessionOid,
        expected_user_oid: Uuid,
        acr: AuthenticationContextClass,
        acr_expires_at: Timestamp,
        expires_at: Timestamp,
        amr: &[String],
    ) -> Result<Session, SessionRepositoryError> {
        let transaction = self
            .db
            .begin()
            .await
            .map_err(|error| SessionRepositoryError::ReauthenticateFailed(Box::new(error)))?;
        lock_session(&transaction, oid)
            .await
            .map_err(|error| SessionRepositoryError::ReauthenticateFailed(Box::new(error)))?;

        let Some((session_model, Some(user_model))) = SessionEntity::find()
            .filter(SessionColumn::Oid.eq(Uuid::from(oid)))
            .inner_join(UserEntity)
            .select_also(UserEntity)
            .one(&transaction)
            .await
            .map_err(|error| SessionRepositoryError::QueryFailed(Box::new(error)))?
        else {
            return Err(SessionRepositoryError::SessionNotFound);
        };

        let now = Timestamp::now();
        let is_active = session_model.status == SessionStatus::ACTIVE.as_str()
            && session_model.revoked_at.is_none()
            && decode_nonnullable_expiry(session_model.expires_at)
                .is_none_or(|expires_at| expires_at > now)
            && user_model.oid == expected_user_oid;
        if !is_active {
            return Err(SessionRepositoryError::SessionNotFound);
        }

        let mut active: session::ActiveModel = session_model.into();
        active.last_active_at = Set(now.into());
        active.authenticated_at = Set(Some(now.into()));
        active.expires_at = Set(expires_at.into());
        active.acr = Set(Some(acr.to_string()));
        active.acr_expires_at = Set(Some(acr_expires_at.into()));
        active.amr = Set(json!(amr));
        active.updated_at = Set(Some(now.into()));
        let model = active
            .update(&transaction)
            .await
            .map_err(|error| SessionRepositoryError::ReauthenticateFailed(Box::new(error)))?;
        transaction
            .commit()
            .await
            .map_err(|error| SessionRepositoryError::ReauthenticateFailed(Box::new(error)))?;

        session_to_domain(model, expected_user_oid)
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "revoke_by_oid"))]
    async fn revoke_by_oid(
        &self,
        oid: SessionOid,
        revoked_at: Timestamp,
        client_oid: Option<Uuid>,
    ) -> Result<Option<Session>, SessionRepositoryError> {
        let transaction = self
            .db
            .begin()
            .await
            .map_err(|error| SessionRepositoryError::RevokeFailed(Box::new(error)))?;
        lock_session(&transaction, oid)
            .await
            .map_err(|error| SessionRepositoryError::RevokeFailed(Box::new(error)))?;
        let Some((s_model, Some(u_model))) = SessionEntity::find()
            .filter(SessionColumn::Oid.eq(Uuid::from(oid)))
            .inner_join(UserEntity)
            .select_also(UserEntity)
            .one(&transaction)
            .await
            .map_err(|e| SessionRepositoryError::QueryFailed(Box::new(e)))?
        else {
            return Ok(None);
        };

        let already_revoked =
            s_model.revoked_at.is_some() || s_model.status == SessionStatus::REVOKED.as_str();
        let mut active: session::ActiveModel = s_model.into();
        active.revoked_at = Set(Some(revoked_at.into()));
        active.status = Set(SessionStatus::REVOKED.to_string());
        active.updated_at = Set(Some(revoked_at.into()));
        let model = active
            .update(&transaction)
            .await
            .map_err(|e| SessionRepositoryError::RevokeFailed(Box::new(e)))?;
        challenge::clear_for_binding(&transaction, ChallengeBinding::Session(oid.0))
            .await
            .map_err(|e| SessionRepositoryError::RevokeFailed(Box::new(e)))?;
        withdraw_artifacts(
            &transaction,
            Condition::all()
                .add(ClientAuthorizationColumn::Type.is_in([
                    ClientAuthorizationType::AuthorizationCode.to_string(),
                    ClientAuthorizationType::AccessToken.to_string(),
                    ClientAuthorizationType::RefreshToken.to_string(),
                ]))
                .add(
                    json_text(
                        (
                            client_authorization::Entity,
                            ClientAuthorizationColumn::Data,
                        ),
                        "session_oid",
                    )
                    .eq(Uuid::from(oid).to_string()),
                ),
        )
        .await
        .map_err(|error| SessionRepositoryError::RevokeFailed(Box::new(error)))?;
        if !already_revoked {
            audit::record(
                &transaction,
                AuditRecord {
                    client_oid,
                    ..AuditRecord::success(AuditAction::SessionRevoke, Uuid::from(oid))
                        .default_actor(AuditActor::user(u_model.oid))
                },
            )
            .await
            .map_err(|error| SessionRepositoryError::RevokeFailed(Box::new(error)))?;
        }
        transaction
            .commit()
            .await
            .map_err(|error| SessionRepositoryError::RevokeFailed(Box::new(error)))?;
        Ok(Some(session_to_domain(model, u_model.oid)?))
    }
}

pub(super) use super::session_security::lock_account_sessions;

#[cfg(test)]
mod tests {
    use identity_application::setting::SessionSettings;
    use identity_domain::auth::{
        AMR_PASSWORD, AuthenticationContextClass, SessionOid, SessionStatus,
        repository::{SessionRepository as _, SessionRepositoryError},
    };
    use jiff::{SignedDuration, Timestamp};
    use sea_orm::{DatabaseBackend, MockDatabase, MockExecResult, sea_query::ValueType};
    use serde_json::json;
    use uuid::Uuid;

    use super::SessionRepositoryImpl;
    use crate::database::entity::{session, user::Model};
    use crate::database::timestamp::{DbTimestamp, ToDb};

    fn reauthentication_models() -> (session::Model, Model) {
        let now = Timestamp::now();
        let session = session::Model {
            id: 1,
            oid: Uuid::new_v4(),
            user_id: 42,
            status: SessionStatus::ACTIVE.to_string(),
            acr: None,
            acr_expires_at: None,
            amr: json!([]),
            device_name: None,
            device_type: None,
            os_name: None,
            os_version: None,
            browser_name: None,
            browser_version: None,
            user_agent: None,
            ip_address: None,
            country: None,
            city: None,
            last_active_at: (now - SignedDuration::from_hours(24 * 6)).to_db(),
            authenticated_at: Some((now - SignedDuration::from_hours(24 * 6)).to_db()),
            expires_at: (now + SignedDuration::from_hours(1)).to_db(),
            revoked_at: None,
            created_at: (now - SignedDuration::from_hours(24 * 6)).to_db(),
            updated_at: None,
        };
        let user = Model {
            id: 42,
            oid: Uuid::new_v4(),
            version: Uuid::new_v4(),
            name: "user".to_owned(),
            name_normalized: "user".to_owned(),
            email: "user@example.com".to_owned(),
            email_normalized: "user@example.com".to_owned(),
            email_verified: true,
            given_name: None,
            family_name: None,
            middle_name: None,
            nickname: None,
            profile: None,
            picture: None,
            website: None,
            gender: None,
            birthdate: None,
            zone_info: None,
            locale: None,
            preferences: json!({}),
            phone_number: None,
            phone_number_verified: None,
            address_formatted: None,
            address_street_address: None,
            address_locality: None,
            address_region: None,
            address_postal_code: None,
            address_country: None,
            failed_attempts: 0,
            enabled: true,
            locked: false,
            locked_until: None,
            required_actions: serde_json::json!([]),
            created_at: now.to_db(),
            updated_at: None,
        };
        (session, user)
    }

    #[tokio::test]
    async fn reauthentication_renews_expiry_and_authentication_time_without_changing_identity() {
        let (session, user) = reauthentication_models();
        let oid = SessionOid(session.oid);
        let owner = user.oid;
        let created_at = session.created_at.instant();
        let db = MockDatabase::new(DatabaseBackend::Postgres)
            .append_exec_results([
                MockExecResult {
                    last_insert_id: 0,
                    rows_affected: 1,
                },
                MockExecResult {
                    last_insert_id: 0,
                    rows_affected: 1,
                },
            ])
            .append_query_results([[(session.clone(), user)]])
            .append_query_results([[session]])
            .into_connection();
        let repo = SessionRepositoryImpl::new(db);
        let started = Timestamp::now();
        let lifetime =
            SignedDuration::try_from(SessionSettings::default().session_lifetime()).unwrap();
        let renewed = repo
            .reauthenticate_by_oid(
                oid,
                owner,
                AuthenticationContextClass::SingleFactor,
                started + SignedDuration::from_hours(1),
                started + lifetime,
                &[AMR_PASSWORD.to_owned()],
            )
            .await
            .unwrap();
        let finished = Timestamp::now();
        assert_eq!(renewed.oid, oid);
        assert_eq!(renewed.user_oid, owner);
        assert_eq!(renewed.created_at, created_at);
        // Inspect the actual UPDATE rather than the scripted returned row.
        let log = repo.db.into_transaction_log();
        let update = log
            .iter()
            .flat_map(|tx| tx.statements())
            .find(|stmt| stmt.sql.starts_with("UPDATE"))
            .unwrap();
        assert!(update.sql.contains("\"authenticated_at\" ="));
        assert!(update.sql.contains("\"expires_at\" ="));
        assert!(!update.sql.contains("\"created_at\" ="));
        let timestamps: Vec<_> = update
            .values
            .as_ref()
            .unwrap()
            .0
            .iter()
            .filter_map(|value| <DbTimestamp as ValueType>::try_from(value.clone()).ok())
            .map(DbTimestamp::instant)
            .collect();
        let lifetime =
            SignedDuration::try_from(SessionSettings::default().session_lifetime()).unwrap();
        assert!(
            timestamps
                .iter()
                .any(|time| *time >= started && *time <= finished)
        );
        assert!(
            timestamps
                .iter()
                .any(|time| *time >= started + lifetime && *time <= finished + lifetime)
        );
    }

    #[tokio::test]
    async fn reauthentication_cannot_renew_expired_revoked_or_foreign_sessions() {
        for invalid in 0..4 {
            let (mut session, user) = reauthentication_models();
            let oid = SessionOid(session.oid);
            let owner = if invalid == 3 {
                Uuid::new_v4()
            } else {
                user.oid
            };
            match invalid {
                0 => session.expires_at = (Timestamp::now() - SignedDuration::from_secs(1)).into(),
                1 => session.revoked_at = Some(Timestamp::now().into()),
                2 => session.status = "expired".to_owned(),
                _ => {}
            }
            let db = MockDatabase::new(DatabaseBackend::Postgres)
                .append_exec_results([MockExecResult {
                    last_insert_id: 0,
                    rows_affected: 1,
                }])
                .append_query_results([[(session, user)]])
                .into_connection();
            let repo = SessionRepositoryImpl::new(db);
            let result = repo
                .reauthenticate_by_oid(
                    oid,
                    owner,
                    AuthenticationContextClass::SingleFactor,
                    Timestamp::now() + SignedDuration::from_hours(1),
                    Timestamp::now() + SignedDuration::from_hours(24 * 7),
                    &[],
                )
                .await;
            assert!(matches!(
                result,
                Err(SessionRepositoryError::SessionNotFound)
            ));
            assert!(
                !repo
                    .db
                    .into_transaction_log()
                    .iter()
                    .flat_map(|tx| tx.statements())
                    .any(|stmt| stmt.sql.starts_with("UPDATE"))
            );
        }
    }

    #[tokio::test]
    async fn touch_active_session_reports_when_the_session_is_not_touchable() {
        let db = MockDatabase::new(DatabaseBackend::Postgres)
            .append_exec_results([MockExecResult {
                last_insert_id: 0,
                rows_affected: 0,
            }])
            .into_connection();
        let repo = SessionRepositoryImpl::new(db);

        let touched = repo
            .touch_active_by_oid(SessionOid(Uuid::new_v4()))
            .await
            .unwrap();

        assert!(!touched);
    }
}
