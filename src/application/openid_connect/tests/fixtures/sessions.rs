use std::sync::Arc;

use identity_domain::{
    authentication::{AuthenticationContextClass, SessionOid, SessionStatus, model::Session},
    user::UserOid,
};
use jiff::Timestamp;

use super::mocks::session::MockSessionRepository;

pub(in crate::openid_connect) fn active_session(oid: SessionOid, user_oid: UserOid) -> Session {
    Session {
        oid,
        user_oid,
        status: SessionStatus::Active,
        device_name: None,
        device_type: None,
        os_name: None,
        os_version: None,
        browser_name: None,
        browser_version: None,
        user_agent: None,
        ip_address: None,
        last_active_at: None,
        expires_at: None,
        revoked_at: None,
        created_at: Timestamp::now(),
        acr: None,
        acr_expires_at: None,
        amr: Vec::new(),
    }
}

/// Every session is an active one of `user_oid`.
pub(in crate::openid_connect) fn sessions_of(user_oid: UserOid) -> Arc<MockSessionRepository> {
    sessions_with(user_oid, None, &[])
}

/// Every session is an active one of `user_oid`, authenticated as given.
pub(in crate::openid_connect) fn sessions_with(
    user_oid: UserOid,
    acr: Option<AuthenticationContextClass>,
    amr: &[&str],
) -> Arc<MockSessionRepository> {
    let amr: Vec<String> = amr.iter().map(|method| (*method).to_owned()).collect();
    let mut sessions = MockSessionRepository::new();
    sessions.expect_find_by_oid().returning(move |oid| {
        Ok(Some(Session {
            acr,
            amr: amr.clone(),
            ..active_session(oid, user_oid)
        }))
    });
    sessions
        .expect_revoke_by_oid()
        .returning(move |oid, revoked_at, _| {
            Ok(Some(Session {
                revoked_at: Some(revoked_at),
                ..active_session(oid, user_oid)
            }))
        });
    Arc::new(sessions)
}

/// Every session is an active one of the user with the same identifier.
pub(in crate::openid_connect) fn own_sessions() -> Arc<MockSessionRepository> {
    let mut sessions = MockSessionRepository::new();
    sessions
        .expect_find_by_oid()
        .returning(|oid| Ok(Some(active_session(oid, UserOid::from_uuid(oid.as_uuid())))));
    Arc::new(sessions)
}

/// No session exists.
pub(in crate::openid_connect) fn no_sessions() -> Arc<MockSessionRepository> {
    let mut sessions = MockSessionRepository::new();
    sessions.expect_find_by_oid().returning(|_| Ok(None));
    sessions
        .expect_revoke_by_oid()
        .returning(|_, _, _| Ok(None));
    Arc::new(sessions)
}
