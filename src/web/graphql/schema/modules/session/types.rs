use crate::graphql::schema::scalar::DateTime;
use async_graphql::{ID, Object};
use identity_domain::authentication::{SessionOid, model::Session};
use identity_domain::global_id::GlobalId;
use uuid::Uuid;

pub(crate) use identity_domain::global_id::kind::Session as SessionGlobalId;

pub(crate) struct SessionNode {
    id: ID,
    session: Session,
    current: bool,
}

impl SessionNode {
    /// `current_session_oid` is the browser session behind the presented
    /// token; access tokens issued from a device authorization relation have
    /// none, so no session is reported as current.
    pub(crate) fn new(session: Session, current_session_oid: Option<SessionOid>) -> Self {
        Self {
            id: ID(GlobalId::<SessionGlobalId>::from_uuid(Uuid::from(session.oid)).encode()),
            current: current_session_oid == Some(session.oid),
            session,
        }
    }
}

#[Object(name = "Session")]
impl SessionNode {
    pub(crate) async fn id(&self) -> &ID {
        &self.id
    }

    async fn status(&self) -> &str {
        self.session.status.as_str()
    }

    async fn current(&self) -> bool {
        self.current
    }

    async fn device_name(&self) -> Option<&str> {
        self.session.device_name.as_deref()
    }

    async fn device_type(&self) -> Option<&str> {
        self.session.device_type.as_deref()
    }

    async fn os_name(&self) -> Option<&str> {
        self.session.os_name.as_deref()
    }

    async fn os_version(&self) -> Option<&str> {
        self.session.os_version.as_deref()
    }

    async fn browser_name(&self) -> Option<&str> {
        self.session.browser_name.as_deref()
    }

    async fn browser_version(&self) -> Option<&str> {
        self.session.browser_version.as_deref()
    }

    async fn ip_address(&self) -> Option<&str> {
        self.session.ip_address.as_deref()
    }

    async fn last_active_at(&self) -> Option<DateTime> {
        self.session.last_active_at.map(Into::into)
    }

    async fn expires_at(&self) -> Option<DateTime> {
        self.session.expires_at.map(Into::into)
    }

    async fn created_at(&self) -> DateTime {
        self.session.created_at.into()
    }
}

pub(super) struct RevokeSessionPayload {
    session: SessionNode,
    client_mutation_id: Option<String>,
}

impl RevokeSessionPayload {
    pub(super) fn new(session: SessionNode, client_mutation_id: Option<String>) -> Self {
        Self {
            session,
            client_mutation_id,
        }
    }
}

#[Object]
impl RevokeSessionPayload {
    async fn session(&self) -> &SessionNode {
        &self.session
    }

    async fn client_mutation_id(&self) -> Option<&str> {
        self.client_mutation_id.as_deref()
    }
}

pub(super) struct RevokeOtherSessionsPayload {
    revoked_count: i32,
    client_mutation_id: Option<String>,
}

impl RevokeOtherSessionsPayload {
    pub(super) fn new(revoked_count: i32, client_mutation_id: Option<String>) -> Self {
        Self {
            revoked_count,
            client_mutation_id,
        }
    }
}

#[Object]
impl RevokeOtherSessionsPayload {
    async fn revoked_count(&self) -> i32 {
        self.revoked_count
    }

    async fn client_mutation_id(&self) -> Option<&str> {
        self.client_mutation_id.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use identity_domain::authentication::{SessionOid, SessionStatus, model::Session};
    use identity_domain::global_id::GlobalId;
    use jiff::Timestamp;
    use uuid::Uuid;

    use super::{SessionGlobalId, SessionNode};

    fn session(oid: Uuid) -> Session {
        Session {
            oid: SessionOid::from_uuid(oid),
            user_oid: identity_domain::user::UserOid::generate(),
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

    #[test]
    fn session_node_id_is_a_global_id_and_roundtrips() {
        let oid = Uuid::new_v4();
        let node = SessionNode::new(session(oid), None);

        assert_ne!(node.id.as_str(), oid.to_string());
        assert_eq!(
            GlobalId::<SessionGlobalId>::decode(node.id.as_str())
                .unwrap()
                .oid(),
            oid
        );
        assert!(
            GlobalId::<SessionGlobalId>::decode(&oid.to_string()).is_err(),
            "a raw UUID must never be accepted as a session ID"
        );
    }
}
