use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
};

use chrono::{DateTime, Utc};
use identity_domain::{
    auth::SessionOid,
    client::model::ClientOid,
    client_authorization::{
        ClientAuthorization, ClientAuthorizationData, ClientAuthorizationType, ConsentState,
        PreparedAuthorizationRecord, PushedAuthorizationRequestData, RefreshRotation,
        SelectionSource, SpentRefreshToken,
    },
    openid_connect::ScopeSet,
};
use mockall::mock;
use uuid::Uuid;

// Re-export ClientAuthorizationRepository trait types

pub use identity_domain::client_authorization::repository::{
    ClientAuthorizationRepository, ClientAuthorizationRepositoryError,
};

mock! {
    pub ClientAuthorizationRepository {}

    #[async_trait::async_trait]
    impl ClientAuthorizationRepository for ClientAuthorizationRepository {
        async fn consume_pushed_authorization_request(
            &self,
            digest: &str,
            client_oid: ClientOid,
            now: DateTime<Utc>,
        ) -> Result<Option<PushedAuthorizationRequestData>, ClientAuthorizationRepositoryError>;

        async fn create(
            &self,
            client_oid: ClientOid,
            data: ClientAuthorizationData,
            expires_at: DateTime<Utc>,
        ) -> Result<ClientAuthorization, ClientAuthorizationRepositoryError>;
        async fn find_by_oid(
            &self,
            oid: Uuid,
        ) -> Result<Option<ClientAuthorization>, ClientAuthorizationRepositoryError>;
        async fn update_authorization_request_selection(
            &self,
            oid: Uuid,
            session_oid: SessionOid,
            user_oid: Uuid,
            protected_session_id: Option<String>,
            source: SelectionSource,
        ) -> Result<bool, ClientAuthorizationRepositoryError>;
        async fn record_authorization_request_consent(
            &self,
            oid: Uuid,
            consent_state: ConsentState,
            decided_at: DateTime<Utc>,
        ) -> Result<bool, ClientAuthorizationRepositoryError>;
        async fn user_consented_scope_names(
            &self,
            user_oid: Uuid,
            client_oid: ClientOid,
            resources: &[String],
        ) -> Result<Vec<String>, ClientAuthorizationRepositoryError>;
        async fn has_user_consent(
            &self,
            user_oid: Uuid,
            client_oid: ClientOid,
            requested_scope: &ScopeSet,
            resources: &[String],
        ) -> Result<bool, ClientAuthorizationRepositoryError>;
        async fn mark_authorization_request_completed(
            &self,
            oid: Uuid,
            completed_at: DateTime<Utc>,
        ) -> Result<bool, ClientAuthorizationRepositoryError>;
        async fn complete_authorization_request_with_existing_session(
            &self,
            oid: Uuid,
            completed_at: DateTime<Utc>,
            user_oid: Uuid,
            client_oid: ClientOid,
        ) -> Result<bool, ClientAuthorizationRepositoryError>;
        async fn revoke_access_tokens_for_authorization_code(
            &self,
            authorization_code_oid: Uuid,
        ) -> Result<(), ClientAuthorizationRepositoryError>;
        async fn revoke_if_active(
            &self,
            oid: Uuid,
            type_: ClientAuthorizationType,
            now: DateTime<Utc>,
        ) -> Result<bool, ClientAuthorizationRepositoryError>;
        async fn rotate_refresh_token(
            &self,
            refresh_oid: Uuid,
            client_oid: ClientOid,
            issued: Vec<PreparedAuthorizationRecord>,
            now: DateTime<Utc>,
        ) -> Result<RefreshRotation, ClientAuthorizationRepositoryError>;
        async fn reject_spent_refresh_token(
            &self,
            refresh_oid: Uuid,
            client_oid: ClientOid,
            now: DateTime<Utc>,
        ) -> Result<SpentRefreshToken, ClientAuthorizationRepositoryError>;
        async fn revoke_access_token_for_client(
            &self,
            access_oid: Uuid,
            client_oid: ClientOid,
            now: DateTime<Utc>,
        ) -> Result<(), ClientAuthorizationRepositoryError>;
        async fn revoke_refresh_grant_for_client(
            &self,
            refresh_oid: Uuid,
            client_oid: ClientOid,
            now: DateTime<Utc>,
        ) -> Result<(), ClientAuthorizationRepositoryError>;
    }
}

/// Creates a MockClientAuthorizationRepository backed by internal state,
/// matching the previous InMemoryClientAuthorizationRepository from token tests.
pub fn mock_client_auth_repo() -> MockClientAuthorizationRepository {
    let records: Arc<Mutex<HashMap<Uuid, ClientAuthorization>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let mut mock = MockClientAuthorizationRepository::new();

    let r = records.clone();
    mock.expect_create()
        .returning(move |client_oid, data, expires_at| {
            let type_ = data.authorization_type();
            let record = ClientAuthorization {
                oid: Uuid::new_v4(),
                client_oid,
                type_,
                data,
                expires_at,
                completed_at: None,
                revoked_at: None,
                created_at: Utc::now(),
                updated_at: None,
            };
            r.lock().unwrap().insert(record.oid, record.clone());
            Ok(record)
        });

    let r = records.clone();
    mock.expect_find_by_oid()
        .returning(move |oid| Ok(r.lock().unwrap().get(&oid).cloned()));

    mock.expect_update_authorization_request_selection()
        .returning(|_oid, _session_oid, _user_oid, _protected_session_id, _source| Ok(false));
    mock.expect_record_authorization_request_consent()
        .returning(|_oid, _consent_state, _decided_at| Ok(false));
    mock.expect_has_user_consent()
        .returning(|_user_oid, _client_oid, _requested_scope, _resources| Ok(false));
    mock.expect_mark_authorization_request_completed()
        .returning(|_oid, _completed_at| Ok(false));

    let r = records.clone();
    mock.expect_revoke_access_tokens_for_authorization_code()
        .returning(move |authorization_code_oid| {
            let authorization_code_oid = authorization_code_oid.to_string();
            for record in r.lock().unwrap().values_mut() {
                let should_revoke = record.type_ == ClientAuthorizationType::AccessToken
                    && match &record.data {
                        ClientAuthorizationData::AccessToken(data) => {
                            data.authorization_code_oid.as_deref()
                                == Some(authorization_code_oid.as_str())
                        }
                        _ => false,
                    };
                if should_revoke {
                    record.revoked_at = Some(Utc::now());
                }
            }
            Ok(())
        });

    let r = records.clone();
    mock.expect_revoke_if_active()
        .returning(move |oid, type_, now| {
            let mut records = r.lock().unwrap();
            let Some(record) = records.get_mut(&oid) else {
                return Ok(false);
            };
            if record.type_ != type_ || record.revoked_at.is_some() || record.expires_at <= now {
                return Ok(false);
            }

            record.revoked_at = Some(now);
            record.updated_at = Some(now);
            Ok(true)
        });

    // Roots of grants that a replay already terminated.
    let ended: Arc<Mutex<HashSet<Uuid>>> = Arc::default();

    let r = records.clone();
    let e = ended.clone();
    mock.expect_rotate_refresh_token()
        .returning(move |refresh_oid, client_oid, issued, now| {
            let mut records = r.lock().unwrap();
            let active = records.get_mut(&refresh_oid).is_some_and(|record| {
                let active = record.client_oid == client_oid
                    && record.type_ == ClientAuthorizationType::RefreshToken
                    && record.revoked_at.is_none()
                    && record.expires_at > now;
                if active {
                    record.revoked_at = Some(now);
                    record.updated_at = Some(now);
                }
                active
            });
            if !active {
                return Ok(RefreshRotation::Rejected(reject_spent(
                    &mut records,
                    &mut e.lock().unwrap(),
                    refresh_oid,
                    client_oid,
                    now,
                )));
            }
            for prepared in issued {
                records.insert(
                    prepared.oid,
                    ClientAuthorization {
                        oid: prepared.oid,
                        client_oid,
                        type_: prepared.data.authorization_type(),
                        data: prepared.data,
                        expires_at: prepared.expires_at,
                        completed_at: None,
                        revoked_at: None,
                        created_at: now,
                        updated_at: None,
                    },
                );
            }
            Ok(RefreshRotation::Rotated)
        });

    let r = records;
    mock.expect_reject_spent_refresh_token()
        .returning(move |refresh_oid, client_oid, now| {
            Ok(reject_spent(
                &mut r.lock().unwrap(),
                &mut ended.lock().unwrap(),
                refresh_oid,
                client_oid,
                now,
            ))
        });

    mock
}

fn has_successor(records: &HashMap<Uuid, ClientAuthorization>, refresh_oid: Uuid) -> bool {
    let parent = refresh_oid.to_string();
    records.values().any(|record| {
        matches!(&record.data, ClientAuthorizationData::RefreshToken(data)
            if data.rotated_from.as_deref() == Some(parent.as_str()))
    })
}

fn reject_spent(
    records: &mut HashMap<Uuid, ClientAuthorization>,
    ended: &mut HashSet<Uuid>,
    refresh_oid: Uuid,
    client_oid: ClientOid,
    now: DateTime<Utc>,
) -> SpentRefreshToken {
    let Some(start) = records.get(&refresh_oid) else {
        return SpentRefreshToken::Ended;
    };
    if start.client_oid != client_oid || start.type_ != ClientAuthorizationType::RefreshToken {
        return SpentRefreshToken::Ended;
    }
    if !has_successor(records, refresh_oid) {
        return SpentRefreshToken::Ended;
    }
    let mut root_oid = refresh_oid;
    while let Some(ClientAuthorizationData::RefreshToken(data)) =
        records.get(&root_oid).map(|record| &record.data)
    {
        let Some(parent) = data
            .rotated_from
            .as_deref()
            .and_then(|oid| oid.parse().ok())
        else {
            break;
        };
        root_oid = parent;
    }
    if !ended.insert(root_oid) {
        return SpentRefreshToken::Ended;
    }
    let (code_oid, device_oid) = match &records[&root_oid].data {
        ClientAuthorizationData::RefreshToken(data) => (
            data.authorization_code_oid.clone(),
            data.device_authorization_oid.clone(),
        ),
        _ => return SpentRefreshToken::Ended,
    };
    let mut family = HashSet::from([root_oid]);
    loop {
        let old_len = family.len();
        for (oid, record) in records.iter() {
            if let ClientAuthorizationData::RefreshToken(data) = &record.data
                && data
                    .rotated_from
                    .as_deref()
                    .and_then(|parent| parent.parse().ok())
                    .is_some_and(|parent| family.contains(&parent))
            {
                family.insert(*oid);
            }
        }
        if family.len() == old_len {
            break;
        }
    }
    for (oid, record) in records.iter_mut() {
        if record.client_oid != client_oid {
            continue;
        }
        let revoke = family.contains(oid)
            || match &record.data {
                ClientAuthorizationData::AccessToken(data) => {
                    data.refresh_token_oid
                        .as_deref()
                        .and_then(|value| value.parse().ok())
                        .is_some_and(|parent| family.contains(&parent))
                        || code_oid
                            .as_ref()
                            .is_some_and(|code| data.authorization_code_oid.as_ref() == Some(code))
                        || device_oid.as_ref().is_some_and(|device| {
                            data.device_authorization_oid.as_ref() == Some(device)
                        })
                }
                ClientAuthorizationData::DeviceAuthorization(_) => device_oid
                    .as_ref()
                    .is_some_and(|device| device == &oid.to_string()),
                _ => false,
            };
        if revoke {
            record.revoked_at = Some(now);
            record.updated_at = Some(now);
        }
    }
    SpentRefreshToken::Replayed
}
