use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
};

use identity_domain::{
    authentication::{LoginOid, SessionOid},
    client::ClientOid,
    oauth_grant::{
        ClientAuthorization, ClientAuthorizationData, ClientAuthorizationOid,
        ClientAuthorizationType, ConsentState, DeviceAuthorizationApproval,
        DeviceAuthorizationRequestData, DeviceConsumeOutcome, DevicePollOutcome,
        PreparedAuthorizationRecord, PushedAuthorizationRequestData, RefreshRotation,
        SelectionSource, SpentRefreshToken,
    },
    openid_connect::ScopeSet,
    user::UserOid,
};
use jiff::Timestamp;
use mockall::mock;

pub use identity_domain::oauth_grant::{
    GrantArtifactRepository, GrantArtifactRepositoryError, UserConsentRepository,
    UserConsentRepositoryError,
};

mock! {
    pub GrantArtifactRepository {}

    #[async_trait::async_trait]
    impl GrantArtifactRepository for GrantArtifactRepository {
        async fn consume_pushed_authorization_request(
            &self,
            digest: &str,
            client_oid: ClientOid,
            now: Timestamp,
        ) -> Result<Option<PushedAuthorizationRequestData>, GrantArtifactRepositoryError>;

        async fn create(
            &self,
            client_oid: ClientOid,
            data: ClientAuthorizationData,
            expires_at: Timestamp,
        ) -> Result<ClientAuthorization, GrantArtifactRepositoryError>;

        async fn find_by_oid(
            &self,
            oid: ClientAuthorizationOid,
        ) -> Result<Option<ClientAuthorization>, GrantArtifactRepositoryError>;

        async fn update_authorization_request_selection(
            &self,
            oid: ClientAuthorizationOid,
            session_oid: SessionOid,
            user_oid: UserOid,
            protected_session_id: Option<String>,
            source: SelectionSource,
        ) -> Result<bool, GrantArtifactRepositoryError>;

        async fn mark_authorization_request_completed(
            &self,
            oid: ClientAuthorizationOid,
            completed_at: Timestamp,
        ) -> Result<bool, GrantArtifactRepositoryError>;

        async fn complete_authorization_request_with_existing_session(
            &self,
            oid: ClientAuthorizationOid,
            completed_at: Timestamp,
            user_oid: UserOid,
            client_oid: ClientOid,
        ) -> Result<bool, GrantArtifactRepositoryError>;

        async fn revoke_access_tokens_for_authorization_code(
            &self,
            authorization_code_oid: ClientAuthorizationOid,
        ) -> Result<(), GrantArtifactRepositoryError>;

        async fn revoke_if_active(
            &self,
            oid: ClientAuthorizationOid,
            type_: ClientAuthorizationType,
            now: Timestamp,
        ) -> Result<bool, GrantArtifactRepositoryError>;

        async fn rotate_refresh_token(
            &self,
            refresh_oid: ClientAuthorizationOid,
            client_oid: ClientOid,
            issued: Vec<PreparedAuthorizationRecord>,
            now: Timestamp,
        ) -> Result<RefreshRotation, GrantArtifactRepositoryError>;

        async fn reject_spent_refresh_token(
            &self,
            refresh_oid: ClientAuthorizationOid,
            client_oid: ClientOid,
            now: Timestamp,
        ) -> Result<SpentRefreshToken, GrantArtifactRepositoryError>;

        async fn revoke_access_token_for_client(
            &self,
            access_oid: ClientAuthorizationOid,
            client_oid: ClientOid,
            now: Timestamp,
        ) -> Result<(), GrantArtifactRepositoryError>;

        async fn revoke_refresh_grant_for_client(
            &self,
            refresh_oid: ClientAuthorizationOid,
            client_oid: ClientOid,
            now: Timestamp,
        ) -> Result<(), GrantArtifactRepositoryError>;

        async fn create_device_request(
            &self,
            client_oid: ClientOid,
            data: DeviceAuthorizationRequestData,
            expires_at: Timestamp,
        ) -> Result<ClientAuthorization, GrantArtifactRepositoryError>;

        async fn find_device_request_by_oid(
            &self,
            oid: ClientAuthorizationOid,
        ) -> Result<Option<ClientAuthorization>, GrantArtifactRepositoryError>;

        async fn find_device_request_by_device_code_digest(
            &self,
            digest: &str,
        ) -> Result<Option<ClientAuthorization>, GrantArtifactRepositoryError>;

        async fn find_active_device_request_by_user_code(
            &self,
            user_code: &str,
        ) -> Result<Option<ClientAuthorization>, GrantArtifactRepositoryError>;

        async fn find_device_authorization_by_oid(
            &self,
            oid: ClientAuthorizationOid,
        ) -> Result<Option<ClientAuthorization>, GrantArtifactRepositoryError>;

        async fn claim_device_request(
            &self,
            request_oid: ClientAuthorizationOid,
            login_oid: LoginOid,
            session_oid: SessionOid,
            now: Timestamp,
        ) -> Result<bool, GrantArtifactRepositoryError>;

        async fn record_device_poll(
            &self,
            request_oid: ClientAuthorizationOid,
            polled_at: Timestamp,
        ) -> Result<DevicePollOutcome, GrantArtifactRepositoryError>;

        async fn approve_device_request(
            &self,
            request_oid: ClientAuthorizationOid,
            approval: DeviceAuthorizationApproval,
            decided_at: Timestamp,
        ) -> Result<Option<ClientAuthorizationOid>, GrantArtifactRepositoryError>;

        async fn deny_device_request(
            &self,
            request_oid: ClientAuthorizationOid,
            user_oid: UserOid,
            decided_at: Timestamp,
        ) -> Result<bool, GrantArtifactRepositoryError>;

        async fn consume_device_request_with_tokens(
            &self,
            request_oid: ClientAuthorizationOid,
            records: Vec<PreparedAuthorizationRecord>,
            now: Timestamp,
        ) -> Result<DeviceConsumeOutcome, GrantArtifactRepositoryError>;

        async fn revoke_device_authorization(
            &self,
            device_authorization_oid: ClientAuthorizationOid,
            revoked_at: Timestamp,
        ) -> Result<bool, GrantArtifactRepositoryError>;

        async fn revoke_device_authorizations_for_user(
            &self,
            user_oid: UserOid,
            revoked_at: Timestamp,
        ) -> Result<u64, GrantArtifactRepositoryError>;
    }
}

mock! {
    pub UserConsentRepository {}

    #[async_trait::async_trait]
    impl UserConsentRepository for UserConsentRepository {
        async fn record_authorization_request_consent(
            &self,
            oid: ClientAuthorizationOid,
            consent_state: ConsentState,
            decided_at: Timestamp,
        ) -> Result<bool, UserConsentRepositoryError>;

        async fn user_consented_scope_names(
            &self,
            user_oid: UserOid,
            client_oid: ClientOid,
            resources: &[String],
        ) -> Result<Vec<String>, UserConsentRepositoryError>;

        async fn has_user_consent(
            &self,
            user_oid: UserOid,
            client_oid: ClientOid,
            requested_scope: &ScopeSet,
            resources: &[String],
        ) -> Result<bool, UserConsentRepositoryError>;
    }
}

/// Creates a MockGrantArtifactRepository backed by internal state.
pub fn mock_grant_artifact_repo() -> MockGrantArtifactRepository {
    let records: Arc<Mutex<HashMap<ClientAuthorizationOid, ClientAuthorization>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let mut mock = MockGrantArtifactRepository::new();

    let r = records.clone();
    mock.expect_create()
        .returning(move |client_oid, data, expires_at| {
            let type_ = data.authorization_type();
            let record = ClientAuthorization {
                oid: ClientAuthorizationOid::generate(),
                client_oid,
                type_,
                data,
                expires_at,
                completed_at: None,
                revoked_at: None,
                created_at: Timestamp::now(),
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
    mock.expect_mark_authorization_request_completed()
        .returning(|_oid, _completed_at| Ok(false));

    let r = records.clone();
    mock.expect_revoke_access_tokens_for_authorization_code()
        .returning(move |authorization_code_oid| {
            for record in r.lock().unwrap().values_mut() {
                let should_revoke = record.type_ == ClientAuthorizationType::AccessToken
                    && match &record.data {
                        ClientAuthorizationData::AccessToken(data) => {
                            data.authorization_code_oid == Some(authorization_code_oid)
                        }
                        _ => false,
                    };
                if should_revoke {
                    record.revoked_at = Some(Timestamp::now());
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
    let ended: Arc<Mutex<HashSet<ClientAuthorizationOid>>> = Arc::default();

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

fn has_successor(
    records: &HashMap<ClientAuthorizationOid, ClientAuthorization>,
    refresh_oid: ClientAuthorizationOid,
) -> bool {
    records.values().any(|record| {
        matches!(&record.data, ClientAuthorizationData::RefreshToken(data)
            if data.rotated_from == Some(refresh_oid))
    })
}

fn reject_spent(
    records: &mut HashMap<ClientAuthorizationOid, ClientAuthorization>,
    ended: &mut HashSet<ClientAuthorizationOid>,
    refresh_oid: ClientAuthorizationOid,
    client_oid: ClientOid,
    now: Timestamp,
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
        let Some(parent) = data.rotated_from else {
            break;
        };
        root_oid = parent;
    }
    if !ended.insert(root_oid) {
        return SpentRefreshToken::Ended;
    }
    let (code_oid, device_oid) = match &records[&root_oid].data {
        ClientAuthorizationData::RefreshToken(data) => {
            (data.authorization_code_oid, data.device_authorization_oid)
        }
        _ => return SpentRefreshToken::Ended,
    };
    let mut family = HashSet::from([root_oid]);
    loop {
        let old_len = family.len();
        for (oid, record) in records.iter() {
            if let ClientAuthorizationData::RefreshToken(data) = &record.data
                && data
                    .rotated_from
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
                        .is_some_and(|parent| family.contains(&parent))
                        || code_oid.is_some_and(|code| data.authorization_code_oid == Some(code))
                        || device_oid
                            .is_some_and(|device| data.device_authorization_oid == Some(device))
                }
                ClientAuthorizationData::DeviceAuthorization(_) => device_oid == Some(*oid),
                _ => false,
            };
        if revoke {
            record.revoked_at = Some(now);
            record.updated_at = Some(now);
        }
    }
    SpentRefreshToken::Replayed
}
