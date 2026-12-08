use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use identity_domain::{
    client_authorization::{ClientAuthorizationData, ConsentState, StoredAuthorizationRequest},
    openid_connect::{AuthorizationRequest, AuthorizationRequestData},
};
use jiff::{SignedDuration, Timestamp};
use uuid::Uuid;

use crate::openid_connect::tests::fixtures::mocks::MockClientAuthorizationRepository;

use super::*;

/// State held by the mockall-based ClientAuthorizationRepository mock.
///
/// Kept public so test helpers can manipulate records directly.
pub(in crate::openid_connect) struct ClientAuthorizationState {
    pub(in crate::openid_connect) records: Mutex<HashMap<Uuid, ClientAuthorization>>,
}

impl Default for ClientAuthorizationState {
    fn default() -> Self {
        Self {
            records: Mutex::new(HashMap::new()),
        }
    }
}

// ── State-machine helpers (ported from old InMemoryClientAuthorizationRepository) ──

// ── Public test helpers (replace the old InMemoryClientAuthorizationRepository methods) ──

/// Insert a legacy authorization request record (plain AuthorizationRequestData, not wrapped).
pub(in crate::openid_connect) fn insert_legacy_authorization_request_for_test(
    state: &ClientAuthorizationState,
    request: &AuthorizationRequest,
) -> Uuid {
    let oid = Uuid::new_v4();
    state.records.lock().unwrap().insert(
        oid,
        ClientAuthorization {
            oid,
            client_oid: identity_domain::client::ClientOid::from_uuid(request.client_id),
            type_: ClientAuthorizationType::AuthorizationRequest,
            data: ClientAuthorizationData::AuthorizationRequest(StoredAuthorizationRequest {
                request: AuthorizationRequestData::from(request),
                interaction: Default::default(),
            }),
            expires_at: Timestamp::now() + SignedDuration::from_mins(10),
            completed_at: None,
            revoked_at: None,
            created_at: Timestamp::now(),
            updated_at: None,
        },
    );
    oid
}

/// Modify the stored request's redirect_uri on an existing record.
pub(in crate::openid_connect) fn set_stored_request_redirect_uri_for_test(
    state: &ClientAuthorizationState,
    oid: Uuid,
    redirect_uri: &str,
) {
    let mut records = state.records.lock().unwrap();
    let record = records.get_mut(&oid).unwrap();
    let ClientAuthorizationData::AuthorizationRequest(stored) = &mut record.data else {
        panic!("test record should be authorization request");
    };
    stored.request.redirect_uri = redirect_uri.to_string();
    record.updated_at = Some(Timestamp::now());
}

/// Check whether a record has a completed_at timestamp.
pub(in crate::openid_connect) fn completed_at_for_test(
    state: &ClientAuthorizationState,
    oid: Uuid,
) -> Option<Timestamp> {
    state
        .records
        .lock()
        .unwrap()
        .get(&oid)
        .and_then(|record| record.completed_at)
}

// ── Mock factory with full state machine ──

/// Creates a MockClientAuthorizationRepository backed by a `ClientAuthorizationState`,
/// implementing the full authorization request state machine.
pub fn mock_client_auth_repo_with_state(
    state: Arc<ClientAuthorizationState>,
) -> MockClientAuthorizationRepository {
    let mut mock = MockClientAuthorizationRepository::new();

    // create
    let s = state.clone();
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
                created_at: Timestamp::now(),
                updated_at: None,
            };
            s.records.lock().unwrap().insert(record.oid, record.clone());
            Ok(record)
        });

    // find_by_oid
    let s = state.clone();
    mock.expect_find_by_oid()
        .returning(move |oid| Ok(s.records.lock().unwrap().get(&oid).cloned()));

    // update_authorization_request_selection (full state machine)
    let s = state.clone();
    mock.expect_update_authorization_request_selection()
        .returning(
            move |oid, session_oid, user_oid, protected_session_id, source| {
                let mut records = s.records.lock().unwrap();
                let Some(record) = records.get_mut(&oid) else {
                    return Ok(false);
                };
                if record.completed_at.is_some() {
                    return Ok(false);
                }

                let ClientAuthorizationData::AuthorizationRequest(stored) = &mut record.data else {
                    return Ok(false);
                };
                if !source.can_replace(stored.interaction.selection_source) {
                    return Ok(false);
                }

                stored.interaction.selected_session_oid = Some(session_oid);
                stored.interaction.selected_protected_session_id = protected_session_id;
                stored.interaction.selected_user_oid = Some(user_oid.to_string());
                stored.interaction.selection_source = Some(source);
                record.updated_at = Some(Timestamp::now());
                Ok(true)
            },
        );

    // record_authorization_request_consent (full state machine)
    let s = state.clone();
    mock.expect_record_authorization_request_consent()
        .returning(move |oid, consent_state, decided_at| {
            let mut records = s.records.lock().unwrap();
            let Some(record) = records.get_mut(&oid) else {
                return Ok(false);
            };
            if record.completed_at.is_some() {
                return Ok(false);
            }

            let ClientAuthorizationData::AuthorizationRequest(stored) = &mut record.data else {
                return Ok(false);
            };
            if stored.interaction.consent_state != ConsentState::Pending {
                return Ok(false);
            }

            stored.interaction.consent_state = consent_state;
            stored.interaction.consent_decided_at = Some(decided_at.to_string());
            record.updated_at = Some(Timestamp::now());
            Ok(true)
        });

    mock.expect_has_user_consent()
        .returning(|_user_oid, _client_oid, _requested_scope, _resources| Ok(false));

    // mark_authorization_request_completed
    let s = state.clone();
    mock.expect_mark_authorization_request_completed()
        .returning(move |oid, completed_at| {
            let mut records = s.records.lock().unwrap();
            let Some(record) = records.get_mut(&oid) else {
                return Ok(false);
            };
            if record.completed_at.is_some() {
                return Ok(false);
            }
            record.completed_at = Some(completed_at);
            record.updated_at = Some(Timestamp::now());
            Ok(true)
        });

    // revoke_access_tokens_for_authorization_code
    mock.expect_revoke_access_tokens_for_authorization_code()
        .returning(move |_authorization_code_oid| Ok(()));

    // revoke_if_active
    let s = state.clone();
    mock.expect_revoke_if_active()
        .returning(move |oid, type_, now| {
            let mut records = s.records.lock().unwrap();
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

    mock
}
