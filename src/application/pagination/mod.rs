//! Shared application-layer Relay pagination, fingerprinting, and strongly-typed
//! protected cursor codecs.

mod codec;
mod engine;
mod policy;

#[cfg(test)]
pub(crate) use codec::forge_envelope_bytes;
pub use codec::{
    CursorCodecError, cursor_fingerprint, decode_cursor, encode_cursors, json_filter_fingerprint,
    protect_json_cursor, protect_json_cursors, sha256_hex, unprotect_json_cursor,
};
pub use engine::{
    PreparedPage, paginate, paginate_versioned, prepare_page, prepare_raw_page,
    prepare_validated_page, seal_page,
};
pub use identity_domain::pagination::{
    AuditCursorKey, Cursor, CursorComparison, CursorKind, DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, Page,
    PageDirection, PageInput, PageItem, PageWindow, PaginationError, RawPageArgs, SortKey, Tie,
    TimestampOidKey, ValidatedPage, VersionedPage, cursor_kind, finalize_keyset_page,
    validate_page_arguments,
};
pub use policy::{CursorPolicy, PageErrorProfile, map_pagination_error};

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use serde::{Deserialize, Serialize};

    use super::*;
    use crate::{
        data_protection::DataProtector,
        error::codes::{graphql, rbac},
    };
    use identity_domain::data_protection::DataProtectionError;

    struct PrefixProtector;

    #[async_trait]
    impl crate::data_protection::DataProtector for PrefixProtector {
        async fn protect(
            &self,
            purpose: &str,
            plaintext: &[u8],
        ) -> Result<String, DataProtectionError> {
            let body = std::str::from_utf8(plaintext).unwrap();
            Ok(format!("{purpose}:{body}"))
        }

        async fn unprotect(
            &self,
            purpose: &str,
            token: &str,
        ) -> Result<Vec<u8>, DataProtectionError> {
            let prefix = format!("{purpose}:");
            let rest = token
                .strip_prefix(&prefix)
                .ok_or(DataProtectionError::InvalidProtectedPayload)?;
            Ok(rest.as_bytes().to_vec())
        }
    }

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct SampleCursor {
        filter: String,
        id: i64,
    }

    #[test]
    fn cursor_fingerprint_is_deterministic_and_sensitive_to_changes() {
        let a = cursor_fingerprint(&("alpha", 1_u8)).unwrap();
        let b = cursor_fingerprint(&("alpha", 1_u8)).unwrap();
        let c = cursor_fingerprint(&("alpha", 2_u8)).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 64);
    }

    #[tokio::test]
    async fn protect_and_unprotect_json_cursors_batch_round_trips() {
        let protector = PrefixProtector;
        let payloads = vec![
            SampleCursor {
                filter: "f1".to_owned(),
                id: 10,
            },
            SampleCursor {
                filter: "f1".to_owned(),
                id: 20,
            },
        ];

        assert!(
            protect_json_cursors::<SampleCursor>(&protector, "cursor:test", &[])
                .await
                .unwrap()
                .is_empty()
        );

        let tokens = protect_json_cursors(&protector, "cursor:test", &payloads)
            .await
            .unwrap();
        assert_eq!(tokens.len(), 2);

        let first: SampleCursor = unprotect_json_cursor(&protector, "cursor:test", &tokens[0])
            .await
            .unwrap();
        assert_eq!(first, payloads[0]);

        let wrong_purpose =
            unprotect_json_cursor::<SampleCursor>(&protector, "cursor:other", &tokens[1]).await;
        assert!(matches!(wrong_purpose, Err(CursorCodecError::Unprotect(_))));

        let empty = unprotect_json_cursor::<SampleCursor>(&protector, "cursor:test", "   ").await;
        assert!(matches!(empty, Err(CursorCodecError::EmptyToken)));
    }

    #[tokio::test]
    async fn typed_cursors_isolate_kinds_scopes_and_key_validation() {
        let protector = PrefixProtector;
        let now =
            jiff::Timestamp::from_microsecond(jiff::Timestamp::now().as_microsecond()).unwrap();
        let client_key = SortKey::created_at_id(now, 42);
        let group_scope = json_filter_fingerprint(&"order:asc");

        let client_tokens =
            encode_cursors::<cursor_kind::Client>(&protector, &group_scope, &[&client_key])
                .await
                .unwrap();

        // Client and Group previously shared numeric kind 9; AEAD purpose isolation rejects crossover.
        let group_err = decode_cursor::<cursor_kind::Group>(
            &protector,
            &group_scope,
            client_tokens[0].as_str(),
        )
        .await
        .unwrap_err();
        assert_eq!(group_err.code(), rbac::RbacErrorCode::InvalidCursor as u32);

        // AccountGroup and Key previously shared numeric kind 13.
        let account_group_tokens =
            encode_cursors::<cursor_kind::AccountGroup>(&protector, &group_scope, &[&client_key])
                .await
                .unwrap();
        let key_err = decode_cursor::<cursor_kind::Key>(
            &protector,
            &group_scope,
            account_group_tokens[0].as_str(),
        )
        .await
        .unwrap_err();
        assert_eq!(key_err.code(), rbac::RbacErrorCode::InvalidCursor as u32);

        // Scope/filter change invalidates an otherwise authentic token.
        let different_scope = json_filter_fingerprint(&"order:desc");
        let scope_err = decode_cursor::<cursor_kind::Client>(
            &protector,
            &different_scope,
            client_tokens[0].as_str(),
        )
        .await
        .unwrap_err();
        assert_eq!(scope_err.code(), rbac::RbacErrorCode::InvalidCursor as u32);

        // Session CursorKind validates `id > 0`.
        let user_scope = json_filter_fingerprint(&uuid::Uuid::new_v4());
        let bad_session_bytes = forge_envelope_bytes(
            &user_scope,
            identity_domain::authentication::repository::SessionSortKey {
                last_active_at: now,
                id: 0,
            },
        );
        let bad_token = protector
            .protect(cursor_kind::Session::PURPOSE, &bad_session_bytes)
            .await
            .unwrap();
        let session_err =
            decode_cursor::<cursor_kind::Session>(&protector, &user_scope, &bad_token)
                .await
                .unwrap_err();
        assert_eq!(
            session_err.code(),
            graphql::GraphqlErrorCode::InvalidCursor as u32
        );
    }

    #[tokio::test]
    async fn paginate_round_trips_sorted_entries_and_cursor_boundaries() {
        let protector = PrefixProtector;
        let now =
            jiff::Timestamp::from_microsecond(jiff::Timestamp::now().as_microsecond()).unwrap();
        let key1 = SortKey::created_at_id(now, 1);
        let key2 = SortKey::created_at_id(now, 2);

        let page1: Page<&str, Cursor<cursor_kind::User>> = paginate(
            &protector,
            ("filter", 1_u8),
            PageInput {
                first: Some(1),
                ..Default::default()
            },
            |_, window| {
                assert_eq!(window.direction, PageDirection::Forward);
                assert_eq!(window.limit, 1);
                assert!(window.after.is_none());
                let k1 = key1.clone();
                let k2 = key2.clone();
                async move {
                    Ok(Page::from_fetched(
                        window.direction,
                        vec![
                            PageItem {
                                cursor: k1,
                                item: "first",
                            },
                            PageItem {
                                cursor: k2,
                                item: "second",
                            },
                        ],
                        window.limit,
                        false,
                        false,
                    ))
                }
            },
        )
        .await
        .unwrap();

        assert_eq!(page1.items.len(), 1);
        assert_eq!(page1.items[0].item, "first");
        assert!(!page1.has_previous_page);
        assert!(page1.has_next_page);

        let after_token = page1.items[0].cursor.clone().into_token();
        let prepared2 = prepare_page::<cursor_kind::User, _>(
            &protector,
            &("filter", 1_u8),
            PageInput {
                first: Some(1),
                after: Some(after_token),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(prepared2.window.after, Some(key1));
    }
}
