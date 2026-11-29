use std::future::Future;

use identity_domain::pagination::{
    Cursor, CursorKind, DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, Page, PageInput, PageItem, PageWindow,
    RawPageArgs, ValidatedPage, VersionedPage, validate_page_arguments,
};
use serde::Serialize;

use super::{
    codec::{decode_cursor, encode_cursors, json_filter_fingerprint},
    policy::{CursorPolicy, map_pagination_error},
};
use crate::{data_protection::DataProtector, error::AppError};

/// Validated query window and scope digest returned by [`prepare_page`].
#[derive(Debug, Clone)]
pub struct PreparedPage<K: CursorKind> {
    scope_fingerprint: String,
    pub window: PageWindow<K::Key>,
}

/// Seal a raw keyset [`Page`] into a protected cursor [`Page`] using `scope_fingerprint`.
pub async fn seal_page<K: CursorPolicy, T>(
    protector: &dyn DataProtector,
    scope_fingerprint: &str,
    page: Page<T, K::Key>,
) -> Result<Page<T, Cursor<K>>, AppError> {
    let keys = page
        .items
        .iter()
        .map(|entry| &entry.cursor)
        .collect::<Vec<_>>();
    let cursors = encode_cursors::<K>(protector, scope_fingerprint, &keys).await?;
    let items = page
        .items
        .into_iter()
        .zip(cursors)
        .map(|(entry, cursor)| PageItem {
            item: entry.item,
            cursor,
        })
        .collect();
    Ok(Page {
        items,
        has_previous_page: page.has_previous_page,
        has_next_page: page.has_next_page,
    })
}

impl<K: CursorPolicy> PreparedPage<K> {
    #[must_use]
    pub fn scope_fingerprint(&self) -> &str {
        &self.scope_fingerprint
    }

    /// Seal repository keyset entries into a [`Page`] with typed protected cursors.
    pub async fn seal<T>(
        &self,
        protector: &dyn DataProtector,
        page: Page<T, K::Key>,
    ) -> Result<Page<T, Cursor<K>>, AppError> {
        seal_page::<K, T>(protector, &self.scope_fingerprint, page).await
    }

    /// Seal a versioned repository page while preserving its snapshot version.
    pub async fn seal_versioned<T, V>(
        &self,
        protector: &dyn DataProtector,
        versioned: VersionedPage<Page<T, K::Key>, V>,
    ) -> Result<VersionedPage<Page<T, Cursor<K>>, V>, AppError> {
        let page = self.seal(protector, versioned.page).await?;
        Ok(VersionedPage {
            page,
            user_version: versioned.user_version,
        })
    }
}

/// Validate [`PageInput`], hash `scope`, and decode any boundary cursors for kind `K`.
pub async fn prepare_page<K: CursorPolicy, S: Serialize>(
    protector: &dyn DataProtector,
    scope: &S,
    input: PageInput,
) -> Result<PreparedPage<K>, AppError> {
    prepare_raw_page::<K, S>(protector, scope, input.as_raw()).await
}

/// Validate raw Relay pagination arguments, hash `scope`, and decode cursors for kind `K`.
pub async fn prepare_raw_page<K: CursorPolicy, S: Serialize>(
    protector: &dyn DataProtector,
    scope: &S,
    raw: RawPageArgs<'_>,
) -> Result<PreparedPage<K>, AppError> {
    let validated = validate_page_arguments(raw, DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE)
        .map_err(|error| map_pagination_error(K::ERRORS, error))?;
    prepare_validated_page::<K, S>(protector, scope, validated).await
}

/// Hash `scope` and decode cursors from an already-validated [`ValidatedPage`].
pub async fn prepare_validated_page<K: CursorPolicy, S: Serialize>(
    protector: &dyn DataProtector,
    scope: &S,
    validated: ValidatedPage<'_>,
) -> Result<PreparedPage<K>, AppError> {
    let scope_fingerprint = json_filter_fingerprint(scope);
    let after = match validated.after {
        Some(token) => Some(decode_cursor::<K>(protector, &scope_fingerprint, token).await?),
        None => None,
    };
    let before = match validated.before {
        Some(token) => Some(decode_cursor::<K>(protector, &scope_fingerprint, token).await?),
        None => None,
    };
    Ok(PreparedPage {
        scope_fingerprint,
        window: PageWindow {
            direction: validated.direction,
            after,
            before,
            limit: validated.limit,
        },
    })
}

/// Execute a standard Relay keyset list query end-to-end: validate pagination,
/// decode boundary cursors, run `fetch`, and seal output cursors.
pub async fn paginate<K, S, T, Fut, F>(
    protector: &dyn DataProtector,
    scope: S,
    input: PageInput,
    fetch: F,
) -> Result<Page<T, Cursor<K>>, AppError>
where
    K: CursorPolicy,
    S: Serialize,
    F: FnOnce(S, PageWindow<K::Key>) -> Fut,
    Fut: Future<Output = Result<Page<T, K::Key>, AppError>>,
{
    let prepared = prepare_page::<K, S>(protector, &scope, input).await?;
    let page = fetch(scope, prepared.window).await?;
    seal_page::<K, T>(protector, &prepared.scope_fingerprint, page).await
}

/// Execute a versioned Relay keyset list query end-to-end.
pub async fn paginate_versioned<K, S, T, V, Fut, F>(
    protector: &dyn DataProtector,
    scope: S,
    input: PageInput,
    fetch: F,
) -> Result<VersionedPage<Page<T, Cursor<K>>, V>, AppError>
where
    K: CursorPolicy,
    S: Serialize,
    F: FnOnce(S, PageWindow<K::Key>) -> Fut,
    Fut: Future<Output = Result<VersionedPage<Page<T, K::Key>, V>, AppError>>,
{
    let prepared = prepare_page::<K, S>(protector, &scope, input).await?;
    let versioned = fetch(scope, prepared.window).await?;
    let page = seal_page::<K, T>(protector, &prepared.scope_fingerprint, versioned.page).await?;
    Ok(VersionedPage {
        page,
        user_version: versioned.user_version,
    })
}
