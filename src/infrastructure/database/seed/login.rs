//! Protected Login (account center) OAuth client reconciliation.
//!
//! Installation provisions the client with its redirect URIs and secret. Like
//! the Console, it is system-managed: every start brings its scope ceiling and
//! protocol shape back to what Login needs, so an upgrade or a stray edit never
//! leaves sign-in broken. Redirect URIs and credentials stay as installed.

use identity_domain::audit::AuditAction;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, DatabaseTransaction, EntityTrait,
    QueryFilter, Set, TransactionTrait,
};
use serde_json::json;

use super::{
    console::{ensure_scope_rows, replace_client_scopes},
    oauth_resource::graphql_resource_oid,
    reconcile::record_client_change,
};
use crate::{
    application::{
        error::{AppError, codes::common},
        setting::AppSettings,
    },
    database::{
        entity::{
            client::{Column as ClientColumn, Entity as ClientEntity},
            client_openid_connect,
            client_openid_connect::{
                Column as ClientOpenIdConnectColumn, Entity as ClientOpenIdConnectEntity,
            },
        },
        repository::setting::read_section,
    },
    domain::client::{AccessTokenFormat, GrantType},
    domain::oauth_grant::ResponseType,
    domain::protocol::{ApiScope, claim::StandardScopes},
};

/// Scopes the Login application requests for sign-in and the account center.
pub const LOGIN_SCOPE_NAMES: [&str; 9] = [
    StandardScopes::OPENID,
    StandardScopes::PROFILE,
    StandardScopes::EMAIL,
    StandardScopes::OFFLINE_ACCESS,
    ApiScope::USER_READ,
    ApiScope::USER_WRITE,
    ApiScope::SESSION_READ,
    ApiScope::SESSION_REVOKE,
    ApiScope::PASSWORD_CHANGE,
];

/// The account center keeps its access token in a cookie, which browsers limit
/// to about 4 KB. A post-quantum signed JWT alone exceeds that.
pub const ACCESS_TOKEN_FORMAT: AccessTokenFormat = AccessTokenFormat::Opaque;

/// Reconcile the installed Login client. Does nothing before installation.
pub async fn ensure_login_client(db: &DatabaseConnection) -> Result<(), AppError> {
    let txn = db.begin().await.map_err(AppError::internal)?;
    ensure_login_client_in_transaction(&txn).await?;
    txn.commit().await.map_err(AppError::internal)
}

async fn ensure_login_client_in_transaction(db: &DatabaseTransaction) -> Result<(), AppError> {
    let Some(oid) = read_section::<AppSettings, _>(db).await?.login_client_id else {
        return Ok(());
    };
    let client = ClientEntity::find()
        .filter(ClientColumn::Oid.eq(oid))
        .one(db)
        .await
        .map_err(AppError::internal)?
        .ok_or_else(|| common::error::InternalError.into_error())?;
    if !client.built_in {
        return Err(common::error::Forbidden.into());
    }

    let scope_ids =
        ensure_scope_rows(db, &LOGIN_SCOPE_NAMES, graphql_resource_oid(db).await?).await?;
    let mut changed = replace_client_scopes(db, client.id, &scope_ids).await?;

    let grant_types = json!([
        GrantType::AuthorizationCode.as_str(),
        GrantType::RefreshToken.as_str()
    ]);
    let response_types = json!([ResponseType::Code.to_string()]);
    let access_token_format = json!(ACCESS_TOKEN_FORMAT.as_str());
    if let Some(row) = ClientOpenIdConnectEntity::find()
        .filter(ClientOpenIdConnectColumn::ClientId.eq(client.id))
        .one(db)
        .await
        .map_err(AppError::internal)?
        && (row.grant_types.as_ref() != Some(&grant_types)
            || row.response_types.as_ref() != Some(&response_types)
            || row.settings.get("access_token_format") != Some(&access_token_format))
    {
        let mut settings = row.settings.clone();
        if let Some(settings) = settings.as_object_mut() {
            settings.insert("access_token_format".to_owned(), access_token_format);
        }
        let mut active: client_openid_connect::ActiveModel = row.into();
        active.grant_types = Set(Some(grant_types));
        active.response_types = Set(Some(response_types));
        active.settings = Set(settings);
        active.update(db).await.map_err(AppError::internal)?;
        changed = true;
    }

    if changed {
        record_client_change(db, client.id, oid, AuditAction::ClientUpdate).await?;
    }
    Ok(())
}
