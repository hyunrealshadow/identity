//! The secrets a user's credentials hold. Credential rows reference their
//! secrets without a foreign key, so whatever deletes credentials deletes
//! their secrets in the same transaction.

use identity_domain::{secret::SecretOwnerKind, user::CredentialType};
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QuerySelect};
use uuid::Uuid;

use crate::database::{
    entity::user_credential::{Column as UserCredentialColumn, Entity as UserCredentialEntity},
    repository::secret::rows::{self as secret_rows, SecretRowError},
};

/// Deletes the TOTP credentials of the user `user_id` and their seeds.
/// Returns whether there was one.
pub(crate) async fn delete_otp_credentials<C: ConnectionTrait>(
    connection: &C,
    user_id: i64,
) -> Result<bool, SecretRowError> {
    let deleted = UserCredentialEntity::delete_many()
        .filter(UserCredentialColumn::UserId.eq(user_id))
        .filter(UserCredentialColumn::Type.eq(CredentialType::Otp.as_ref()))
        .exec_with_returning(connection)
        .await?
        .into_iter()
        .map(|credential| credential.oid)
        .collect::<Vec<_>>();
    secret_rows::delete_owned_by_many(connection, SecretOwnerKind::UserCredential, &deleted)
        .await?;
    Ok(!deleted.is_empty())
}

/// Deletes the secrets of every credential of the user `user_id`, before the
/// user and, through the cascade, its credentials are deleted.
pub(crate) async fn delete_credential_secrets_of_user<C: ConnectionTrait>(
    connection: &C,
    user_id: i64,
) -> Result<(), SecretRowError> {
    let credentials = UserCredentialEntity::find()
        .select_only()
        .column(UserCredentialColumn::Oid)
        .filter(UserCredentialColumn::UserId.eq(user_id))
        .into_tuple::<Uuid>()
        .all(connection)
        .await?;
    secret_rows::delete_owned_by_many(connection, SecretOwnerKind::UserCredential, &credentials)
        .await?;
    Ok(())
}
