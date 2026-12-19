//! Secret rows inside an owner's transaction. Owner repositories lock their
//! own record, then insert, replace and delete its secrets with these, so the
//! owner and its secrets change together or not at all.

use std::collections::BTreeSet;

use identity_domain::secret::{
    KekId, SealedSecret, SecretOwner, SecretOwnerKind, SecretPurpose, SecretRef, SecretScheme,
};
use jiff::Timestamp;
use sea_orm::{
    ActiveValue::{NotSet, Set},
    ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, QueryOrder,
    sea_query::{Expr, ExprTrait},
};
use uuid::Uuid;

use crate::database::{
    entity::secret::{self, Entity as SecretEntity},
    timestamp::DbTimestamp,
};

#[derive(Debug, thiserror::Error)]
pub enum SecretRowError {
    #[error("secret storage failed")]
    Storage(#[from] DbErr),

    /// The row cannot be read as a sealed secret of this version.
    #[error("stored secret {0:?} is malformed")]
    Malformed(SecretRef),

    /// The secret an owner is about to store was sealed for another owner or
    /// purpose.
    #[error("secret {0:?} is not sealed for the owner storing it")]
    SealedForAnother(SecretRef),

    /// The secret to detach is not stored for that owner and purpose.
    #[error("secret {0:?} is not attached to the expected owner")]
    NotAttached(SecretRef),
}

/// Stores `sealed` for `owner`, the record about to reference it, as the
/// secret it holds for `purpose`. Its owner must be written in the same
/// transaction.
pub async fn insert_for<C: ConnectionTrait>(
    connection: &C,
    owner: SecretOwner,
    purpose: SecretPurpose,
    sealed: &SealedSecret,
    now: Timestamp,
) -> Result<(), SecretRowError> {
    if sealed.owner != owner || sealed.purpose != purpose {
        return Err(SecretRowError::SealedForAnother(sealed.reference));
    }
    insert(connection, sealed, now).await
}

/// Stores a sealed secret. Its owner must be written in the same transaction.
pub async fn insert<C: ConnectionTrait>(
    connection: &C,
    sealed: &SealedSecret,
    now: Timestamp,
) -> Result<(), SecretRowError> {
    let now = DbTimestamp::from(now);
    SecretEntity::insert(secret::ActiveModel {
        id: NotSet,
        oid: Set(sealed.reference.as_uuid()),
        owner_kind: Set(sealed.owner.kind.as_ref().to_owned()),
        owner_oid: Set(sealed.owner.oid),
        purpose: Set(sealed.purpose.as_ref().to_owned()),
        scheme: Set(sealed.scheme.as_ref().to_owned()),
        kid: Set(sealed.kid.as_str().to_owned()),
        wrapped_dek: Set(sealed.wrapped_dek.clone()),
        dek_nonce: Set(sealed.dek_nonce.to_vec()),
        nonce: Set(sealed.nonce.to_vec()),
        ciphertext: Set(sealed.ciphertext.clone()),
        created_at: Set(now),
        updated_at: Set(now),
    })
    .exec_without_returning(connection)
    .await?;
    Ok(())
}

/// Deletes the secret an owner no longer references. Only the secret stored
/// for exactly that owner and purpose is deleted; anything else is an error,
/// so a stale or forged reference never removes another owner's secret.
pub async fn delete_detached<C: ConnectionTrait>(
    connection: &C,
    owner: SecretOwner,
    purpose: SecretPurpose,
    reference: SecretRef,
) -> Result<(), SecretRowError> {
    let deleted = SecretEntity::delete_many()
        .filter(secret::Column::Oid.eq(reference.as_uuid()))
        .filter(owned_by(owner))
        .filter(secret::Column::Purpose.eq(purpose.as_ref()))
        .exec(connection)
        .await?;
    if deleted.rows_affected == 1 {
        Ok(())
    } else {
        Err(SecretRowError::NotAttached(reference))
    }
}

/// Stores `sealed` and deletes the secret it replaces, if any, for the same
/// owner and purpose.
pub async fn replace<C: ConnectionTrait>(
    connection: &C,
    sealed: &SealedSecret,
    previous: Option<SecretRef>,
    now: Timestamp,
) -> Result<(), SecretRowError> {
    insert(connection, sealed, now).await?;
    if let Some(previous) = previous {
        delete_detached(connection, sealed.owner, sealed.purpose, previous).await?;
    }
    Ok(())
}

/// Deletes every secret of an owner that is being deleted. Returns how many
/// were removed.
pub async fn delete_owned<C: ConnectionTrait>(
    connection: &C,
    owner: SecretOwner,
) -> Result<u64, SecretRowError> {
    Ok(SecretEntity::delete_many()
        .filter(owned_by(owner))
        .exec(connection)
        .await?
        .rows_affected)
}

/// Deletes every secret of owners of one kind that are being deleted
/// together. Returns how many were removed.
pub async fn delete_owned_by_many<C: ConnectionTrait>(
    connection: &C,
    kind: SecretOwnerKind,
    owners: &[Uuid],
) -> Result<u64, SecretRowError> {
    if owners.is_empty() {
        return Ok(0);
    }
    Ok(SecretEntity::delete_many()
        .filter(secret::Column::OwnerKind.eq(kind.as_ref()))
        .filter(secret::Column::OwnerOid.is_in(owners.iter().copied()))
        .exec(connection)
        .await?
        .rows_affected)
}

/// The stored secrets among `references`, each once, ordered by reference.
pub async fn load_by_references<C: ConnectionTrait>(
    connection: &C,
    references: &[SecretRef],
) -> Result<Vec<SealedSecret>, SecretRowError> {
    let unique: BTreeSet<Uuid> = references.iter().map(SecretRef::as_uuid).collect();
    if unique.is_empty() {
        return Ok(Vec::new());
    }
    SecretEntity::find()
        .filter(secret::Column::Oid.is_in(unique))
        .order_by_asc(secret::Column::Oid)
        .all(connection)
        .await?
        .into_iter()
        .map(decode)
        .collect()
}

/// Every secret stored for owners of one kind, ordered by owner and
/// reference. Callers pick the rows their owners reference; a row no owner
/// references is not theirs to open.
pub async fn load_owned_by_many<C: ConnectionTrait>(
    connection: &C,
    kind: SecretOwnerKind,
    owners: &[Uuid],
) -> Result<Vec<SealedSecret>, SecretRowError> {
    if owners.is_empty() {
        return Ok(Vec::new());
    }
    SecretEntity::find()
        .filter(secret::Column::OwnerKind.eq(kind.as_ref()))
        .filter(secret::Column::OwnerOid.is_in(owners.iter().copied()))
        .order_by_asc(secret::Column::OwnerOid)
        .order_by_asc(secret::Column::Oid)
        .all(connection)
        .await?
        .into_iter()
        .map(decode)
        .collect()
}

/// Joins each owner row of `Owner` to the secrets stored for it with
/// `purpose`, matching the owner's `oid` column. An owner keeps one reference
/// per purpose; callers pick the joined row whose oid is that reference.
pub fn held_for<Owner: EntityTrait>(
    owner_oid: Owner::Column,
    kind: SecretOwnerKind,
    purpose: SecretPurpose,
) -> sea_orm::RelationDef {
    Owner::belongs_to(SecretEntity)
        .from(owner_oid)
        .to(secret::Column::OwnerOid)
        .on_condition(move |_, secret_table| {
            sea_orm::Condition::all()
                .add(Expr::col((secret_table.clone(), secret::Column::OwnerKind)).eq(kind.as_ref()))
                .add(Expr::col((secret_table, secret::Column::Purpose)).eq(purpose.as_ref()))
        })
        .into()
}

/// Joins each owner row of `Owner` to every secret stored for it, whatever
/// its purpose, matching the owner's `oid` column.
pub fn all_held_for<Owner: EntityTrait>(
    owner_oid: Owner::Column,
    kind: SecretOwnerKind,
) -> sea_orm::RelationDef {
    Owner::belongs_to(SecretEntity)
        .from(owner_oid)
        .to(secret::Column::OwnerOid)
        .on_condition(move |_, secret_table| {
            sea_orm::Condition::all()
                .add(Expr::col((secret_table, secret::Column::OwnerKind)).eq(kind.as_ref()))
        })
        .into()
}

fn owned_by(owner: SecretOwner) -> sea_orm::Condition {
    sea_orm::Condition::all()
        .add(secret::Column::OwnerKind.eq(owner.kind.as_ref()))
        .add(secret::Column::OwnerOid.eq(owner.oid))
}

/// Reads a stored row as a sealed secret.
pub fn decode(row: secret::Model) -> Result<SealedSecret, SecretRowError> {
    let reference = SecretRef::from_uuid(row.oid);
    let malformed = |_| SecretRowError::Malformed(reference);
    Ok(SealedSecret {
        reference,
        owner: SecretOwner::new(row.owner_kind.parse().map_err(malformed)?, row.owner_oid),
        purpose: row.purpose.parse().map_err(malformed)?,
        scheme: row.scheme.parse::<SecretScheme>().map_err(malformed)?,
        kid: KekId::new(row.kid).map_err(|_| SecretRowError::Malformed(reference))?,
        wrapped_dek: row.wrapped_dek,
        dek_nonce: row
            .dek_nonce
            .try_into()
            .map_err(|_| SecretRowError::Malformed(reference))?,
        nonce: row
            .nonce
            .try_into()
            .map_err(|_| SecretRowError::Malformed(reference))?,
        ciphertext: row.ciphertext,
    })
}
