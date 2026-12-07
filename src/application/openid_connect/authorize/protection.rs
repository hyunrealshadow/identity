use crate::error::codes::authorize;

use super::*;

impl AuthorizeService {
    pub async fn encrypt_login_id(
        &self,
        login_oid: identity_domain::authentication::LoginOid,
    ) -> Result<String, AppError> {
        self.data_protector
            .protect("login-id", login_oid.as_uuid().as_bytes())
            .await
            .map_err(authorize::error::LoginIdInvalid::map_source())
    }

    pub async fn decrypt_login_id(
        &self,
        protected_login_id: &str,
    ) -> Result<identity_domain::authentication::LoginOid, AppError> {
        let bytes = self
            .data_protector
            .unprotect("login-id", protected_login_id)
            .await
            .map_err(authorize::error::LoginIdInvalid::map_source())?;

        Uuid::from_slice(&bytes)
            .map(identity_domain::authentication::LoginOid::from_uuid)
            .map_err(authorize::error::LoginIdInvalid::map_source())
    }
}
