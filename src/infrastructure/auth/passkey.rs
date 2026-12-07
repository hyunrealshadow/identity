//! WebAuthn SDK adapter. No SDK types cross the application boundary.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use identity_application::{
    auth::passkey::{
        CeremonyState, PasskeyAuthenticator, PasskeyCeremony, VerifiedPasskey,
        WebAuthnClientResponse, WebAuthnPublicKeyOptions,
    },
    error::{AppError, codes::auth},
    setting::{AppSettings, Setting},
    user::{OpaquePasskeyKey, PasskeyCredentialId, PasskeyRecord, UserOid},
};
use serde::Serialize;
use webauthn_rs::prelude::*;

pub struct WebAuthnAuthenticator {
    app: Setting<AppSettings>,
}

impl WebAuthnAuthenticator {
    pub fn new(app: Setting<AppSettings>) -> Self {
        Self { app }
    }

    fn webauthn(&self) -> Result<Webauthn, AppError> {
        let app = self.app.current();
        let origin = app.login_domain.as_deref().ok_or_else(invalid)?;
        let origin = Url::parse(origin).map_err(AppError::internal)?;
        let rp = origin.host_str().ok_or_else(invalid)?;
        WebauthnBuilder::new(rp, &origin)
            .map_err(AppError::internal)?
            .rp_name("Identity")
            .build()
            .map_err(AppError::internal)
    }
}

fn keys(credentials: &[PasskeyRecord]) -> Result<Vec<Passkey>, AppError> {
    credentials
        .iter()
        .map(|credential| {
            serde_json::from_slice(credential.key.as_bytes()).map_err(AppError::internal)
        })
        .collect()
}

fn ceremony<O: Serialize, S: Serialize>(options: O, state: S) -> Result<PasskeyCeremony, AppError> {
    let options = serde_json::to_value(options).map_err(AppError::internal)?;
    let public_key = options.get("publicKey").ok_or_else(invalid)?;
    let public_key_json = serde_json::to_string(public_key).map_err(AppError::internal)?;
    let state_bytes = serde_json::to_vec(&state).map_err(AppError::internal)?;
    Ok(PasskeyCeremony {
        public_key: WebAuthnPublicKeyOptions::new(public_key_json),
        state: CeremonyState::new(state_bytes),
    })
}

fn invalid() -> AppError {
    auth::error::InvalidCredential.into_error()
}

impl PasskeyAuthenticator for WebAuthnAuthenticator {
    fn start_registration(
        &self,
        user: UserOid,
        username: &str,
        excluded: &[PasskeyCredentialId],
    ) -> Result<PasskeyCeremony, AppError> {
        let excluded: Vec<CredentialID> = excluded
            .iter()
            .map(|id| {
                URL_SAFE_NO_PAD
                    .decode(id.as_str().as_bytes())
                    .map(CredentialID::from)
                    .map_err(AppError::internal)
            })
            .collect::<Result<_, _>>()?;
        let (options, state) = self
            .webauthn()?
            .start_passkey_registration(user.as_uuid(), username, username, Some(excluded))
            .map_err(AppError::internal)?;
        ceremony(options, state)
    }

    fn finish_registration(
        &self,
        state: CeremonyState,
        credential: WebAuthnClientResponse,
    ) -> Result<VerifiedPasskey, AppError> {
        let state: PasskeyRegistration =
            serde_json::from_slice(state.as_bytes()).map_err(AppError::internal)?;
        let credential: RegisterPublicKeyCredential =
            serde_json::from_str(credential.as_str()).map_err(|_| invalid())?;
        let key = self
            .webauthn()?
            .finish_passkey_registration(&credential, &state)
            .map_err(|_| invalid())?;
        let credential_id = PasskeyCredentialId::new(URL_SAFE_NO_PAD.encode(key.cred_id()))
            .map_err(|_| invalid())?;
        let key_bytes = serde_json::to_vec(&key).map_err(AppError::internal)?;
        Ok(VerifiedPasskey {
            credential_id,
            key: OpaquePasskeyKey::new(key_bytes),
            user_verified: true,
        })
    }

    fn start_authentication(
        &self,
        credentials: &[PasskeyRecord],
    ) -> Result<PasskeyCeremony, AppError> {
        let (options, state) = self
            .webauthn()?
            .start_passkey_authentication(&keys(credentials)?)
            .map_err(|_| invalid())?;
        ceremony(options, state)
    }

    fn finish_authentication(
        &self,
        state: CeremonyState,
        credential: WebAuthnClientResponse,
        credentials: &[PasskeyRecord],
    ) -> Result<VerifiedPasskey, AppError> {
        let state: PasskeyAuthentication =
            serde_json::from_slice(state.as_bytes()).map_err(AppError::internal)?;
        let credential: PublicKeyCredential =
            serde_json::from_str(credential.as_str()).map_err(|_| invalid())?;
        let result = self
            .webauthn()?
            .finish_passkey_authentication(&credential, &state)
            .map_err(|_| invalid())?;
        let mut key = keys(credentials)?
            .into_iter()
            .find(|key| key.cred_id() == result.cred_id())
            .ok_or_else(invalid)?;
        key.update_credential(&result).ok_or_else(invalid)?;
        let credential_id = PasskeyCredentialId::new(URL_SAFE_NO_PAD.encode(result.cred_id()))
            .map_err(|_| invalid())?;
        let key_bytes = serde_json::to_vec(&key).map_err(AppError::internal)?;
        Ok(VerifiedPasskey {
            credential_id,
            key: OpaquePasskeyKey::new(key_bytes),
            user_verified: result.user_verified(),
        })
    }
}

#[cfg(test)]
pub(crate) mod tests;
