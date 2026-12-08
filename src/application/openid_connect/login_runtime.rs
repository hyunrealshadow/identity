use std::sync::Arc;

use identity_domain::{
    client::{ClientOid, ClientRepository},
    openid_connect::{LoginRotationPolicy, identifier},
};
use jiff::Timestamp;
use serde::Serialize;

use crate::{
    error::AppError,
    setting::{AppSettings, Setting},
};

#[derive(Debug, Clone, Serialize)]
pub struct RuntimeConfigurationResponse {
    pub version: i64,
    pub oauth_client: OAuthClientRuntimeConfiguration,
    pub refresh_after: u64,
    pub applications: ApplicationOrigins,
}

/// Public origins Login needs; installation client OIDs stay server side.
#[derive(Debug, Clone, Serialize)]
pub struct ApplicationOrigins {
    pub domain: Option<String>,
    pub login_domain: Option<String>,
    pub console_domain: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OAuthClientRuntimeConfiguration {
    pub client_id: String,
    pub client_secret: String,
    pub generation: i64,
    pub expires_at: Timestamp,
}

pub struct LoginRuntimeService {
    repository: Arc<dyn ClientRepository>,
    app: Setting<AppSettings>,
    policy: LoginRotationPolicy,
}

impl LoginRuntimeService {
    #[must_use]
    pub fn new(repository: Arc<dyn ClientRepository>, app: Setting<AppSettings>) -> Self {
        Self {
            repository,
            app,
            policy: LoginRotationPolicy::default(),
        }
    }

    pub async fn runtime_config(&self) -> Result<Option<RuntimeConfigurationResponse>, AppError> {
        let applications = self.app.current();
        let Some(client_oid) = applications.login_client_id else {
            return Ok(None);
        };
        let Some(config) = self
            .repository
            .login_runtime_config(ClientOid::from_uuid(client_oid), Timestamp::now())
            .await
            .map_err(AppError::internal)?
        else {
            return Ok(None);
        };
        let applications = ApplicationOrigins {
            domain: applications.domain.clone(),
            login_domain: applications.login_domain.clone(),
            console_domain: applications.console_domain.clone(),
        };
        Ok(Some(RuntimeConfigurationResponse {
            version: 1,
            oauth_client: OAuthClientRuntimeConfiguration {
                client_id: identifier::client_id(config.client_oid.as_uuid()),
                client_secret: config.client_secret,
                generation: config.generation,
                expires_at: config.secret_expires_at,
            },
            refresh_after: 60,
            applications,
        }))
    }

    pub async fn maintain(&self) -> Result<u64, AppError> {
        self.repository
            .rotate_builtin_if_due(Timestamp::now(), &self.policy)
            .await
            .map_err(AppError::internal)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use identity_domain::{
        client::{ClientOid, ClientRepository, ClientRepositoryError},
        openid_connect::{LoginRotationPolicy, LoginRuntimeConfig},
    };
    use jiff::{SignedDuration, Timestamp};
    use uuid::Uuid;

    use super::LoginRuntimeService;
    use crate::setting::{AppSettings, Setting};

    #[derive(Default)]
    struct RecordingRepository {
        config_ids: Mutex<Vec<ClientOid>>,
        rotation_count: Mutex<u64>,
    }

    #[async_trait::async_trait]
    impl ClientRepository for RecordingRepository {
        async fn find_by_oid(
            &self,
            _oid: ClientOid,
        ) -> Result<Option<identity_domain::client::OpenIdConnectClient>, ClientRepositoryError>
        {
            unimplemented!()
        }

        async fn find_frontchannel_logout_clients_by_session_oid(
            &self,
            _session_oid: identity_domain::authentication::SessionOid,
        ) -> Result<Vec<identity_domain::client::OpenIdConnectClient>, ClientRepositoryError>
        {
            unimplemented!()
        }

        async fn find_backchannel_logout_clients_by_session_oid(
            &self,
            _session_oid: identity_domain::authentication::SessionOid,
        ) -> Result<Vec<identity_domain::client::OpenIdConnectClient>, ClientRepositoryError>
        {
            unimplemented!()
        }

        async fn register(
            &self,
            _registration: identity_domain::client::OpenIdConnectClientRegistration,
        ) -> Result<ClientOid, ClientRepositoryError> {
            unimplemented!()
        }

        async fn update_registration(
            &self,
            _registration: identity_domain::client::OpenIdConnectClientRegistration,
            _token: &str,
            _current_secret: Option<String>,
        ) -> Result<(), ClientRepositoryError> {
            unimplemented!()
        }

        async fn find_by_registration_access_token(
            &self,
            _client_oid: ClientOid,
            _token: &str,
        ) -> Result<Option<identity_domain::client::OpenIdConnectClient>, ClientRepositoryError>
        {
            unimplemented!()
        }

        async fn delete_registration_by_oid(
            &self,
            _client_oid: ClientOid,
        ) -> Result<(), ClientRepositoryError> {
            unimplemented!()
        }

        async fn count_clients(
            &self,
            _filter: identity_domain::client::ClientFilter,
        ) -> Result<u64, ClientRepositoryError> {
            unimplemented!()
        }

        async fn list_clients(
            &self,
            _query: identity_domain::client::ClientQuery,
        ) -> Result<
            identity_domain::pagination::Page<identity_domain::client::OpenIdConnectClient>,
            ClientRepositoryError,
        > {
            unimplemented!()
        }

        async fn find_client(
            &self,
            _oid: ClientOid,
        ) -> Result<Option<identity_domain::client::OpenIdConnectClient>, ClientRepositoryError>
        {
            unimplemented!()
        }

        async fn find_clients(
            &self,
            _oids: Vec<ClientOid>,
        ) -> Result<Vec<identity_domain::client::OpenIdConnectClient>, ClientRepositoryError>
        {
            unimplemented!()
        }

        async fn create_client(
            &self,
            _command: identity_domain::client::CreateClientTransaction,
        ) -> Result<identity_domain::client::OpenIdConnectClient, ClientRepositoryError> {
            unimplemented!()
        }

        async fn update_client(
            &self,
            _command: identity_domain::client::UpdateClientTransaction,
        ) -> Result<identity_domain::client::OpenIdConnectClient, ClientRepositoryError> {
            unimplemented!()
        }

        async fn set_client_enabled(
            &self,
            _command: identity_domain::client::ClientStateTransaction,
            _enabled: bool,
        ) -> Result<identity_domain::client::OpenIdConnectClient, ClientRepositoryError> {
            unimplemented!()
        }

        async fn delete_client(
            &self,
            _command: identity_domain::client::ClientStateTransaction,
        ) -> Result<ClientOid, ClientRepositoryError> {
            unimplemented!()
        }

        async fn login_runtime_config(
            &self,
            client_oid: ClientOid,
            now: Timestamp,
        ) -> Result<Option<LoginRuntimeConfig>, ClientRepositoryError> {
            self.config_ids.lock().unwrap().push(client_oid);
            Ok(Some(LoginRuntimeConfig {
                client_oid,
                client_secret: "login-secret".to_owned(),
                generation: 1,
                secret_expires_at: now + SignedDuration::from_hours(24),
            }))
        }

        async fn rotate_builtin_if_due(
            &self,
            _now: Timestamp,
            _policy: &LoginRotationPolicy,
        ) -> Result<u64, ClientRepositoryError> {
            *self.rotation_count.lock().unwrap() += 1;
            Ok(1)
        }
    }

    fn service(repository: Arc<RecordingRepository>, app: AppSettings) -> LoginRuntimeService {
        LoginRuntimeService::new(repository, Setting::fixed(app))
    }

    #[tokio::test]
    async fn runtime_config_and_rotation_use_the_configured_login_client() {
        let repository = Arc::new(RecordingRepository::default());
        let client_oid = Uuid::new_v4();
        let service = service(
            Arc::clone(&repository),
            AppSettings {
                login_client_id: Some(client_oid),
                ..AppSettings::default()
            },
        );

        let config = service.runtime_config().await.unwrap().unwrap();
        assert_eq!(
            config.oauth_client.client_id,
            identity_domain::openid_connect::identifier::client_id(client_oid)
        );
        assert_eq!(service.maintain().await.unwrap(), 1);
        assert_eq!(
            *repository.config_ids.lock().unwrap(),
            vec![ClientOid::from_uuid(client_oid)]
        );
        assert_eq!(*repository.rotation_count.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn missing_login_client_does_not_block_builtin_rotation() {
        let repository = Arc::new(RecordingRepository::default());
        let service = service(Arc::clone(&repository), AppSettings::default());

        assert!(service.runtime_config().await.unwrap().is_none());
        assert_eq!(service.maintain().await.unwrap(), 1);
        assert!(repository.config_ids.lock().unwrap().is_empty());
        assert_eq!(*repository.rotation_count.lock().unwrap(), 1);
    }
}
