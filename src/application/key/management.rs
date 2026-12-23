//! Instance key management: the signing keys behind the published JWKS and
//! the symmetric keys that protect sessions, tokens and cursors or compute
//! pseudonyms.
//!
//! Only metadata leaves this module; private and secret material never does.
//!
//! Lifecycle invariants:
//! - A key has one use. Signing keys never decrypt; clients encrypt Request
//!   Objects to separate keys that exist only once an operator adds one.
//! - Rotating replaces a key that is in use with a successor of the same
//!   algorithm. The predecessor retires: it keeps verifying signatures or
//!   decrypting existing payloads until it expires.
//! - Signing keys of several algorithms can be active at once; a client that
//!   asks for an algorithm is served by that key, and the newest key signs for
//!   everyone else. Data protection and pseudonymization keys are never added
//!   by hand.
//! - A signing, data protection or pseudonymization key in use can be revoked only while another
//!   active key of the same use remains. The last request encryption key can
//!   go, which withdraws the feature. Revoking removes the key
//!   from the JWKS, makes payloads protected by it unreadable, or ends the
//!   conversion of its pseudonyms, immediately.

use std::{collections::HashSet, sync::Arc};

use identity_domain::key::{
    AsymmetricKeyAlgorithm, JwaEncryptionAlgorithm, JwaSigningAlgorithm, JwkAlgorithm,
    KEY_LIFETIME, KeyData, KeyOid, KeyRepository, KeyWithMaterial,
    REQUEST_ENCRYPTION_KEY_ALGORITHMS, SetDefaultSigningAlgorithmTransaction,
    generator::{AsymmetricKeyGenerator, AsymmetricKeySpec},
};
pub use identity_domain::key::{
    CreateKeyTransaction, KeyDescriptor as ManagedKeyRecord, KeyFilter as ManagedKeyFilter,
    KeyPageData as ManagedKeyPageData, KeyQuery as ManagedKeyQuery, KeyRotationResult,
    KeyStatus as ManagedKeyStatus, KeyUse as ManagedKeyUse, RevokeKeyTransaction,
    RotateKeyTransaction,
};
use identity_domain::secret::Sealed;
use jiff::Timestamp;
use serde::Serialize;

use super::{
    asymmetric::{CertificateGenerator, KeyJwkGenerator},
    rotation::{KeyRotationMaterialGenerator, successor_material},
    runtime::RuntimeKeyRingProvider,
};
use crate::{
    authorization::ManagementAuthority,
    data_protection::DataProtector,
    error::{AppError, codes::instance},
    observability::{BusinessEvent, EventSink, EventValue, NoopEventSink, error_outcome},
    pagination::{Cursor, Page, PageInput, cursor_kind, paginate},
    secret::SecretSealer,
    setting::{AppSettings, Setting, runtime::RefreshableSetting},
};

const KEY_ORDER_CREATED_AT_DESC: u8 = 1;

#[derive(Serialize)]
struct ManagedKeyCursorFilter {
    key_use: Option<ManagedKeyUseWire>,
    statuses: Vec<ManagedKeyStatusWire>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum ManagedKeyUseWire {
    Signing,
    RequestEncryption,
    DataProtection,
    Pseudonymization,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum ManagedKeyStatusWire {
    Active,
    Retired,
    Expired,
    Revoked,
}

impl From<&ManagedKeyFilter> for ManagedKeyCursorFilter {
    fn from(filter: &ManagedKeyFilter) -> Self {
        Self {
            key_use: filter.key_use.map(|value| match value {
                ManagedKeyUse::Signing => ManagedKeyUseWire::Signing,
                ManagedKeyUse::RequestEncryption => ManagedKeyUseWire::RequestEncryption,
                ManagedKeyUse::DataProtection => ManagedKeyUseWire::DataProtection,
                ManagedKeyUse::Pseudonymization => ManagedKeyUseWire::Pseudonymization,
            }),
            statuses: filter
                .statuses
                .iter()
                .map(|status| match status {
                    ManagedKeyStatus::Active => ManagedKeyStatusWire::Active,
                    ManagedKeyStatus::Retired => ManagedKeyStatusWire::Retired,
                    ManagedKeyStatus::Expired => ManagedKeyStatusWire::Expired,
                    ManagedKeyStatus::Revoked => ManagedKeyStatusWire::Revoked,
                })
                .collect(),
        }
    }
}

/// A record with the facts that depend on this instance's live key ring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedKeyView {
    pub record: ManagedKeyRecord,
    pub status: ManagedKeyStatus,
    /// Whether this key signs new tokens, receives new encrypted requests,
    /// protects new data or makes new pseudonyms right now.
    pub in_use: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ManagedKeyPageRequest {
    pub filter: ManagedKeyFilter,
    pub page: PageInput,
}

pub type ManagedKeyPage = Page<ManagedKeyView, Cursor<cursor_kind::Key>>;

#[derive(Debug, Clone)]
pub struct KeyLifecycleCommand {
    pub key_oid: KeyOid,
    pub client_mutation_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CreateSigningKeyCommand {
    pub algorithm: JwaSigningAlgorithm,
    /// Which key the algorithm signs with when it offers several (EdDSA);
    /// `None` selects its default.
    pub key_algorithm: Option<AsymmetricKeyAlgorithm>,
    pub set_as_default: bool,
    pub client_mutation_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CreateRequestEncryptionKeyCommand {
    /// The JOSE `alg` the key decrypts, its only one.
    pub algorithm: String,
    /// One of [`request_encryption_key_algorithms`] that decrypts `algorithm`.
    pub key_algorithm: AsymmetricKeyAlgorithm,
    pub client_mutation_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SetDefaultSigningAlgorithmCommand {
    pub algorithm: JwaSigningAlgorithm,
    pub client_mutation_id: Option<String>,
}

/// Every algorithm and key a signing key can be added with, in the order
/// offered. EdDSA appears once per Edwards curve.
#[must_use]
pub fn signing_key_algorithms() -> Vec<(JwaSigningAlgorithm, AsymmetricKeyAlgorithm)> {
    JwaSigningAlgorithm::all()
        .iter()
        .flat_map(|algorithm| {
            algorithm
                .key_algorithms()
                .iter()
                .map(|key| (*algorithm, *key))
        })
        .collect()
}

/// Every key a request encryption key can be generated as, in the order
/// offered.
#[must_use]
pub const fn request_encryption_key_algorithms() -> &'static [AsymmetricKeyAlgorithm] {
    REQUEST_ENCRYPTION_KEY_ALGORITHMS
}

pub struct KeyManagementDependencies {
    pub repository: Arc<dyn KeyRepository>,
    pub generator: Arc<dyn KeyRotationMaterialGenerator>,
    pub key_generator: Arc<dyn AsymmetricKeyGenerator>,
    pub jwk_generator: Arc<dyn KeyJwkGenerator>,
    pub certificate_generator: Arc<dyn CertificateGenerator>,
    pub app: Setting<AppSettings>,
    pub runtime_key_ring: Arc<dyn RuntimeKeyRingProvider>,
    pub data_protector: Arc<dyn DataProtector>,
    pub sealer: Arc<SecretSealer>,
}

pub struct KeyManagementService {
    repository: Arc<dyn KeyRepository>,
    generator: Arc<dyn KeyRotationMaterialGenerator>,
    key_generator: Arc<dyn AsymmetricKeyGenerator>,
    jwk_generator: Arc<dyn KeyJwkGenerator>,
    certificate_generator: Arc<dyn CertificateGenerator>,
    app: Setting<AppSettings>,
    runtime_key_ring: Arc<dyn RuntimeKeyRingProvider>,
    settings_refresher: Option<Arc<dyn RefreshableSetting>>,
    data_protector: Arc<dyn DataProtector>,
    sealer: Arc<SecretSealer>,
    events: Arc<dyn EventSink>,
}

impl KeyManagementService {
    #[must_use]
    pub fn new(deps: KeyManagementDependencies) -> Self {
        let KeyManagementDependencies {
            repository,
            generator,
            key_generator,
            jwk_generator,
            certificate_generator,
            app,
            runtime_key_ring,
            data_protector,
            sealer,
        } = deps;
        Self {
            repository,
            generator,
            key_generator,
            jwk_generator,
            certificate_generator,
            app,
            runtime_key_ring,
            settings_refresher: None,
            data_protector,
            sealer,
            events: Arc::new(NoopEventSink),
        }
    }

    #[must_use]
    pub fn with_settings_refresher(mut self, refresher: Arc<dyn RefreshableSetting>) -> Self {
        self.settings_refresher = Some(refresher);
        self
    }

    #[must_use]
    pub fn with_events(mut self, events: Arc<dyn EventSink>) -> Self {
        self.events = events;
        self
    }

    #[must_use]
    pub fn default_signing_algorithm(&self) -> Option<JwaSigningAlgorithm> {
        self.runtime_key_ring
            .current_value()
            .signing_key()
            .map(|key| key.algorithm)
    }

    /// Algorithms with an active signing key, in the order offered.
    #[tracing::instrument(skip_all, name = "key.management.active_signing_algorithms")]
    pub async fn active_signing_algorithms(&self) -> Result<Vec<JwaSigningAlgorithm>, AppError> {
        let active_keys = self.repository.list_active_asymmetric().await?;
        let bindings = self.repository.list_active_jwks().await?;
        let active: HashSet<JwaSigningAlgorithm> = bindings
            .into_iter()
            .filter(|binding| {
                active_keys
                    .iter()
                    .any(|key| key.descriptor.oid == binding.key_oid)
            })
            .filter_map(|binding| match binding.algorithm {
                JwkAlgorithm::Signing(alg) => Some(alg),
                JwkAlgorithm::Encryption(_) => None,
            })
            .collect();
        Ok(JwaSigningAlgorithm::all()
            .iter()
            .copied()
            .filter(|algorithm| active.contains(algorithm))
            .collect())
    }

    fn view(&self, record: ManagedKeyRecord, now: Timestamp) -> ManagedKeyView {
        let ring = self.runtime_key_ring.current_value();
        let in_use = match record.key_use {
            ManagedKeyUse::Signing => ring
                .signing_key()
                .is_some_and(|key| record.key_ids.contains(&key.key_id)),
            // Clients choose among every active key, so each one is in use.
            ManagedKeyUse::RequestEncryption => record.status(now) == ManagedKeyStatus::Active,
            ManagedKeyUse::DataProtection => ring
                .data_protection()
                .encrypting_key(now)
                .is_some_and(|key| key.descriptor.oid == record.oid),
            ManagedKeyUse::Pseudonymization => ring
                .pseudonymization()
                .current()
                .is_some_and(|key| key.descriptor.oid == record.oid),
        };
        ManagedKeyView {
            status: record.status(now),
            in_use,
            record,
        }
    }

    #[tracing::instrument(skip_all, name = "key.management.count")]
    pub async fn count(&self, filter: ManagedKeyFilter) -> Result<u64, AppError> {
        Ok(self
            .repository
            .count(normalize_filter(filter), Timestamp::now())
            .await?)
    }

    #[tracing::instrument(skip_all, name = "key.management.list")]
    pub async fn list(&self, request: ManagedKeyPageRequest) -> Result<ManagedKeyPage, AppError> {
        let filter = normalize_filter(request.filter);
        let cursor_filter = ManagedKeyCursorFilter::from(&filter);
        let now = Timestamp::now();
        let page = paginate::<cursor_kind::Key, _, _, _, _>(
            self.data_protector.as_ref(),
            (KEY_ORDER_CREATED_AT_DESC, cursor_filter),
            request.page,
            |_, window| async move {
                self.repository
                    .list(ManagedKeyQuery {
                        filter,
                        now,
                        window,
                    })
                    .await
                    .map_err(AppError::from)
            },
        )
        .await?;
        Ok(page.map_items(|record| self.view(record, now)))
    }

    #[tracing::instrument(skip_all, name = "key.management.find")]
    pub async fn find(&self, oid: KeyOid) -> Result<Option<ManagedKeyView>, AppError> {
        let record = self.repository.find(oid).await?;
        Ok(record.map(|record| self.view(record, Timestamp::now())))
    }

    /// Add an independent signing key with `algorithm`. It becomes the newest
    /// active signing key; existing keys keep signing for clients that ask for
    /// their algorithm, and the default algorithm changes only on request.
    #[tracing::instrument(skip_all, name = "key.management.create")]
    pub async fn create_signing_key(
        &self,
        authority: &ManagementAuthority,
        command: CreateSigningKeyCommand,
    ) -> Result<ManagedKeyView, AppError> {
        let result = async {
            validate_client_mutation_id(command.client_mutation_id.as_deref())?;
            let algorithm = command.algorithm;
            let key = algorithm
                .key_algorithm_for_new_key(command.key_algorithm)
                .ok_or_else(|| {
                    instance::error::UnsupportedKeyAlgorithm::new(algorithm.as_str())
                        .with_field("key_algorithm")
                })?;
            let mut data = self
                .key_generator
                .generate(&AsymmetricKeySpec::for_signing(algorithm, key))?;
            let now = Timestamp::now();
            if let Some(domain) = &self.app.current().domain {
                data.certificate = Some(self.certificate_generator.generate_self_signed(
                    &data.private_key,
                    domain,
                    &key,
                    now,
                    now + KEY_LIFETIME,
                )?);
            }
            // Each binding receives its own `kid` when stored. The key signs
            // with the chosen algorithm only.
            let jwks = self.jwk_generator.generate_for(
                &data.private_key,
                data.certificate.as_deref(),
                &[algorithm],
            )?;
            let oid = KeyOid::generate();
            let record = self
                .repository
                .create_managed(CreateKeyTransaction {
                    authority: authority.clone(),
                    oid,
                    data: self.seal(oid, KeyData::Asymmetric(data))?,
                    jwks,
                    set_as_default: command.set_as_default.then_some(algorithm),
                    now,
                })
                .await?;
            // Adding a key may store a default, chosen or so far only implied.
            self.refresh_settings().await;
            self.refresh().await;
            Ok(self.view(record, now))
        }
        .await;
        self.emit_created(&result);
        result
    }

    /// Add a key that clients encrypt Request Objects to. Created on demand:
    /// without one, discovery offers no request encryption.
    #[tracing::instrument(skip_all, name = "key.management.create_request_encryption")]
    pub async fn create_request_encryption_key(
        &self,
        authority: &ManagementAuthority,
        command: CreateRequestEncryptionKeyCommand,
    ) -> Result<ManagedKeyView, AppError> {
        let result = async {
            validate_client_mutation_id(command.client_mutation_id.as_deref())?;
            let algorithm = command.key_algorithm;
            if !request_encryption_key_algorithms().contains(&algorithm) {
                return Err(instance::error::UnsupportedKeyAlgorithm::new(
                    algorithm.display_name(),
                )
                .with_field("key_algorithm"));
            }
            // One key, one JWE algorithm: draft-ietf-jose-hpke-encrypt
            // advises against one KEM key in several modes.
            let encryption = command
                .algorithm
                .parse::<JwaEncryptionAlgorithm>()
                .ok()
                .filter(|encryption| algorithm.encryption_algorithms().contains(encryption))
                .ok_or_else(|| {
                    instance::error::UnsupportedKeyAlgorithm::new(command.algorithm.as_str())
                        .with_field("algorithm")
                })?;
            let data = self
                .key_generator
                .generate(&AsymmetricKeySpec::new(algorithm))?;
            let jwks = vec![
                self.jwk_generator
                    .generate_for_encryption(&data.private_key, encryption)?,
            ];
            let now = Timestamp::now();
            let oid = KeyOid::generate();
            let record = self
                .repository
                .create_managed(CreateKeyTransaction {
                    authority: authority.clone(),
                    oid,
                    data: self.seal(oid, KeyData::Asymmetric(data))?,
                    jwks,
                    set_as_default: None,
                    now,
                })
                .await?;
            self.refresh().await;
            Ok(self.view(record, now))
        }
        .await;
        self.emit_created(&result);
        result
    }

    fn seal(&self, oid: KeyOid, data: KeyData) -> Result<Sealed<KeyData>, AppError> {
        self.sealer
            .seal_record(oid.as_uuid(), data)
            .map_err(AppError::internal)
    }

    fn emit_created(&self, result: &Result<ManagedKeyView, AppError>) {
        let mut event = BusinessEvent::business("key.create");
        match result {
            Ok(view) => {
                event = event.outcome("success").attribute(
                    "key_oid",
                    EventValue::Text(view.record.oid.as_uuid().to_string()),
                );
            }
            Err(error) => {
                let (outcome, reason) = error_outcome(error);
                event = event
                    .outcome(outcome)
                    .reason(reason)
                    .attribute("error_code", EventValue::Integer(i64::from(error.code())));
            }
        }
        self.events.emit(event);
    }

    #[tracing::instrument(skip_all, name = "key.management.rotate")]
    pub async fn rotate(
        &self,
        authority: &ManagementAuthority,
        command: KeyLifecycleCommand,
    ) -> Result<(ManagedKeyView, ManagedKeyView), AppError> {
        self.replace(authority, command, false).await
    }

    /// Rotate and revoke the predecessor at once: tokens it signed stop
    /// validating, and data it protected can no longer be read.
    #[tracing::instrument(skip_all, name = "key.management.rotate_and_revoke")]
    pub async fn rotate_and_revoke(
        &self,
        authority: &ManagementAuthority,
        command: KeyLifecycleCommand,
    ) -> Result<(ManagedKeyView, ManagedKeyView), AppError> {
        self.replace(authority, command, true).await
    }

    async fn replace(
        &self,
        authority: &ManagementAuthority,
        command: KeyLifecycleCommand,
        revoke_previous: bool,
    ) -> Result<(ManagedKeyView, ManagedKeyView), AppError> {
        let result = async {
            validate_client_mutation_id(command.client_mutation_id.as_deref())?;
            let previous = self
                .repository
                .find_by_oid(command.key_oid)
                .await?
                .ok_or(instance::error::KeyNotFound)?;
            // The successor serves the same use and publishes the same
            // algorithms, which only `find` knows.
            let previous = KeyWithMaterial {
                descriptor: self
                    .repository
                    .find(command.key_oid)
                    .await?
                    .ok_or(instance::error::KeyNotFound)?,
                data: previous.data,
            };
            // Generation happens outside the transaction; the repository
            // re-checks that the key is still in use before storing it.
            let now = Timestamp::now();
            let material =
                successor_material(self.generator.as_ref(), &self.sealer, &previous, now)?;
            let rotated = self
                .repository
                .rotate(RotateKeyTransaction {
                    authority: authority.clone(),
                    key_oid: command.key_oid,
                    material,
                    revoke_previous,
                    now,
                })
                .await?;
            self.refresh().await;
            Ok((
                self.view(rotated.previous, now),
                self.view(rotated.successor, now),
            ))
        }
        .await;
        let name = if revoke_previous {
            "key.rotate_and_revoke"
        } else {
            "key.rotate"
        };
        self.emit(name, command.key_oid, &result);
        result
    }

    #[tracing::instrument(skip_all, name = "key.management.revoke")]
    pub async fn revoke(
        &self,
        authority: &ManagementAuthority,
        command: KeyLifecycleCommand,
    ) -> Result<ManagedKeyView, AppError> {
        let result = async {
            validate_client_mutation_id(command.client_mutation_id.as_deref())?;
            let now = Timestamp::now();
            let record = self
                .repository
                .revoke_managed(RevokeKeyTransaction {
                    authority: authority.clone(),
                    key_oid: command.key_oid,
                    now,
                })
                .await?;
            self.refresh().await;
            Ok(self.view(record, now))
        }
        .await;
        self.emit("key.revoke", command.key_oid, &result);
        result
    }

    #[tracing::instrument(skip_all, name = "key.management.set_default_signing_algorithm")]
    pub async fn set_default_signing_algorithm(
        &self,
        authority: &ManagementAuthority,
        command: SetDefaultSigningAlgorithmCommand,
    ) -> Result<JwaSigningAlgorithm, AppError> {
        let result = async {
            validate_client_mutation_id(command.client_mutation_id.as_deref())?;
            let now = Timestamp::now();
            let algorithm = self
                .repository
                .set_default_signing_algorithm(SetDefaultSigningAlgorithmTransaction {
                    authority: authority.clone(),
                    algorithm: command.algorithm,
                    now,
                })
                .await?;
            self.refresh_settings().await;
            self.refresh().await;
            Ok(algorithm)
        }
        .await;
        let mut event = BusinessEvent::business("key.default_signing_algorithm.update");
        match &result {
            Ok(algorithm) => {
                event = event
                    .outcome("success")
                    .attribute("algorithm", EventValue::Text(algorithm.as_str().to_owned()));
            }
            Err(error) => {
                let (outcome, reason) = error_outcome(error);
                event = event
                    .outcome(outcome)
                    .reason(reason)
                    .attribute("error_code", EventValue::Integer(i64::from(error.code())));
            }
        }
        self.events.emit(event);
        result
    }

    async fn refresh_settings(&self) {
        if let Some(refresher) = &self.settings_refresher
            && let Err(error) = refresher.refresh_value().await
        {
            tracing::warn!(error = %error, "failed to refresh settings after key default change");
        }
    }

    /// Applies a committed key change on this instance; other instances pick
    /// it up on their next refresh.
    async fn refresh(&self) {
        if let Err(error) = self.runtime_key_ring.refresh_value().await {
            tracing::warn!(error = %error, "failed to refresh key ring after key change");
        }
    }

    fn emit<T>(&self, name: &'static str, oid: KeyOid, result: &Result<T, AppError>) {
        let mut event = BusinessEvent::business(name)
            .attribute("key_oid", EventValue::Text(oid.as_uuid().to_string()));
        match result {
            Ok(_) => event = event.outcome("success"),
            Err(error) => {
                let (outcome, reason) = error_outcome(error);
                event = event
                    .outcome(outcome)
                    .reason(reason)
                    .attribute("error_code", EventValue::Integer(i64::from(error.code())));
            }
        }
        self.events.emit(event);
    }
}

fn normalize_filter(mut filter: ManagedKeyFilter) -> ManagedKeyFilter {
    filter.statuses.sort_by_key(|status| *status as u8);
    filter.statuses.dedup();
    filter
}

fn validate_client_mutation_id(value: Option<&str>) -> Result<(), AppError> {
    crate::authorization::validate_client_mutation_id_with(value, |max| {
        instance::error::InvalidClientMutationId::new(max).with_field("client_mutation_id")
    })
}

#[cfg(test)]
mod tests {
    use jiff::SignedDuration;

    use super::ManagedKeyStatus;

    #[test]
    fn status_prefers_revocation_then_expiry_then_retirement() {
        let now = jiff::Timestamp::now();
        let later = Some(now + SignedDuration::from_hours(24));
        let earlier = Some(now - SignedDuration::from_hours(24));
        assert_eq!(
            ManagedKeyStatus::of(now, later, None, None),
            ManagedKeyStatus::Active
        );
        assert_eq!(
            ManagedKeyStatus::of(now, later, earlier, None),
            ManagedKeyStatus::Retired
        );
        assert_eq!(
            ManagedKeyStatus::of(now, earlier, earlier, None),
            ManagedKeyStatus::Expired
        );
        assert_eq!(
            ManagedKeyStatus::of(now, earlier, earlier, earlier),
            ManagedKeyStatus::Revoked
        );
    }
}
