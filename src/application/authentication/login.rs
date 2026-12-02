//! Login interaction orchestration and public authentication use cases.

use super::{
    passkey::PasskeyService,
    password_policy::{BreachedPasswordChecker, UnavailableBreachChecker},
};
use crate::{
    authentication::{password::PasswordHasher, totp::TotpVerifier},
    error::{AppError, codes::auth},
    observability::{EventSink, NoopEventSink},
    setting::{EmailRuntimeSettings, PasswordSettings, SessionSettings, Setting, SignInSettings},
    user::{
        UserOid,
        model::{CredentialType, User},
        repository::UserCredentialRepository,
        security_notification::SecurityNotifier,
    },
};
use identity_domain::{
    audit::AuditFailureReason,
    auth::{
        AuthenticationContextClass, LoginStatus, SessionOid,
        model::{Login, Session},
        repository::{LoginRepository, SessionRepository},
    },
    user::{
        MfaMethod as UserMfaMethod,
        repository::{UserRepository, UserRepositoryError},
    },
};
use jiff::{SignedDuration, Timestamp};
use std::sync::Arc;
use uuid::Uuid;
mod challenge;
mod email;
mod email_delivery;
mod enrollment;
mod otp;
mod passkey;
mod password;
mod password_change;
mod password_reset;
mod recovery_code;
mod registration;
mod session;

#[cfg(test)]
mod tests;

pub use email::{EmailCodeRequest, can_receive_email_code, email_sign_in_available};
pub use email_delivery::{LoginEmailDependencies, LoginEmailSent};
pub use enrollment::{LoginMfaEnrollmentDependencies, LoginPasskeyEnrollment, LoginTotpEnrollment};
pub use password_reset::{
    PasswordResetRequest, can_receive_password_reset, password_reset_available,
};
pub use registration::{
    NewAccount, RegistrationLink, RegistrationOutcome, RegistrationRepository, RegistrationRequest,
    registration_available,
};

// ─── Input/Output Types ──────────────────────────────────────────────────────

/// Result of a password change that also revokes other sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordChangeOutcome {
    pub password_changed: bool,
    pub revoked_other_sessions: u32,
    pub session_revocation_failures: u32,
}

/// Browser sessions and device context supplied by the login transport.
#[derive(Default)]
pub struct SessionContext {
    /// Only sessions presented by this browser may be reused after authentication.
    pub browser_session_oids: Vec<SessionOid>,
    pub device_name: Option<String>,
    pub device_type: Option<String>,
    pub os_name: Option<String>,
    pub os_version: Option<String>,
    pub browser_name: Option<String>,
    pub browser_version: Option<String>,
    pub user_agent: Option<String>,
    pub ip_address: Option<String>,
}

/// Result of a successful identifier step.
pub struct IdentifierResult {
    pub login: Login,
    /// The matched account. `None` while the interaction conceals whether an
    /// account exists (see [`Login::concealed_identifier`]): then nothing of
    /// the account may be shown before the password succeeds.
    pub user: Option<User>,
    pub credential_types: Vec<CredentialType>,
    pub preferred_credential_type: Option<CredentialType>,
}

/// The outcome of a challenge step.
#[derive(Debug)]
pub enum ChallengeOutcome {
    /// The requested class is established — session created or renewed.
    Authenticated { login: Login, session: Box<Session> },
    /// The first factor is established; the client must supply an allowed
    /// second factor before authentication can complete.
    MfaRequired { login: Login },
    /// The established factors fall short of the requested class and the
    /// user has no credential that meets it; authentication completes only by
    /// enrolling one (see [`LoginService::enrollment_methods`]).
    MfaEnrollmentRequired { login: Login },
    /// Every factor is verified, but the account must replace its password
    /// before a session is issued (see
    /// [`LoginService::complete_required_password_change`]).
    PasswordChangeRequired { login: Login },
}

#[derive(Clone, Default)]
pub struct LoginSettings {
    pub password: Setting<PasswordSettings>,
    pub sign_in: Setting<SignInSettings>,
    pub session: Setting<SessionSettings>,
    pub email: EmailRuntimeSettings,
}

// ─── LoginService ────────────────────────────────────────────────────────────

pub struct LoginService {
    user_repo: Arc<dyn UserRepository>,
    credential_repo: Arc<dyn UserCredentialRepository>,
    session_repo: Arc<dyn SessionRepository>,
    login_repo: Arc<dyn LoginRepository>,
    password_hasher: Arc<dyn PasswordHasher>,
    totp_verifier: Arc<dyn TotpVerifier>,
    settings: LoginSettings,
    events: Arc<dyn EventSink>,
    passkeys: Option<Arc<PasskeyService>>,
    mfa_enrollment: Option<LoginMfaEnrollmentDependencies>,
    email: Option<LoginEmailDependencies>,
    registration: Option<Arc<dyn RegistrationRepository>>,
    breach_checker: Arc<dyn BreachedPasswordChecker>,
    notifier: Option<Arc<SecurityNotifier>>,
}

impl LoginService {
    #[must_use]
    pub fn with_breach_checker(mut self, checker: Arc<dyn BreachedPasswordChecker>) -> Self {
        self.breach_checker = checker;
        self
    }
    #[must_use]
    pub fn new(
        user_repo: Arc<dyn UserRepository>,
        credential_repo: Arc<dyn UserCredentialRepository>,
        session_repo: Arc<dyn SessionRepository>,
        login_repo: Arc<dyn LoginRepository>,
        password_hasher: Arc<dyn PasswordHasher>,
        totp_verifier: Arc<dyn TotpVerifier>,
        settings: LoginSettings,
    ) -> Self {
        Self {
            user_repo,
            credential_repo,
            session_repo,
            login_repo,
            password_hasher,
            totp_verifier,
            settings,
            breach_checker: Arc::new(UnavailableBreachChecker),
            passkeys: None,
            mfa_enrollment: None,
            email: None,
            registration: None,
            events: Arc::new(NoopEventSink),
            notifier: None,
        }
    }

    /// Email the account a notice when its password changes or a recovery
    /// code signs it in.
    #[must_use]
    pub fn with_notifier(mut self, notifier: Arc<SecurityNotifier>) -> Self {
        self.notifier = Some(notifier);
        self
    }

    /// Attach the key event and audit sink.
    #[must_use]
    pub fn with_events(mut self, events: Arc<dyn EventSink>) -> Self {
        self.events = events;
        self
    }

    /// Allow an interaction to enroll a credential its requested class needs.
    #[must_use]
    pub fn with_mfa_enrollment(mut self, dependencies: LoginMfaEnrollmentDependencies) -> Self {
        self.mfa_enrollment = Some(dependencies);
        self
    }

    /// Offer email sign-in when the instance turns it on.
    #[must_use]
    pub fn with_email(mut self, dependencies: LoginEmailDependencies) -> Self {
        self.email = Some(dependencies);
        self
    }

    /// Let people without an account create one from the sign-in flow
    /// when the instance turns it on.
    #[must_use]
    pub fn with_registration(mut self, repository: Arc<dyn RegistrationRepository>) -> Self {
        self.registration = Some(repository);
        self
    }

    #[must_use]
    pub fn with_passkeys(mut self, passkeys: Arc<PasskeyService>) -> Self {
        self.passkeys = Some(passkeys);
        self
    }

    pub async fn get(&self, login_oid: Uuid) -> Result<Login, AppError> {
        self.login_repo
            .find_by_oid(login_oid)
            .await?
            .ok_or_else(|| auth::error::InvalidLoginState.into())
    }

    /// Enter the credential phase using established authentication evidence.
    /// The chosen credential, transport and presentation do not determine it.
    #[tracing::instrument(skip_all, name = "authentication.prepare")]
    pub async fn prepare_challenge(&self, login_oid: Uuid) -> Result<Login, AppError> {
        let mut login = self.get(login_oid).await?;
        if login.expires_at <= Timestamp::now() {
            return Ok(login);
        }
        let Some(user_oid) = login.user_oid else {
            return Ok(login);
        };
        let established_by_session =
            login.status == LoginStatus::IDENTIFIER_VERIFIED && login.session_oid.is_some();
        // An enrollment-phase login whose user gained a second factor
        // elsewhere (or whose enrollment was confirmed without completing the
        // session) is challenged with that factor instead.
        let awaiting_enrollment = login.status == LoginStatus::MFA_ENROLLMENT_REQUIRED;
        if !established_by_session && !awaiting_enrollment {
            return Ok(login);
        }
        let credentials = self.credential_types(user_oid.into()).await?;
        let has_second_factor = if awaiting_enrollment {
            // A `phr` enrollment is left only by registering a passkey in
            // this interaction or by asserting an existing one.
            !requires_phishing_resistance(&login)
                && credentials
                    .iter()
                    .any(|kind| matches!(kind, CredentialType::Otp | CredentialType::Passkey))
        } else {
            // An existing session establishes the first factor. A
            // multi-factor request accepts it only when it was a password;
            // otherwise, and without any second factor, the password is asked
            // for so a second factor can follow (or be enrolled after) it.
            credentials.iter().any(|kind| kind.is_second_factor())
                && (!requires_second_factor(&login) || has_combinable_first_factor(&login))
        };
        if has_second_factor {
            self.login_repo
                .update_status(login.oid, LoginStatus::MFA_REQUIRED, None, None)
                .await?;
            login.status = LoginStatus::MFA_REQUIRED;
        }
        Ok(login)
    }

    /// Return the credential types enrolled by the user. The interaction's
    /// phase determines which of these may be offered for a challenge.
    ///
    /// This is also used by the first-party login UI when an authorization
    /// interaction is already bound to an active session. In that case the UI
    /// can offer a fresh second-factor challenge without asking for the
    /// password again.
    pub async fn credential_types(
        &self,
        user_oid: UserOid,
    ) -> Result<Vec<CredentialType>, AppError> {
        let mut credential_types = Vec::new();
        for credential_type in [
            CredentialType::Password,
            CredentialType::Otp,
            CredentialType::RecoveryCode,
        ] {
            if !self
                .credential_repo
                .find_by_user_oid_and_type(user_oid, credential_type)
                .await?
                .is_empty()
            {
                credential_types.push(credential_type);
            }
        }
        if let Some(passkeys) = &self.passkeys
            && !passkeys.list(user_oid).await?.is_empty()
        {
            credential_types.push(CredentialType::Passkey);
        }
        if self.email_sign_in_available()
            && self
                .user_repo
                .find_by_oid(user_oid)
                .await?
                .is_some_and(|user| can_receive_email_code(&user))
        {
            credential_types.push(CredentialType::EmailOtp);
        }
        Ok(credential_types)
    }

    /// Whether the user has an enrolled multi-factor credential (TOTP or
    /// passkey) capable of satisfying a multi-factor authentication requirement.
    pub async fn has_second_factor(&self, user_oid: UserOid) -> Result<bool, AppError> {
        if !self
            .credential_repo
            .find_by_user_oid_and_type(user_oid, CredentialType::Otp)
            .await?
            .is_empty()
        {
            return Ok(true);
        }
        if let Some(passkeys) = &self.passkeys
            && !passkeys.list(user_oid).await?.is_empty()
        {
            return Ok(true);
        }
        Ok(false)
    }

    /// Fetch the user associated with a login by their OID.
    pub async fn get_user(&self, user_oid: UserOid) -> Result<User, AppError> {
        self.user_repo
            .find_by_oid(user_oid)
            .await?
            .ok_or_else(|| auth::error::UserNotFound.into())
    }

    /// Step 1: Verify the identifier (email or username) and bind the
    /// resolved user onto an existing login flow.
    #[tracing::instrument(skip_all, name = "authentication.identify")]
    pub async fn identify(
        &self,
        login_oid: Uuid,
        identifier: &str,
    ) -> Result<IdentifierResult, AppError> {
        let identifier = identifier.trim();
        if identifier.is_empty() {
            return Err(auth::error::IdentifierRequired
                .into_error()
                .with_field("identifier"));
        }

        let login_state = self
            .login_repo
            .find_by_oid(login_oid)
            .await?
            .ok_or(auth::error::InvalidLoginState)?;

        if login_state.status != LoginStatus::CREATED {
            return Err(auth::error::InvalidLoginState.into());
        }

        if !self
            .settings
            .sign_in
            .current()
            .identifier_enumeration_allowed
        {
            return self.identify_concealed(login_oid, identifier).await;
        }

        // Look up user by normalized email or username.
        let user = match self.user_repo.find_by_identifier(identifier).await {
            Ok(user) => user,
            Err(UserRepositoryError::UserNotFound) => {
                self.login_repo
                    .record_identification_failure(
                        login_oid,
                        None,
                        AuditFailureReason::UnknownAccount,
                    )
                    .await?;
                return Err(auth::error::UserNotFound
                    .into_error()
                    .with_field("identifier"));
            }
            Err(error) => return Err(error.into()),
        };

        // Check if user is locked.
        let now = Timestamp::now();
        if user.locked {
            if user.is_effectively_locked(now) {
                self.login_repo
                    .record_identification_failure(
                        login_oid,
                        Some(user.oid.into()),
                        AuditFailureReason::AccountLocked,
                    )
                    .await?;
                return Err(auth::error::UserLocked.into());
            }
            self.user_repo.reset_failed_attempts(user.oid).await?;
        }

        if !user.enabled {
            self.login_repo
                .record_identification_failure(
                    login_oid,
                    Some(user.oid.into()),
                    AuditFailureReason::AccountDisabled,
                )
                .await?;
            return Err(auth::error::UserLocked.into());
        }

        let credential_types = self.credential_types(user.oid).await?;

        // Bind the resolved user onto the existing login record.
        let login = self
            .login_repo
            .bind_user(login_oid, user.oid.into())
            .await?;

        Ok(IdentifierResult {
            preferred_credential_type: preferred_credential_type(
                &login,
                &credential_types,
                user.preferred_mfa_method,
            ),
            credential_types: challenge_credential_types(&login, &credential_types),
            login,
            user: Some(user),
        })
    }

    /// The identifier step when accounts may not be enumerated: every
    /// identifier continues to the password, whether or not it matched an
    /// account that can sign in. Rejections are still audited here; the
    /// account state is disclosed only after a correct password.
    async fn identify_concealed(
        &self,
        login_oid: Uuid,
        identifier: &str,
    ) -> Result<IdentifierResult, AppError> {
        let user = match self.user_repo.find_by_identifier(identifier).await {
            Ok(user) => Some(user),
            Err(UserRepositoryError::UserNotFound) => None,
            Err(error) => return Err(error.into()),
        };
        let now = Timestamp::now();
        let rejection = match &user {
            None => Some(AuditFailureReason::UnknownAccount),
            Some(user) if !user.enabled => Some(AuditFailureReason::AccountDisabled),
            Some(user) if user.is_effectively_locked(now) => {
                Some(AuditFailureReason::AccountLocked)
            }
            Some(_) => None,
        };
        let user_oid = user.as_ref().map(|user| Uuid::from(user.oid));
        if let Some(reason) = rejection {
            self.login_repo
                .record_identification_failure(login_oid, user_oid, reason)
                .await?;
        }
        let login = self
            .login_repo
            .bind_concealed_identifier(login_oid, identifier, user_oid)
            .await?;
        Ok(IdentifierResult {
            preferred_credential_type: Some(CredentialType::Password),
            credential_types: self.concealed_credential_types(&login),
            login,
            user: None,
        })
    }
}

impl LoginService {
    /// The methods offered while an interaction conceals whether an account
    /// exists: the same for every identifier, since offering the account's
    /// own methods would reveal it.
    #[must_use]
    pub fn concealed_credential_types(&self, login: &Login) -> Vec<CredentialType> {
        let mut types = vec![CredentialType::Password];
        if self.email_sign_in_available() && !requires_second_factor(login) {
            types.push(CredentialType::EmailOtp);
        }
        types
    }
}

/// Whether the login requires a multi-factor class.
/// Whether the first factor already satisfied on `login` is one a second
/// factor can combine with into multi-factor authentication. Only a password
/// is: an emailed code or link is not an authenticator (NIST SP 800-63B-4
/// §3.1.3.1), so a code that follows it proves a single factor.
fn has_combinable_first_factor(login: &Login) -> bool {
    login
        .amr
        .iter()
        .any(|method| method == identity_domain::auth::AMR_PASSWORD)
}

/// The methods and class a second factor of kind `method` establishes after
/// the first factor recorded on `login`.
fn second_factor_completion(
    login: &Login,
    method: &str,
) -> (Vec<String>, AuthenticationContextClass) {
    if has_combinable_first_factor(login) {
        (
            combine_amr(login, &[method, identity_domain::auth::AMR_MFA]),
            AuthenticationContextClass::MultiFactor,
        )
    } else {
        (
            combine_amr(login, &[method]),
            AuthenticationContextClass::SingleFactor,
        )
    }
}

fn requires_second_factor(login: &Login) -> bool {
    login
        .required_acr()
        .is_some_and(AuthenticationContextClass::is_multi_factor)
}

/// Whether only a passkey can complete the login. A one-time or recovery code
/// still verifies a second factor, after which the user registers a passkey
/// on this device and authenticates with it.
fn requires_phishing_resistance(login: &Login) -> bool {
    login.required_acr() == Some(AuthenticationContextClass::PhishingResistant)
}

impl LoginService {
    /// The credentials an enrollment-phase login lets the user add, most
    /// recommended first. A `phr` request accepts only a passkey. Otherwise
    /// the user chooses: a passkey is offered first because it is phishing
    /// resistant (NIST SP 800-63B-4 §2.2.2 asks verifiers to encourage it),
    /// then an authenticator app.
    #[must_use]
    pub fn enrollment_methods(&self, login: &Login) -> Vec<CredentialType> {
        if requires_phishing_resistance(login) {
            return vec![CredentialType::Passkey];
        }
        let mut methods = Vec::with_capacity(2);
        if self.passkeys.is_some() {
            methods.push(CredentialType::Passkey);
        }
        methods.push(CredentialType::Otp);
        methods
    }
}

fn can_challenge_second_factor(login: &Login) -> bool {
    login.status == LoginStatus::MFA_REQUIRED
}

/// Methods allowed by the current authentication phase.
#[must_use]
pub fn challenge_credential_types(
    login: &Login,
    credentials: &[CredentialType],
) -> Vec<CredentialType> {
    credentials
        .iter()
        .copied()
        .filter(|kind| match login.status {
            // An emailed code cannot begin a multi-factor authentication.
            LoginStatus::IDENTIFIER_VERIFIED => match kind {
                CredentialType::Password | CredentialType::Passkey => true,
                CredentialType::EmailOtp => !requires_second_factor(login),
                _ => false,
            },
            LoginStatus::MFA_REQUIRED => kind.is_second_factor(),
            _ => false,
        })
        .collect()
}

/// Combine the authentication methods already satisfied on `login` with
/// `additional`, preserving order without duplicates. A login bound to an
/// existing session starts from that session's methods.
fn combine_amr(login: &Login, additional: &[&str]) -> Vec<String> {
    let mut amr = login.amr.clone();
    for method in additional {
        if !amr.iter().any(|existing| existing == method) {
            amr.push((*method).to_owned());
        }
    }
    amr
}

impl LoginService {
    pub(super) fn max_failed_attempts(&self) -> i32 {
        self.settings.sign_in.current().max_failed_attempts_limit()
    }

    pub(super) fn failed_attempt_lock_until(&self) -> Timestamp {
        let sign_in = self.settings.sign_in.current();
        let lock_duration = SignedDuration::try_from(sign_in.lockout_duration())
            .unwrap_or_else(|_| SignedDuration::from_secs(900));
        Timestamp::now() + lock_duration
    }

    pub(super) fn validate_passkey_login(&self, login: &Login) -> Result<(), AppError> {
        validate_passkey_login_with_limit(login, self.max_failed_attempts())
    }
}

fn validate_passkey_login_with_limit(
    login: &Login,
    max_failed_attempts: i32,
) -> Result<(), AppError> {
    if login.expires_at <= Timestamp::now() {
        return Err(auth::error::LoginExpired.into());
    }
    // Passkey options would list the account's credentials.
    if login.concealed_identifier().is_some() {
        return Err(auth::error::InvalidLoginState.into());
    }
    // A `phr` enrollment may still be completed with an existing passkey.
    let enrolling_passkey =
        login.status == LoginStatus::MFA_ENROLLMENT_REQUIRED && requires_phishing_resistance(login);
    if !(enrolling_passkey
        || matches!(
            login.status,
            LoginStatus::IDENTIFIER_VERIFIED | LoginStatus::MFA_REQUIRED
        ))
        || login.user_oid.is_none()
    {
        return Err(auth::error::InvalidLoginState.into());
    }
    if login.failed_attempts >= max_failed_attempts {
        return Err(auth::error::TooManyAttempts.into());
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn validate_passkey_login(login: &Login) -> Result<(), AppError> {
    validate_passkey_login_with_limit(login, SignInSettings::default().max_failed_attempts_limit())
}

/// The user's ordering preference selects a valid path; it never bypasses a factor.
#[must_use]
pub fn preferred_credential_type(
    login: &Login,
    credentials: &[CredentialType],
    preference: UserMfaMethod,
) -> Option<CredentialType> {
    use identity_domain::user::MfaMethod;
    let has = |kind| credentials.contains(&kind);
    if login.user_oid.is_none() || login.expires_at <= Timestamp::now() {
        return None;
    }
    // A request that prefers `phr` is offered an enrolled passkey first,
    // whatever it requires and whatever the user's own preference.
    if login.preferred_acr() == Some(AuthenticationContextClass::PhishingResistant)
        && has(CredentialType::Passkey)
        && matches!(
            login.status,
            LoginStatus::IDENTIFIER_VERIFIED | LoginStatus::MFA_REQUIRED
        )
    {
        return Some(CredentialType::Passkey);
    }
    if login.status == LoginStatus::MFA_REQUIRED {
        if login.session_oid.is_some()
            && preference == MfaMethod::Passkey
            && has(CredentialType::Passkey)
        {
            return Some(CredentialType::Passkey);
        }
        return has(CredentialType::Otp)
            .then_some(CredentialType::Otp)
            .or_else(|| has(CredentialType::Passkey).then_some(CredentialType::Passkey))
            .or_else(|| has(CredentialType::RecoveryCode).then_some(CredentialType::RecoveryCode));
    }
    if login.status != LoginStatus::IDENTIFIER_VERIFIED {
        return None;
    }
    if has(CredentialType::Passkey)
        && (preference == MfaMethod::Passkey || !has(CredentialType::Otp))
    {
        return Some(CredentialType::Passkey);
    }
    if has(CredentialType::Password) {
        return Some(CredentialType::Password);
    }
    has(CredentialType::Passkey)
        .then_some(CredentialType::Passkey)
        .or_else(|| has(CredentialType::EmailOtp).then_some(CredentialType::EmailOtp))
}
