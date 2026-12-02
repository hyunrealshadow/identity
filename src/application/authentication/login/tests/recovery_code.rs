use super::*;
use crate::authentication::{
    mfa::{hash_recovery_codes, test_hasher::SaltedHasher},
    password::PasswordHasher,
};
use identity_domain::auth::{AMR_MFA, AMR_RECOVERY_CODE};

/// A password and TOTP account with two stored recovery codes, hashed the
/// way the login service verifies them.
async fn recovery_code_service(
    user: User,
    login: Login,
) -> (LoginService, Arc<TestCredentialRepo>, Vec<String>) {
    let hasher: Arc<dyn PasswordHasher> = Arc::new(SaltedHasher);
    let codes = vec!["ABCD-EFGH".to_owned(), "JKMN-PQRS".to_owned()];
    let password = hasher
        .hash("correct-password", &HashOptions::argon2id(1, 8, 1))
        .unwrap();
    // Recovery codes back up an authenticator; they are not one by themselves.
    let mut credentials = sign_in_credentials(true);
    credentials.retain(|credential| credential.r#type == CredentialType::Otp);
    credentials.push(UserCredential {
        oid: UserCredentialOid(Uuid::new_v4()),
        r#type: CredentialType::Password,
        data: CredentialData::Password(password),
    });
    credentials.extend(
        hash_recovery_codes(&hasher, &codes)
            .await
            .unwrap()
            .into_iter()
            .map(|code| UserCredential {
                oid: UserCredentialOid(Uuid::new_v4()),
                r#type: CredentialType::RecoveryCode,
                data: CredentialData::RecoveryCode(code),
            }),
    );
    let repo = Arc::new(TestCredentialRepo::new(credentials));
    let mut service = sign_in_service(user, vec![login], false);
    service.credential_repo = repo.clone();
    service.password_hasher = hasher;
    (service, repo, codes)
}

fn remaining_codes(repo: &TestCredentialRepo) -> usize {
    repo.credentials
        .lock()
        .unwrap()
        .iter()
        .filter(|credential| credential.r#type == CredentialType::RecoveryCode)
        .count()
}

#[tokio::test]
async fn a_recovery_code_completes_a_multi_factor_sign_in_once() {
    let user = test_user();
    let mut login = test_login(user.oid.into(), 0);
    login.status = LoginStatus::IDENTIFIER_VERIFIED;
    login.requested_acr_values = vec![AuthenticationContextClass::MultiFactor];
    let (service, repo, codes) = recovery_code_service(user, login.clone()).await;

    assert!(matches!(
        service
            .challenge(
                login.oid,
                CredentialType::Password,
                "correct-password",
                SessionContext::default(),
            )
            .await
            .unwrap(),
        ChallengeOutcome::MfaRequired { .. }
    ));
    let wrong = service
        .challenge(
            login.oid,
            CredentialType::RecoveryCode,
            "ABCD-EFGJ",
            SessionContext::default(),
        )
        .await
        .unwrap_err();
    assert_error_code(wrong, AuthErrorCode::InvalidOtp);
    assert_eq!(remaining_codes(&repo), 2);

    // As typed: lower case, a space instead of the dash.
    let typed = codes[0].to_ascii_lowercase().replace('-', " ");
    let outcome = service
        .challenge(
            login.oid,
            CredentialType::RecoveryCode,
            &typed,
            SessionContext::default(),
        )
        .await
        .unwrap();
    let ChallengeOutcome::Authenticated { session, .. } = outcome else {
        panic!("the recovery code completes the second factor");
    };
    assert_eq!(session.acr, Some(AuthenticationContextClass::MultiFactor));
    for method in [AMR_PASSWORD, AMR_RECOVERY_CODE, AMR_MFA] {
        assert!(session.amr.contains(&method.to_owned()), "{method}");
    }
    assert_eq!(remaining_codes(&repo), 1, "the used code is consumed");
}
