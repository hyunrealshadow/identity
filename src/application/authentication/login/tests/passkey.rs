use super::*;
use crate::authentication::passkey::{PasskeyChallengeOptions, tests};

#[tokio::test]
async fn passkey_completes_mfa_without_password_and_protects_password_fallback() {
    for password_first in [false, true] {
        let user = test_user();
        let user_oid = user.oid;
        let mut login = test_login(user.oid.into(), 0);
        login.status = LoginStatus::IDENTIFIER_VERIFIED;
        let login_oid = login.oid;
        let (passkeys, sign) = tests::enrolled_passkey(user_oid).await;
        let mut service = sign_in_service(user, vec![login], false).with_passkeys(passkeys);
        if password_first {
            // Password alone must not create or renew any session.
            service.session_repo = Arc::new(MockSessionRepository::new());
            assert!(matches!(
                service
                    .challenge(
                        login_oid,
                        CredentialType::Password,
                        "correct-password",
                        SessionContext::default()
                    )
                    .await
                    .unwrap(),
                ChallengeOutcome::MfaRequired { .. }
            ));
        }
        service.session_repo = Arc::new(TestSessionRepo);
        let options = service.passkey_options(login_oid).await.unwrap();
        let result = service
            .challenge(
                login_oid,
                CredentialType::Passkey,
                &sign(&options),
                SessionContext::default(),
            )
            .await
            .unwrap();
        let ChallengeOutcome::Authenticated { session, .. } = result else {
            panic!("passkey must complete phishing-resistant authentication");
        };
        assert_eq!(
            session.acr,
            Some(AuthenticationContextClass::PhishingResistant)
        );
        assert!(session.amr.contains(&"passkey".to_owned()));
        assert_eq!(
            session.amr.contains(&AMR_PASSWORD.to_owned()),
            password_first
        );
    }
}

#[tokio::test]
async fn has_second_factor_reports_otp_and_passkey_enrollment() {
    let user = test_user();
    let user_oid = user.oid;

    let password_only = sign_in_service(user.clone(), Vec::new(), false);
    assert!(!password_only.has_second_factor(user_oid).await.unwrap());

    let with_otp = sign_in_service(user.clone(), Vec::new(), true);
    assert!(with_otp.has_second_factor(user_oid).await.unwrap());

    let (passkeys, _) = tests::enrolled_passkey(user_oid).await;
    let with_passkey = password_only.with_passkeys(passkeys);
    assert!(with_passkey.has_second_factor(user_oid).await.unwrap());
}

#[tokio::test]
async fn only_a_rejected_assertion_counts_as_a_failed_attempt() {
    let user = test_user();
    let user_oid = user.oid;
    let mut login = test_login(user.oid.into(), 0);
    login.status = LoginStatus::IDENTIFIER_VERIFIED;
    let login_oid = login.oid;
    let login_repo = Arc::new(TestLoginRepo {
        state: Arc::new(Mutex::new(TestLoginRepoState {
            logins: vec![login],
            ..Default::default()
        })),
    });
    let (passkeys, _) = tests::enrolled_passkey(user_oid).await;
    let (mut service, _) = otp_service(Arc::clone(&login_repo), user);
    service.credential_repo = Arc::new(TestCredentialRepo::new(sign_in_credentials(false)));
    let service = service.with_passkeys(passkeys);
    let failed_attempts = || login_repo.state.lock().unwrap().logins[0].failed_attempts;
    let assertion = |options: &PasskeyChallengeOptions, credential: serde_json::Value| {
        serde_json::json!({
            "challenge_id": identity_domain::global_id::encode::<
                identity_domain::global_id::kind::PasskeyChallenge,
            >(options.challenge_id),
            "credential": credential,
        })
        .to_string()
    };

    let options = service.passkey_options(login_oid).await.unwrap();
    let error = service
        .challenge(
            login_oid,
            CredentialType::Passkey,
            &assertion(&options, serde_json::json!({ "outage": true })),
            SessionContext::default(),
        )
        .await
        .expect_err("an outage must fail the attempt");
    assert_eq!(error.kind(), crate::error::kind::ErrorKind::Internal);
    assert_eq!(failed_attempts(), 0);

    let options = service.passkey_options(login_oid).await.unwrap();
    service
        .challenge(
            login_oid,
            CredentialType::Passkey,
            &assertion(&options, serde_json::json!({ "uv": false })),
            SessionContext::default(),
        )
        .await
        .expect_err("an unverified assertion must be rejected");
    assert_eq!(failed_attempts(), 1);
}
