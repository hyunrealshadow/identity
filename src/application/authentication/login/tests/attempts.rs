use super::*;

#[tokio::test]
async fn otp_rejects_when_attempt_limit_already_reached() {
    let max_attempts =
        crate::authentication::settings::SignInSettings::default().max_failed_attempts_limit();
    let user = test_user();
    let login = test_login(user.oid, max_attempts);
    let login_oid = login.oid;
    let login_repo = Arc::new(TestLoginRepo {
        state: Arc::new(Mutex::new(TestLoginRepoState {
            logins: vec![login],
            ..Default::default()
        })),
    });
    let (service, _) = otp_service(Arc::clone(&login_repo), user);

    let error = service
        .challenge(
            login_oid,
            CredentialType::Otp,
            "000000",
            SessionContext {
                browser_session_oids: Vec::new(),
                device_name: None,
                device_type: None,
                os_name: None,
                os_version: None,
                browser_name: None,
                browser_version: None,
                user_agent: None,
                ip_address: None,
            },
        )
        .await
        .expect_err("expected too many attempts");

    assert_error_code(error, AuthErrorCode::TooManyAttempts);
    let state = login_repo.state.lock().unwrap();
    assert_eq!(state.update_status_calls.len(), 1);
    assert_eq!(state.update_status_calls[0].1, LoginStatus::FAILED);
}

#[tokio::test]
async fn otp_invalid_code_returns_invalid_otp_before_limit() {
    let max_attempts =
        crate::authentication::settings::SignInSettings::default().max_failed_attempts_limit();
    let user = test_user();
    let login = test_login(user.oid, max_attempts - 2);
    let login_oid = login.oid;
    let login_repo = Arc::new(TestLoginRepo {
        state: Arc::new(Mutex::new(TestLoginRepoState {
            logins: vec![login],
            ..Default::default()
        })),
    });
    let (service, _) = otp_service(Arc::clone(&login_repo), user);

    let error = service
        .challenge(
            login_oid,
            CredentialType::Otp,
            "000000",
            SessionContext {
                browser_session_oids: Vec::new(),
                device_name: None,
                device_type: None,
                os_name: None,
                os_version: None,
                browser_name: None,
                browser_version: None,
                user_agent: None,
                ip_address: None,
            },
        )
        .await
        .expect_err("expected invalid otp");

    assert_eq!(
        error.validation().expect("credential field error").fields()[0].field(),
        "credential"
    );
    assert_error_code(error, AuthErrorCode::InvalidOtp);
    assert_eq!(
        login_repo.state.lock().unwrap().logins[0].failed_attempts,
        max_attempts - 1
    );
}

#[tokio::test]
async fn otp_last_allowed_failure_returns_too_many_attempts() {
    let user = test_user();
    let login = test_login(user.oid, 2);
    let login_oid = login.oid;
    let login_repo = Arc::new(TestLoginRepo {
        state: Arc::new(Mutex::new(TestLoginRepoState {
            logins: vec![login],
            ..Default::default()
        })),
    });
    let (mut service, _) = otp_service(login_repo.clone(), user);
    service.settings.sign_in = Setting::fixed(crate::authentication::settings::SignInSettings {
        max_failed_attempts: 3,
        ..Default::default()
    });

    let error = service
        .challenge(
            login_oid,
            CredentialType::Otp,
            "000000",
            SessionContext {
                browser_session_oids: Vec::new(),
                device_name: None,
                device_type: None,
                os_name: None,
                os_version: None,
                browser_name: None,
                browser_version: None,
                user_agent: None,
                ip_address: None,
            },
        )
        .await
        .expect_err("expected too many attempts");

    assert_error_code(error, AuthErrorCode::TooManyAttempts);
    let state = login_repo.state.lock().unwrap();
    assert_eq!(state.logins[0].failed_attempts, 3);
    assert_eq!(state.update_status_calls[0].1, LoginStatus::FAILED);
}

#[tokio::test]
async fn otp_failures_across_fresh_logins_lock_the_user() {
    let max_attempts =
        crate::authentication::settings::SignInSettings::default().max_failed_attempts_limit();
    let user = test_user();
    let user_oid = user.oid;
    let logins: Vec<_> = (0..=max_attempts)
        .map(|_| test_login(user_oid, 0))
        .collect();
    let login_oids: Vec<_> = logins.iter().map(|login| login.oid).collect();
    let login_repo = Arc::new(TestLoginRepo {
        state: Arc::new(Mutex::new(TestLoginRepoState {
            logins,
            ..Default::default()
        })),
    });
    let (service, user_state) = otp_service(login_repo, user);

    for login_oid in &login_oids[..usize::try_from(max_attempts - 1).unwrap()] {
        let error = service
            .challenge(
                *login_oid,
                CredentialType::Otp,
                "000000",
                SessionContext {
                    browser_session_oids: Vec::new(),
                    device_name: None,
                    device_type: None,
                    os_name: None,
                    os_version: None,
                    browser_name: None,
                    browser_version: None,
                    user_agent: None,
                    ip_address: None,
                },
            )
            .await
            .expect_err("expected invalid otp");
        assert_eq!(
            error.validation().expect("credential field error").fields()[0].field(),
            "credential"
        );
        assert_error_code(error, AuthErrorCode::InvalidOtp);
    }

    let threshold_index = usize::try_from(max_attempts - 1).unwrap();
    let error = service
        .challenge(
            login_oids[threshold_index],
            CredentialType::Otp,
            "000000",
            SessionContext {
                browser_session_oids: Vec::new(),
                device_name: None,
                device_type: None,
                os_name: None,
                os_version: None,
                browser_name: None,
                browser_version: None,
                user_agent: None,
                ip_address: None,
            },
        )
        .await
        .expect_err("expected threshold failure");
    assert_error_code(error, AuthErrorCode::TooManyAttempts);
    {
        let user = user_state.lock().unwrap();
        assert_eq!(user.failed_attempts, max_attempts);
        assert!(user.locked);
    }

    let error = service
        .challenge(
            login_oids[threshold_index + 1],
            CredentialType::Otp,
            "000000",
            SessionContext {
                browser_session_oids: Vec::new(),
                device_name: None,
                device_type: None,
                os_name: None,
                os_version: None,
                browser_name: None,
                browser_version: None,
                user_agent: None,
                ip_address: None,
            },
        )
        .await
        .expect_err("expected user lock to apply to another login");
    assert_error_code(error, AuthErrorCode::UserLocked);
}

fn unidentified_login() -> Login {
    Login {
        user_oid: None,
        status: LoginStatus::CREATED,
        ..test_login(UserOid::from_uuid(Uuid::nil()), 0)
    }
}

async fn identify_rejection(
    user: User,
    identifier: &str,
) -> (
    AppError,
    Vec<(LoginOid, Option<UserOid>, AuditFailureReason)>,
    LoginOid,
) {
    let login = unidentified_login();
    let login_oid = login.oid;
    let login_repo = Arc::new(TestLoginRepo {
        state: Arc::new(Mutex::new(TestLoginRepoState {
            logins: vec![login],
            ..Default::default()
        })),
    });
    let (service, _) = otp_service(Arc::clone(&login_repo), user);
    let Err(error) = service.identify(login_oid, identifier).await else {
        panic!("expected the identifier to be rejected");
    };
    let failures = login_repo
        .state
        .lock()
        .unwrap()
        .identification_failures
        .clone();
    (error, failures, login_oid)
}

#[tokio::test]
async fn identify_audits_an_unknown_account_without_a_target() {
    let (error, failures, login_oid) = identify_rejection(test_user(), UNKNOWN_IDENTIFIER).await;

    assert_eq!(
        error.validation().expect("identifier field error").fields()[0].field(),
        "identifier"
    );
    assert_error_code(error, AuthErrorCode::UserNotFound);
    assert_eq!(
        failures,
        vec![(login_oid, None, AuditFailureReason::UnknownAccount)]
    );
}

#[tokio::test]
async fn identify_audits_locked_and_disabled_accounts_against_the_account() {
    let locked = User {
        locked: true,
        locked_until: Some(Timestamp::now() + SignedDuration::from_mins(10)),
        ..test_user()
    };
    let locked_oid = locked.oid;
    let (error, failures, login_oid) = identify_rejection(locked, "user").await;
    assert!(error.validation().is_none());
    assert_error_code(error, AuthErrorCode::UserLocked);
    assert_eq!(
        failures,
        vec![(
            login_oid,
            Some(locked_oid),
            AuditFailureReason::AccountLocked
        )]
    );

    let disabled = User {
        enabled: false,
        ..test_user()
    };
    let disabled_oid = disabled.oid;
    let (error, failures, login_oid) = identify_rejection(disabled, "user").await;
    assert_error_code(error, AuthErrorCode::UserLocked);
    assert_eq!(
        failures,
        vec![(
            login_oid,
            Some(disabled_oid),
            AuditFailureReason::AccountDisabled
        )]
    );
}

#[tokio::test]
async fn otp_seed_that_cannot_be_opened_fails_without_counting_as_a_wrong_code() {
    let user = test_user();
    let login = test_login(user.oid, 0);
    let login_oid = login.oid;
    let login_repo = Arc::new(TestLoginRepo {
        state: Arc::new(Mutex::new(TestLoginRepoState {
            logins: vec![login],
            ..Default::default()
        })),
    });
    let (mut service, user_state) = otp_service(Arc::clone(&login_repo), user);
    // The credential references a seed that is not there to be opened.
    service.credential_repo = Arc::new(TestCredentialRepo::new(vec![UserCredential {
        oid: UserCredentialOid::generate(),
        r#type: CredentialType::Otp,
        data: CredentialData::Otp(crate::secret::testing::stored_without_secret(
            OtpCredentialData {
                secret: "secret".to_owned(),
                digits: 6,
                period: 30,
                algorithm: OtpAlgorithm::Sha1,
                last_used_counter: None,
            },
        )),
    }]));

    let error = service
        .challenge(
            login_oid,
            CredentialType::Otp,
            "000000",
            SessionContext {
                browser_session_oids: Vec::new(),
                device_name: None,
                device_type: None,
                os_name: None,
                os_version: None,
                browser_name: None,
                browser_version: None,
                user_agent: None,
                ip_address: None,
            },
        )
        .await
        .expect_err("a seed that cannot be opened fails the sign-in");

    assert_eq!(error.kind(), crate::error::kind::ErrorKind::Internal);
    assert_eq!(
        login_repo.state.lock().unwrap().logins[0].failed_attempts,
        0
    );
    assert_eq!(user_state.lock().unwrap().failed_attempts, 0);
}
