use identity_domain::authentication::SessionOid;
use identity_web::controllers::shared;
use urlencoding::encode;

use super::*;

async fn op_session_cookie_header(state: &AppState, session_oid: Uuid) -> String {
    let set_cookie = shared::build_session_cookie(state, &[SessionOid::from_uuid(session_oid)])
        .await
        .unwrap();
    set_cookie.split(';').next().unwrap().to_owned()
}

pub(super) fn location(response: &Response) -> &str {
    response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .unwrap()
}

pub(super) fn query_param(location: &str, name: &str) -> Option<String> {
    Url::parse(location)
        .ok()?
        .query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

pub(super) async fn call_continue_with_state(
    login_id: &str,
    state: AppState,
    session_cookie: Option<String>,
) -> Response {
    let app = routes().hoop(inject(state));
    let service = Service::new(app);

    let request = TestClient::get(format!(
        "http://127.0.0.1:5800/oauth2/continue?login_id={login_id}"
    ));
    let request = if let Some(cookie) = session_cookie {
        request.add_header(header::COOKIE, cookie, true)
    } else {
        request
    };

    request.send(&service).await
}

#[tokio::test]
pub(super) async fn continue_without_sessions_redirects_to_login() {
    let (state, protected_login_id) = continue_test_state().await;

    let response = call_continue_with_state(&protected_login_id, state, None).await;
    assert_eq!(response.status_code, Some(StatusCode::SEE_OTHER));
    assert_eq!(
        location(&response),
        format!(
            "https://ui.example.com/login?login_id={}",
            encode(&protected_login_id)
        )
    );
}

#[tokio::test]
pub(super) async fn continue_with_selected_session_and_pending_consent_redirects_to_consent() {
    let (state, protected_login_id, session_oid) = continue_selected_session_state().await;
    let cookie = op_session_cookie_header(&state, session_oid).await;

    let response = call_continue_with_state(&protected_login_id, state, Some(cookie)).await;
    assert_eq!(response.status_code, Some(StatusCode::SEE_OTHER));
    assert!(response.headers().get(header::SET_COOKIE).is_some());
    assert_eq!(
        location(&response),
        format!(
            "https://ui.example.com/consent?login_id={}",
            encode(&protected_login_id)
        )
    );
}

#[tokio::test]
pub(super) async fn continue_without_cookie_or_handoff_refuses_to_mint_cookie_or_approve() {
    let (state, protected_login_id, _) = continue_selected_session_with_fixture(ContinueFixture {
        skip_consent: true,
        ..ContinueFixture::default()
    })
    .await;

    let response = call_continue_with_state(&protected_login_id, state, None).await;
    assert_eq!(response.status_code, Some(StatusCode::SEE_OTHER));
    assert!(response.headers().get(header::SET_COOKIE).is_none());
    assert_eq!(
        location(&response),
        format!(
            "https://ui.example.com/login?login_id={}",
            encode(&protected_login_id)
        )
    );
}

#[tokio::test]
async fn continuation_uses_current_url_language_instead_of_restoring_the_original_hint() {
    for preference in [None, Some("en-US")] {
        let (state, login_id, session_oid) =
            continue_selected_session_with_fixture(ContinueFixture {
                ui_locales: Some(vec!["zh-CN".to_owned()]),
                ..Default::default()
            })
            .await;
        let cookie = op_session_cookie_header(&state, session_oid).await;
        let service = Service::new(routes().hoop(inject(state)));
        let mut uri = format!(
            "http://127.0.0.1:5800/oauth2/continue?login_id={}",
            encode(&login_id)
        );
        if let Some(locale) = preference {
            uri.push_str(&format!("&ui_locales={locale}"));
        }
        let response = TestClient::get(uri)
            .add_header(header::COOKIE, cookie, true)
            .send(&service)
            .await;
        assert_eq!(response.status_code, Some(StatusCode::SEE_OTHER));
        assert_eq!(Url::parse(location(&response)).unwrap().path(), "/consent");
        assert_eq!(
            query_param(location(&response), "ui_locales").as_deref(),
            preference
        );
    }
}

#[tokio::test]
pub(super) async fn continue_with_silent_pending_consent_returns_consent_required() {
    let (state, protected_login_id, session_oid) =
        continue_selected_session_with_prompt_state("none").await;
    let cookie = op_session_cookie_header(&state, session_oid).await;

    let response = call_continue_with_state(&protected_login_id, state, Some(cookie)).await;

    assert_eq!(response.status_code, Some(StatusCode::SEE_OTHER));
    assert_eq!(
        query_param(location(&response), "error").as_deref(),
        Some("consent_required")
    );
    assert_eq!(
        query_param(location(&response), "state").as_deref(),
        Some("state-123")
    );
}

#[tokio::test]
pub(super) async fn continue_with_approved_consent_completes_authorization() {
    let (state, protected_login_id, session_oid) =
        continue_selected_session_with_consent_state(ConsentState::Approved).await;
    let cookie = op_session_cookie_header(&state, session_oid).await;

    let response = call_continue_with_state(&protected_login_id, state, Some(cookie)).await;
    assert_eq!(response.status_code, Some(StatusCode::SEE_OTHER));
    assert_eq!(
        query_param(location(&response), "state").as_deref(),
        Some("state-123")
    );
    assert!(query_param(location(&response), "code").is_some());
}

#[tokio::test]
pub(super) async fn continue_with_denied_consent_returns_access_denied() {
    let (state, protected_login_id, session_oid) =
        continue_selected_session_with_consent_state(ConsentState::Denied).await;
    let cookie = op_session_cookie_header(&state, session_oid).await;

    let app = routes().hoop(inject(state));
    let service = Service::new(app);
    let response = TestClient::get(format!(
        "http://127.0.0.1:5800/oauth2/continue?login_id={protected_login_id}"
    ))
    .add_header(header::COOKIE, cookie, true)
    .add_header(header::ACCEPT_LANGUAGE, "zh-CN", true)
    .send(&service)
    .await;

    assert_eq!(response.status_code, Some(StatusCode::SEE_OTHER));
    assert_eq!(
        query_param(location(&response), "error").as_deref(),
        Some("access_denied")
    );
    assert_eq!(
        query_param(location(&response), "state").as_deref(),
        Some("state-123")
    );
    assert_eq!(
        query_param(location(&response), "error_description").as_deref(),
        Some("授权请求已被拒绝")
    );
}

#[tokio::test]
pub(super) async fn continue_skips_consent_when_client_allows_it() {
    let (state, protected_login_id, session_oid) =
        continue_selected_session_with_fixture(ContinueFixture {
            skip_consent: true,
            ..ContinueFixture::default()
        })
        .await;
    let cookie = op_session_cookie_header(&state, session_oid).await;

    let response = call_continue_with_state(&protected_login_id, state, Some(cookie)).await;

    assert_eq!(response.status_code, Some(StatusCode::SEE_OTHER));
    assert_eq!(
        query_param(location(&response), "state").as_deref(),
        Some("state-123")
    );
    assert!(query_param(location(&response), "code").is_some());
}

#[tokio::test]
pub(super) async fn continue_skips_consent_when_user_previously_approved_requested_scopes() {
    let (state, protected_login_id, session_oid) =
        continue_selected_session_with_fixture(ContinueFixture {
            persisted_consent_scopes: vec!["openid".to_owned(), "profile".to_owned()],
            ..ContinueFixture::default()
        })
        .await;
    let cookie = op_session_cookie_header(&state, session_oid).await;

    let response = call_continue_with_state(&protected_login_id, state, Some(cookie)).await;

    assert_eq!(response.status_code, Some(StatusCode::SEE_OTHER));
    assert_eq!(
        query_param(location(&response), "state").as_deref(),
        Some("state-123")
    );
    assert!(query_param(location(&response), "code").is_some());
}

#[tokio::test]
pub(super) async fn continue_does_not_select_from_browser_session_transport() {
    let session_oid = Uuid::new_v4();
    let user_oid = Uuid::new_v4();
    let (state, protected_login_id, _) = continue_state(ContinueFixture {
        active_session: Some((session_oid, user_oid)),
        ..ContinueFixture::default()
    })
    .await;
    let response = call_continue_with_state(&protected_login_id, state, None).await;

    assert_eq!(response.status_code, Some(StatusCode::SEE_OTHER));
    assert_eq!(
        location(&response),
        format!(
            "https://ui.example.com/login?login_id={}",
            encode(&protected_login_id)
        )
    );
}

#[tokio::test]
pub(super) async fn continue_with_select_account_prompt_redirects_to_login() {
    let (state, protected_login_id, _) =
        continue_selected_session_with_prompt_state("select_account").await;

    let response = call_continue_with_state(&protected_login_id, state, None).await;

    assert_eq!(response.status_code, Some(StatusCode::SEE_OTHER));
    assert_eq!(
        location(&response),
        format!(
            "https://ui.example.com/login?login_id={}",
            encode(&protected_login_id)
        )
    );
}

#[tokio::test]
pub(super) async fn continue_with_silent_request_and_no_session_returns_login_required() {
    let (state, protected_login_id, _) = continue_state(ContinueFixture {
        prompt: Some("none".to_owned()),
        ..ContinueFixture::default()
    })
    .await;

    let response = call_continue_with_state(&protected_login_id, state, None).await;

    assert_eq!(response.status_code, Some(StatusCode::SEE_OTHER));
    assert_eq!(
        query_param(location(&response), "error").as_deref(),
        Some("login_required")
    );
    assert_eq!(
        query_param(location(&response), "state").as_deref(),
        Some("state-123")
    );
}

#[tokio::test]
pub(super) async fn continue_with_expired_session_and_silent_prompt_returns_login_required() {
    let (state, protected_login_id, session_oid) =
        continue_selected_session_with_fixture(ContinueFixture {
            prompt: Some("none".to_owned()),
            max_age: Some(60),
            session_created_at: Some(Timestamp::now() - SignedDuration::from_secs(120)),
            ..ContinueFixture::default()
        })
        .await;
    let cookie = op_session_cookie_header(&state, session_oid).await;

    let response = call_continue_with_state(&protected_login_id, state, Some(cookie)).await;

    assert_eq!(response.status_code, Some(StatusCode::SEE_OTHER));
    assert_eq!(
        query_param(location(&response), "error").as_deref(),
        Some("login_required")
    );
    assert_eq!(
        query_param(location(&response), "state").as_deref(),
        Some("state-123")
    );
}
