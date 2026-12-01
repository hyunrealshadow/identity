//! OpenID Connect UserInfo, logout, and session management routes.
use http::{StatusCode, header::HeaderName};
use identity_boot::test_app_state_with_mock_settings;
use identity_web::controllers::openid::routes;
use salvo::{
    Service,
    affix_state::inject,
    test::{ResponseExt, TestClient},
};

#[tokio::test]
async fn check_session_iframe_renders_post_message_script() {
    let app = routes().hoop(inject(test_app_state_with_mock_settings().await));
    let service = Service::new(app);

    let mut response = TestClient::get("http://127.0.0.1:5800/openid/check_session")
        .send(&service)
        .await;

    assert_eq!(response.status_code, Some(StatusCode::OK));
    assert!(
        response
            .headers()
            .get(HeaderName::from_static("content-security-policy"))
            .and_then(|value| value.to_str().ok())
            .is_some_and(|v| v.contains("script-src 'nonce-")),
        "CSP header should use nonce-based script-src"
    );
    let body = response.take_string().await.unwrap();
    assert!(
        body.contains("window.addEventListener(\"message\""),
        "{body}"
    );
    assert!(body.contains("postMessage"), "{body}");
    assert!(body.contains("opBrowserState"), "{body}");
    assert!(body.contains("\"unchanged\""), "{body}");
    assert!(body.contains("\"changed\""), "{body}");
}
#[tokio::test]
async fn logout_route_renders_logged_out_page_without_redirect() {
    let app = routes().hoop(inject(test_app_state_with_mock_settings().await));
    let service = Service::new(app);

    let response = TestClient::get("http://127.0.0.1:5800/openid/logout")
        .send(&service)
        .await;

    assert_eq!(response.status_code, Some(StatusCode::OK));
}

#[test]
fn logout_template_does_not_interpolate_redirect_uri_into_script() {
    let state_dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/views/openid/logout.html");
    let template = std::fs::read_to_string(state_dir).unwrap();
    assert!(!template.contains("post_logout_redirect_uri | safe"));
    assert!(template.contains("document.getElementById(\"continue-link\")"));
}

#[tokio::test]
async fn session_cookie_and_oidc_sid_purposes_are_isolated() {
    use identity_domain::auth::SessionOid;
    use identity_web::controllers::shared::{
        protect_oidc_sid, protect_session_id, unprotect_oidc_sid, unprotect_session_id,
    };

    let (ctx, _, _) = crate::oauth2::consent::fixtures::consent_test_state().await;
    let oid = SessionOid(uuid::Uuid::new_v4());
    let cookie_handle = protect_session_id(&ctx, oid).await.unwrap();
    let oidc_sid = protect_oidc_sid(&ctx, oid).await.unwrap();

    assert!(unprotect_session_id(&ctx, &oidc_sid).await.is_err());
    assert!(unprotect_oidc_sid(&ctx, &cookie_handle).await.is_err());
    assert_eq!(
        unprotect_session_id(&ctx, &cookie_handle).await.unwrap(),
        oid
    );
    assert_eq!(unprotect_oidc_sid(&ctx, &oidc_sid).await.unwrap(), oid);
}
