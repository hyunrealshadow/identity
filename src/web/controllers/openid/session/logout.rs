use http::{HeaderMap, HeaderValue, StatusCode, header::HeaderName};
use identity_application::openid_connect::logout::{
    FrontChannelLogoutNotification, LogoutOutcome, RpInitiatedLogout, RpInitiatedLogoutRequest,
};
use identity_domain::authentication::SessionOid;
use identity_infrastructure::AppState;

use crate::views::render::render_view;
use salvo::{Depot, Request, Response, handler, handler::HoopedHandler};
use serde::Deserialize;
use url::Url;

use crate::controllers::oauth2::pipeline::{Endpoint, Extract, take};
use crate::{
    controllers::{
        response::{
            WebError, WebResult, app_state, append_set_cookie, redirect_to_response,
            render_app_error, render_html,
        },
        shared::{
            ActiveSessionEntry, SessionCookieEntry, build_session_cookie_from_protected_ids,
            generate_csp_nonce, load_op_active_session_entries, parse_oidc_sid,
            parse_op_session_cookie, session_cookie_max_age_secs,
        },
    },
    views::openid::{FrontChannelNotificationView, LogoutPageData},
};

#[derive(Debug, Deserialize)]
struct LogoutParams {
    id_token_hint: Option<String>,
    logout_hint: Option<String>,
    client_id: Option<String>,
    post_logout_redirect_uri: Option<String>,
    state: Option<String>,
    ui_locales: Option<String>,
}

impl From<LogoutParams> for RpInitiatedLogoutRequest {
    fn from(value: LogoutParams) -> Self {
        Self {
            id_token_hint: value.id_token_hint,
            logout_hint: value.logout_hint,
            client_id: value.client_id,
            post_logout_redirect_uri: value.post_logout_redirect_uri,
            state: value.state,
            ui_locales: value.ui_locales,
            session_oid: None,
            protected_session_id: None,
        }
    }
}

pub fn session_cookie_without(
    entries: &[SessionCookieEntry],
    revoked: SessionOid,
    max_age_secs: u64,
) -> String {
    let remaining = entries
        .iter()
        .filter(|entry| entry.session_oid != revoked)
        .map(|entry| entry.protected_session_id.clone())
        .collect::<Vec<_>>();
    build_session_cookie_from_protected_ids(&remaining, max_age_secs)
}

pub async fn redirect_or_page_response(
    ctx: &AppState,
    headers: &HeaderMap,
    outcome: LogoutOutcome,
    set_cookie: Option<String>,
) -> Response {
    let mut response = match outcome {
        LogoutOutcome::Redirect { redirect_uri } => redirect_to_response(redirect_uri.as_str()),
        _ => render_logout_page(ctx, headers, outcome, None).await,
    };

    if let Some(cookie) = set_cookie {
        append_set_cookie(&mut response, &cookie);
    }

    response
}

fn signed_out_title(ctx: &AppState, headers: &HeaderMap) -> String {
    let locale = identity_infrastructure::i18n::resolve_locale_from_headers(headers);
    let translated = ctx.resources().i18n().t(&locale, "page-signed-out");
    if translated == "page-signed-out" {
        "Signed out".to_owned()
    } else {
        translated
    }
}

pub(super) async fn render_logout_page(
    ctx: &AppState,
    headers: &HeaderMap,
    outcome: LogoutOutcome,
    set_cookie: Option<String>,
) -> Response {
    let nonce = generate_csp_nonce();
    let title = signed_out_title(ctx, headers);
    let (data, csp) = match outcome {
        LogoutOutcome::FrontChannel {
            notifications,
            post_logout_redirect_uri,
        } => {
            let data = LogoutPageData {
                title,
                frontchannel_notifications: notifications
                    .iter()
                    .map(|n| FrontChannelNotificationView {
                        logout_uri: n.logout_uri.to_string(),
                    })
                    .collect(),
                post_logout_redirect_uri: post_logout_redirect_uri.map(|u| u.to_string()),
                nonce: nonce.clone(),
            };
            let csp = frontchannel_logout_content_security_policy(&notifications, &nonce);
            (data, Some(csp))
        }
        LogoutOutcome::LoggedOut => (
            LogoutPageData {
                title,
                frontchannel_notifications: vec![],
                post_logout_redirect_uri: None,
                nonce,
            },
            None,
        ),
        LogoutOutcome::Redirect { redirect_uri } => {
            let mut response = redirect_to_response(redirect_uri.as_str());
            if let Some(cookie) = set_cookie {
                append_set_cookie(&mut response, &cookie);
            }
            return response;
        }
    };

    let mut response = Response::new();
    match render_view(ctx, headers, "openid/logout.html", data) {
        Ok(body) => render_html(&mut response, StatusCode::OK, body),
        Err(error) => render_app_error(&mut response, headers, ctx, error),
    }
    if let Some(csp) = csp {
        response
            .headers_mut()
            .insert(HeaderName::from_static("content-security-policy"), csp);
    }
    if let Some(cookie) = set_cookie {
        append_set_cookie(&mut response, &cookie);
    }
    response
}

fn frontchannel_logout_content_security_policy(
    notifications: &[FrontChannelLogoutNotification],
    nonce: &str,
) -> HeaderValue {
    let frame_sources = notifications
        .iter()
        .filter_map(|notification| csp_origin_source(&notification.logout_uri))
        .collect::<Vec<_>>();

    let frame_src = if frame_sources.is_empty() {
        "'none'".to_owned()
    } else {
        frame_sources.join(" ")
    };

    HeaderValue::from_str(&format!(
        "default-src 'none'; frame-src {frame_src}; script-src 'nonce-{nonce}'; base-uri 'none'; form-action 'none'"
    ))
    .unwrap_or_else(|_| HeaderValue::from_static("default-src 'none'"))
}

fn csp_origin_source(uri: &Url) -> Option<String> {
    let host = uri.host_str()?;
    let mut origin = format!("{}://{}", uri.scheme(), host);
    if let Some(port) = uri.port() {
        origin.push(':');
        origin.push_str(&port.to_string());
    }
    Some(origin)
}

/// Which remembered browser session a logout request ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogoutTarget {
    /// No hint: the browser's current (first active) session.
    Current,
    /// A hint: only the session its `sid` names, if still active.
    Hinted(Option<SessionOid>),
}

/// A hint that names a session which is no longer remembered, or that carries
/// no session at all, ends nothing: another remembered account must never be
/// signed out on its behalf.
fn session_for_logout(
    entries: &[ActiveSessionEntry],
    target: LogoutTarget,
) -> Option<&ActiveSessionEntry> {
    match target {
        LogoutTarget::Current => entries.first(),
        LogoutTarget::Hinted(Some(session_oid)) => entries
            .iter()
            .find(|entry| entry.session.session_oid == session_oid),
        LogoutTarget::Hinted(None) => None,
    }
}

/// `logout_hint` may carry the `sid` of the session to end. It only picks among
/// the sessions this browser already presents, so it needs no signature. Any
/// other value, such as a sign-in name, says nothing about a session.
fn hinted_session(logout_hint: Option<&str>) -> LogoutTarget {
    match logout_hint.and_then(parse_oidc_sid) {
        Some(session_oid) => LogoutTarget::Hinted(Some(session_oid)),
        None => LogoutTarget::Current,
    }
}

struct LogoutContext {
    request: RpInitiatedLogoutRequest,
    session_entries: Vec<SessionCookieEntry>,
    session_to_revoke: Option<(SessionOid, String)>,
}

struct LogoutResponse {
    outcome: LogoutOutcome,
    set_cookie: Option<String>,
}

pub fn get_endpoint() -> HoopedHandler {
    Endpoint::new("logout")
        .action("parse_query", Extract::<LogoutParams, WebError>::query())
        .action("load_session", load_session)
        .action("logout", execute_logout)
        .finish("respond", respond)
}

pub fn post_endpoint() -> HoopedHandler {
    Endpoint::new("logout")
        .action("parse_form", Extract::<LogoutParams, WebError>::form())
        .action("load_session", load_session)
        .action("logout", execute_logout)
        .finish("respond", respond)
}

#[handler]
async fn load_session(depot: &mut Depot, req: &mut Request) -> WebResult<()> {
    let params: LogoutParams = take(depot)?;
    let ctx = app_state(depot)?;
    let headers = req.headers().clone();
    let session_entries = parse_op_session_cookie(&ctx, &headers).await;
    let active_entries = load_op_active_session_entries(&ctx, &headers).await?;
    let hinted = match params.id_token_hint.as_deref() {
        Some(raw) => {
            let sid = ctx
                .services()
                .oidc_logout()
                .id_token_hint_session_id(raw)
                .await?;
            let session_oid = match sid {
                Some(sid) => parse_oidc_sid(&sid),
                None => None,
            };
            LogoutTarget::Hinted(session_oid)
        }
        None => hinted_session(params.logout_hint.as_deref()),
    };
    let session_to_revoke = session_for_logout(&active_entries, hinted).map(|entry| {
        (
            entry.session.session_oid,
            entry.protected_session_id.clone(),
        )
    });

    let mut request: RpInitiatedLogoutRequest = params.into();
    request.session_oid = session_to_revoke.as_ref().map(|(oid, _)| *oid);
    request.protected_session_id = session_to_revoke
        .as_ref()
        .map(|(oid, _)| identity_domain::protocol::identifier::session_id(*oid));

    depot.insert_typed(LogoutContext {
        request,
        session_entries,
        session_to_revoke,
    });
    Ok(())
}

#[handler]
async fn execute_logout(depot: &mut Depot) -> WebResult<()> {
    let ctx = app_state(depot)?;
    let LogoutContext {
        request,
        session_entries,
        session_to_revoke,
    } = take(depot)?;
    let RpInitiatedLogout { outcome, .. } = ctx
        .services()
        .oidc_logout()
        .rp_initiated_logout(request)
        .await?;

    let max_age_secs = session_cookie_max_age_secs(&ctx);
    let set_cookie = session_to_revoke.map(|(session_oid, _)| {
        session_cookie_without(&session_entries, session_oid, max_age_secs)
    });

    depot.insert_typed(LogoutResponse {
        outcome,
        set_cookie,
    });
    Ok(())
}

#[handler]
async fn respond(depot: &mut Depot, req: &mut Request) -> WebResult {
    let ctx = app_state(depot)?;
    let headers = req.headers().clone();
    let LogoutResponse {
        outcome,
        set_cookie,
    } = take(depot)?;
    let response = match &outcome {
        LogoutOutcome::Redirect { .. } => {
            redirect_or_page_response(&ctx, &headers, outcome, set_cookie).await
        }
        _ => render_logout_page(&ctx, &headers, outcome, set_cookie).await,
    };

    Ok(response.into())
}

#[cfg(test)]
mod tests {
    use http::{HeaderMap, StatusCode, header, header::HeaderName};
    use identity_application::openid_connect::logout::{
        FrontChannelLogoutNotification, LogoutOutcome,
    };
    use identity_boot::test_app_state_with_mock_settings;
    use identity_domain::authentication::SessionOid;
    use salvo::test::ResponseExt;
    use url::Url;
    use uuid::Uuid;

    use super::{
        LogoutTarget, hinted_session, redirect_or_page_response, render_logout_page,
        session_cookie_without, session_for_logout,
    };
    use crate::controllers::shared::{ActiveSessionEntry, SessionCookieEntry};
    use identity_domain::authentication::model::ActiveSession;
    use jiff::Timestamp;

    fn active(name: &str) -> ActiveSessionEntry {
        ActiveSessionEntry {
            session: ActiveSession {
                session_oid: SessionOid::generate(),
                user_oid: identity_domain::user::UserOid::generate(),
                user_name: name.to_owned(),
                user_email: format!("{name}@example.test"),
                user_picture: None,
                last_active_at: None,
                expires_at: None,
                created_at: Timestamp::now(),
                authenticated_at: Timestamp::now(),
                acr: None,
                amr: Vec::new(),
            },
            protected_session_id: format!("protected-{name}"),
        }
    }

    #[test]
    fn hinted_logout_ends_only_the_hinted_remembered_account() {
        let entries = [active("first"), active("second")];
        let second = entries[1].session.session_oid;

        let target = session_for_logout(&entries, LogoutTarget::Hinted(Some(second)));

        assert_eq!(target.map(|entry| entry.session.session_oid), Some(second));
    }

    #[test]
    fn hint_for_a_session_no_longer_remembered_ends_nothing() {
        let entries = [active("first"), active("second")];

        assert!(
            session_for_logout(&entries, LogoutTarget::Hinted(Some(SessionOid::generate())))
                .is_none()
        );
        assert!(session_for_logout(&entries, LogoutTarget::Hinted(None)).is_none());
    }

    #[test]
    fn logout_hint_selects_a_session_only_when_it_names_one() {
        let session = SessionOid::generate();
        let sid = identity_domain::protocol::identifier::session_id(session.as_uuid());

        assert_eq!(
            hinted_session(Some(&sid)),
            LogoutTarget::Hinted(Some(session))
        );
        assert_eq!(
            hinted_session(Some("alice@example.com")),
            LogoutTarget::Current
        );
        assert_eq!(hinted_session(None), LogoutTarget::Current);
    }

    #[test]
    fn unhinted_logout_ends_the_current_session() {
        let entries = [active("first"), active("second")];

        let target = session_for_logout(&entries, LogoutTarget::Current);

        assert_eq!(
            target.map(|entry| entry.session.session_oid),
            Some(entries[0].session.session_oid)
        );
    }

    #[test]
    fn remove_session_cookie_entry_keeps_other_sessions() {
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let entries = [
            SessionCookieEntry {
                session_oid: SessionOid::from_uuid(first),
                protected_session_id: "protected-first".to_string(),
            },
            SessionCookieEntry {
                session_oid: SessionOid::from_uuid(second),
                protected_session_id: "protected-second".to_string(),
            },
        ];

        let cookie = session_cookie_without(
            &entries,
            SessionOid::from_uuid(first),
            crate::application::authentication::settings::SessionSettings::default()
                .session_lifetime()
                .as_secs(),
        );

        assert!(!cookie.contains(&first.to_string()));
        assert!(!cookie.contains("protected-first"));
        assert!(cookie.contains("protected-second"));
    }

    #[tokio::test]
    async fn redirect_response_preserves_set_cookie_header() {
        let state = test_app_state_with_mock_settings().await;
        let headers = HeaderMap::new();
        let response = redirect_or_page_response(
            &state,
            &headers,
            LogoutOutcome::Redirect {
                redirect_uri: Url::parse("https://rp.example.com/logout?state=abc").unwrap(),
            },
            Some("sessions=[]; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=3600".to_owned()),
        )
        .await;

        assert_eq!(response.status_code, Some(StatusCode::SEE_OTHER));
        assert_eq!(
            response.headers().get(header::LOCATION).unwrap(),
            "https://rp.example.com/logout?state=abc"
        );
        assert!(response.headers().get(header::SET_COOKIE).is_some());
    }

    #[tokio::test]
    async fn frontchannel_logout_sets_csp_header() {
        let state = test_app_state_with_mock_settings().await;
        let headers = HeaderMap::new();
        let response = render_logout_page(
            &state,
            &headers,
            LogoutOutcome::FrontChannel {
                notifications: vec![FrontChannelLogoutNotification {
                    client_id: Uuid::new_v4(),
                    logout_uri: Url::parse(
                        "https://localhost.emobix.co.uk:8443/test/a/identity-frontchannel/frontchannel_logout",
                    )
                    .unwrap(),
                }],
                post_logout_redirect_uri: None,
            },
            None,
        )
        .await;

        let csp = response
            .headers()
            .get(HeaderName::from_static("content-security-policy"))
            .unwrap()
            .to_str()
            .unwrap();

        assert!(csp.contains("frame-src https://localhost.emobix.co.uk:8443"));
        assert!(csp.contains("script-src 'nonce-"));
    }

    #[tokio::test]
    async fn frontchannel_logout_renders_title() {
        let state = test_app_state_with_mock_settings().await;
        let headers = HeaderMap::new();
        let mut response = render_logout_page(
            &state,
            &headers,
            LogoutOutcome::FrontChannel {
                notifications: vec![FrontChannelLogoutNotification {
                    client_id: Uuid::new_v4(),
                    logout_uri: Url::parse("https://rp.example.test/logout").unwrap(),
                }],
                post_logout_redirect_uri: None,
            },
            None,
        )
        .await;
        let body = response.take_string().await.unwrap();
        assert!(body.contains("<title>Signed out"), "{body}");
        assert!(body.contains("https://rp.example.test/logout"));

        assert_eq!(response.status_code, Some(StatusCode::OK));
    }

    #[tokio::test]
    async fn frontchannel_logout_renders_chinese_title() {
        let state = test_app_state_with_mock_settings().await;
        let mut headers = HeaderMap::new();
        headers.insert(
            header::ACCEPT_LANGUAGE,
            http::HeaderValue::from_static("zh-CN"),
        );

        let mut response =
            render_logout_page(&state, &headers, LogoutOutcome::LoggedOut, None).await;
        let body = response.take_string().await.unwrap();

        assert!(body.contains("<title>已退出登录"), "{body}");
        assert_eq!(response.status_code, Some(StatusCode::OK));
    }
}
