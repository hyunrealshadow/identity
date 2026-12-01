//! Shared helpers for the authentication and OAuth protocol controllers.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use rand::{RngExt, rng};
use salvo::{
    Depot, FlowCtrl, Handler, Request, Response, async_trait,
    csrf::{
        BcryptCipher, CookieStore, Csrf, CsrfDepotExt, FormFinder, HeaderFinder, bcrypt_cookie_csrf,
    },
};
use serde_json::{from_str, to_string};
use url::Url;
use urlencoding::encode;
use uuid::Uuid;
use woothee::parser::Parser;

use crate::{
    application::{
        authentication::login::SessionContext,
        error::{
            AppError,
            codes::{authorize_http, common},
        },
        openid_connect::session::OIDC_SID_PROTECTION_PURPOSE,
    },
    controllers::response::redirect_to_response,
    domain::auth::model::{ActiveSession, SessionOid},
    infrastructure::AppState,
};

pub const CSRF_HEADER_NAME: &str = "x-csrf-token";
pub const CSRF_FORM_FIELD_NAME: &str = "csrf_token";
pub const SESSION_HEADER_NAME: &str = "x-sessions";
pub const OP_SESSION_COOKIE_NAME: &str = "sessions";
pub const MAX_PROTECTED_SESSION_IDS: usize = 16;
const API_CSRF_TOKEN_KEY: &str = "identity.api.csrf-token";
const API_CSRF_PURPOSE: &str = "api-csrf";
const API_CSRF_TTL_SECS: i64 = 2 * 60 * 60;
const API_CSRF_CLOCK_SKEW_SECS: i64 = 60;
const CONTINUE_HANDOFF_PURPOSE: &str = "continue-handoff";
const CONTINUE_HANDOFF_TTL_SECS: i64 = 120;
const CONTINUE_HANDOFF_CLOCK_SKEW_SECS: i64 = 30;
const SESSION_ID_PROTECTION_PURPOSE: &str = "session-id";

#[derive(Debug, Clone)]
pub struct ActiveSessionEntry {
    pub session: ActiveSession,
    pub protected_session_id: String,
}

#[derive(Debug, Clone)]
pub struct SelectedSessionState {
    pub protected_session_ids: Vec<String>,
    pub protected_session_id: String,
}

#[derive(Debug, Clone)]
pub struct SessionCookieEntry {
    pub session_oid: SessionOid,
    pub protected_session_id: String,
}

fn parse_cookie(headers: &HeaderMap, cookie_name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(';'))
        .map(str::trim)
        .find_map(|cookie| {
            let (name, value) = cookie.split_once('=')?;
            if name.trim() == cookie_name {
                Some(value.trim().to_owned())
            } else {
                None
            }
        })
}

fn sanitize_protected_session_ids(ids: Vec<String>) -> Vec<String> {
    let mut unique = Vec::with_capacity(ids.len().min(MAX_PROTECTED_SESSION_IDS));
    for id in ids {
        if id.trim().is_empty() || unique.contains(&id) {
            continue;
        }
        unique.push(id);
        if unique.len() >= MAX_PROTECTED_SESSION_IDS {
            break;
        }
    }
    unique
}

pub fn protected_session_ids(headers: &HeaderMap) -> Vec<String> {
    headers
        .get(SESSION_HEADER_NAME)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| from_str::<Vec<String>>(value).ok())
        .map(sanitize_protected_session_ids)
        .unwrap_or_default()
}

pub fn op_protected_session_ids(headers: &HeaderMap) -> Vec<String> {
    parse_cookie(headers, OP_SESSION_COOKIE_NAME)
        .and_then(|raw| from_str::<Vec<String>>(&raw).ok())
        .map(sanitize_protected_session_ids)
        .unwrap_or_default()
}

pub async fn protect_session_id(
    ctx: &AppState,
    session_oid: SessionOid,
) -> Result<String, AppError> {
    ctx.services()
        .data_protector()
        .protect(
            SESSION_ID_PROTECTION_PURPOSE,
            Uuid::from(session_oid).as_bytes(),
        )
        .await
        .map_err(common::error::InvalidRequest::map_source())
}

pub async fn unprotect_session_id(
    ctx: &AppState,
    protected_id: &str,
) -> Result<SessionOid, AppError> {
    let bytes = ctx
        .services()
        .data_protector()
        .unprotect(SESSION_ID_PROTECTION_PURPOSE, protected_id)
        .await
        .map_err(common::error::InvalidRequest::map_source())?;

    let uuid = Uuid::from_slice(&bytes).map_err(common::error::InvalidRequest::map_source())?;
    Ok(SessionOid(uuid))
}

pub async fn protect_oidc_sid(ctx: &AppState, session_oid: SessionOid) -> Result<String, AppError> {
    ctx.services()
        .data_protector()
        .protect(
            OIDC_SID_PROTECTION_PURPOSE,
            Uuid::from(session_oid).as_bytes(),
        )
        .await
        .map_err(common::error::InvalidRequest::map_source())
}

pub async fn unprotect_oidc_sid(ctx: &AppState, sid: &str) -> Result<SessionOid, AppError> {
    let bytes = ctx
        .services()
        .data_protector()
        .unprotect(OIDC_SID_PROTECTION_PURPOSE, sid)
        .await
        .map_err(common::error::InvalidRequest::map_source())?;

    let uuid = Uuid::from_slice(&bytes).map_err(common::error::InvalidRequest::map_source())?;
    Ok(SessionOid(uuid))
}

/// Resolve data-protected session IDs, dropping any that cannot be read.
async fn parse_protected_session_ids(
    ctx: &AppState,
    protected_ids: Vec<String>,
) -> Vec<SessionCookieEntry> {
    let mut entries: Vec<SessionCookieEntry> = Vec::new();
    for protected_session_id in sanitize_protected_session_ids(protected_ids) {
        if let Ok(session_oid) = unprotect_session_id(ctx, &protected_session_id).await
            && !entries.iter().any(|entry| entry.session_oid == session_oid)
        {
            entries.push(SessionCookieEntry {
                session_oid,
                protected_session_id,
            });
        }
    }
    entries
}

/// Parse protected sessions supplied by the Login BFF through `X-Sessions`.
pub async fn parse_session_header(ctx: &AppState, headers: &HeaderMap) -> Vec<SessionCookieEntry> {
    parse_protected_session_ids(ctx, protected_session_ids(headers)).await
}

/// Parse the OP-owned browser session cookie used by protocol endpoints.
pub async fn parse_op_session_cookie(
    ctx: &AppState,
    headers: &HeaderMap,
) -> Vec<SessionCookieEntry> {
    parse_protected_session_ids(ctx, op_protected_session_ids(headers)).await
}

pub fn session_cookie_max_age_secs(ctx: &AppState) -> u64 {
    ctx.services()
        .session_settings()
        .current()
        .session_lifetime()
        .as_secs()
}

/// Build the `Set-Cookie` header value for the sessions cookie.
pub fn build_session_cookie_from_protected_ids(
    protected_ids: &[String],
    max_age_secs: u64,
) -> String {
    let json = to_string(protected_ids).unwrap_or_else(|_| "[]".to_owned());
    format!(
        "{OP_SESSION_COOKIE_NAME}={json}; HttpOnly; Secure; SameSite=None; Path=/; Max-Age={max_age_secs}"
    )
}

pub async fn build_session_cookie(ctx: &AppState, oids: &[SessionOid]) -> Result<String, AppError> {
    let mut protected_ids = Vec::with_capacity(oids.len());
    for oid in oids {
        protected_ids.push(protect_session_id(ctx, *oid).await?);
    }
    Ok(build_session_cookie_from_protected_ids(
        &protected_ids,
        session_cookie_max_age_secs(ctx),
    ))
}

/// Protected IDs of `entries` with the selected session first.
fn with_selected_first(
    entries: Vec<SessionCookieEntry>,
    session_oid: SessionOid,
    protected_session_id: &str,
) -> Vec<String> {
    std::iter::once(protected_session_id.to_owned())
        .chain(
            entries
                .into_iter()
                .filter(|entry| entry.session_oid != session_oid)
                .map(|entry| entry.protected_session_id),
        )
        .collect()
}

pub async fn build_op_session_cookie_with_selected_id(
    ctx: &AppState,
    headers: &HeaderMap,
    session_oid: SessionOid,
    protected_session_id: &str,
) -> String {
    let entries = parse_op_session_cookie(ctx, headers).await;
    build_session_cookie_from_protected_ids(
        &with_selected_first(entries, session_oid, protected_session_id),
        session_cookie_max_age_secs(ctx),
    )
}

pub async fn build_selected_session_state(
    ctx: &AppState,
    headers: &HeaderMap,
    session_oid: SessionOid,
) -> Result<SelectedSessionState, AppError> {
    let entries = parse_session_header(ctx, headers).await;
    let existing = entries
        .iter()
        .find(|entry| entry.session_oid == session_oid)
        .map(|entry| entry.protected_session_id.clone());
    let protected_session_id = match existing {
        Some(id) => id,
        None => protect_session_id(ctx, session_oid).await?,
    };
    Ok(SelectedSessionState {
        protected_session_ids: with_selected_first(entries, session_oid, &protected_session_id),
        protected_session_id,
    })
}

/// Active sessions the Login BFF supplied through `X-Sessions`.
pub async fn load_active_session_entries(
    ctx: &AppState,
    headers: &HeaderMap,
) -> Result<Vec<ActiveSessionEntry>, AppError> {
    active_entries(ctx, parse_session_header(ctx, headers).await).await
}

/// Active sessions of the OP-owned browser session cookie.
pub async fn load_op_active_session_entries(
    ctx: &AppState,
    headers: &HeaderMap,
) -> Result<Vec<ActiveSessionEntry>, AppError> {
    active_entries(ctx, parse_op_session_cookie(ctx, headers).await).await
}

async fn active_entries(
    ctx: &AppState,
    entries: Vec<SessionCookieEntry>,
) -> Result<Vec<ActiveSessionEntry>, AppError> {
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let session_oids: Vec<SessionOid> = entries.iter().map(|entry| entry.session_oid).collect();
    let active_sessions = ctx
        .services()
        .session()
        .get_active_accounts(&session_oids)
        .await?;
    Ok(active_sessions
        .into_iter()
        .filter_map(|session| {
            entries
                .iter()
                .find(|entry| entry.session_oid == session.session_oid)
                .map(|entry| ActiveSessionEntry {
                    session,
                    protected_session_id: entry.protected_session_id.clone(),
                })
        })
        .collect())
}

pub fn protocol_continue_uri(ctx: &AppState, login_id: &str) -> Result<String, AppError> {
    let issuer = ctx.services().oidc().issuer()?;
    let base = issuer.as_str().trim_end_matches('/');
    Ok(format!(
        "{base}/oauth2/continue?login_id={}",
        encode(login_id)
    ))
}

fn valid_issued_timestamp(issued_at_secs: i64, ttl_secs: i64, clock_skew_secs: i64) -> bool {
    let now_secs = jiff::Timestamp::now().as_second();
    issued_at_secs <= now_secs.saturating_add(clock_skew_secs)
        && now_secs.saturating_sub(issued_at_secs) <= ttl_secs
}

pub async fn protect_continue_handoff(
    ctx: &AppState,
    login_oid: Uuid,
    session_oid: SessionOid,
) -> Result<String, AppError> {
    let mut payload = [0u8; 40];
    payload[..16].copy_from_slice(login_oid.as_bytes());
    payload[16..32].copy_from_slice(Uuid::from(session_oid).as_bytes());
    payload[32..40].copy_from_slice(&jiff::Timestamp::now().as_second().to_be_bytes());
    ctx.services()
        .data_protector()
        .protect(CONTINUE_HANDOFF_PURPOSE, &payload)
        .await
        .map_err(common::error::InvalidRequest::map_source())
}

pub async fn verify_continue_handoff(
    ctx: &AppState,
    token: &str,
    login_oid: Uuid,
    session_oid: SessionOid,
) -> bool {
    let Ok(bytes) = ctx
        .services()
        .data_protector()
        .unprotect(CONTINUE_HANDOFF_PURPOSE, token)
        .await
    else {
        return false;
    };
    if bytes.len() != 40 {
        return false;
    }
    let Ok(issued_bytes) = <[u8; 8]>::try_from(&bytes[32..40]) else {
        return false;
    };
    let issued_at_secs = i64::from_be_bytes(issued_bytes);
    bytes[..16] == *login_oid.as_bytes()
        && bytes[16..32] == *Uuid::from(session_oid).as_bytes()
        && valid_issued_timestamp(
            issued_at_secs,
            CONTINUE_HANDOFF_TTL_SECS,
            CONTINUE_HANDOFF_CLOCK_SKEW_SECS,
        )
}

pub async fn protocol_continue_uri_with_handoff(
    ctx: &AppState,
    login_id: &str,
    login_oid: Uuid,
    session_oid: SessionOid,
) -> Result<String, AppError> {
    let base = protocol_continue_uri(ctx, login_id)?;
    let handoff = protect_continue_handoff(ctx, login_oid, session_oid).await?;
    Ok(format!("{base}&handoff={}", encode(&handoff)))
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ApiCsrfMiddleware;

#[async_trait]
impl Handler for ApiCsrfMiddleware {
    async fn handle(
        &self,
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        let Ok(ctx) = crate::controllers::response::app_state(depot) else {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            ctrl.skip_rest();
            return;
        };

        if matches!(
            *req.method(),
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        ) {
            let Some(presented) = req
                .headers()
                .get(CSRF_HEADER_NAME)
                .and_then(|value| value.to_str().ok())
                .filter(|value| !value.is_empty())
            else {
                res.status_code(StatusCode::FORBIDDEN);
                ctrl.skip_rest();
                return;
            };

            let Ok(bytes) = ctx
                .services()
                .data_protector()
                .unprotect(API_CSRF_PURPOSE, presented)
                .await
            else {
                res.status_code(StatusCode::FORBIDDEN);
                ctrl.skip_rest();
                return;
            };

            let valid = bytes.len() == 24
                && <[u8; 8]>::try_from(&bytes[..8])
                    .ok()
                    .map(i64::from_be_bytes)
                    .is_some_and(|issued_at| {
                        valid_issued_timestamp(
                            issued_at,
                            API_CSRF_TTL_SECS,
                            API_CSRF_CLOCK_SKEW_SECS,
                        )
                    });
            if !valid {
                res.status_code(StatusCode::FORBIDDEN);
                ctrl.skip_rest();
                return;
            }
        }

        let now_secs = jiff::Timestamp::now().as_second();
        let mut payload = [0u8; 24];
        payload[..8].copy_from_slice(&now_secs.to_be_bytes());
        rng().fill(&mut payload[8..]);

        match ctx
            .services()
            .data_protector()
            .protect(API_CSRF_PURPOSE, &payload)
            .await
        {
            Ok(token) => {
                depot.insert(API_CSRF_TOKEN_KEY, token);
                ctrl.call_next(req, depot, res).await;
            }
            Err(_) => {
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                ctrl.skip_rest();
            }
        }
    }
}

pub(crate) fn api_csrf_middleware() -> ApiCsrfMiddleware {
    ApiCsrfMiddleware
}

pub fn browser_csrf_middleware() -> Csrf<BcryptCipher, CookieStore> {
    bcrypt_cookie_csrf(HeaderFinder::new(CSRF_HEADER_NAME))
        .add_finder(FormFinder::new(CSRF_FORM_FIELD_NAME))
}

pub fn csrf_token(depot: &Depot) -> String {
    depot.get::<String>(API_CSRF_TOKEN_KEY).map_or_else(
        |_| depot.csrf_token().unwrap_or_default().to_owned(),
        Clone::clone,
    )
}

pub fn inline_script_csp_header_value(nonce: &str) -> HeaderValue {
    HeaderValue::from_str(&format!("default-src 'self'; script-src 'nonce-{nonce}'"))
        .unwrap_or_else(|_| HeaderValue::from_static("default-src 'self'"))
}

pub fn generate_csp_nonce() -> String {
    let mut bytes = [0u8; 16];
    rng().fill(&mut bytes);
    Engine::encode(&URL_SAFE_NO_PAD, bytes)
}

// ─── Request helpers ──────────────────────────────────────────────────────────

/// Parse a `User-Agent` header with `woothee` and return device/browser/OS
/// fields.
pub type ParsedUserAgent = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn clean_ua_value(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed == woothee::woothee::VALUE_UNKNOWN {
        return None;
    }
    Some(trimmed.to_owned())
}

pub fn parse_user_agent(headers: &HeaderMap) -> ParsedUserAgent {
    let ua_str = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();

    let raw_ua = if ua_str.is_empty() {
        None
    } else {
        Some(ua_str.to_owned())
    };

    let parser = Parser::new();
    let result = parser.parse(ua_str);

    match result {
        Some(r) => (
            clean_ua_value(r.name),                // device_name (browser name as device)
            clean_ua_value(r.category),            // device_type (pc, smartphone, etc.)
            clean_ua_value(r.os),                  // os_name
            clean_ua_value(r.os_version.as_ref()), // os_version
            clean_ua_value(r.name),                // browser_name
            clean_ua_value(r.version),             // browser_version
            raw_ua,
        ),
        None => (None, None, None, None, None, None, raw_ua),
    }
}

pub fn build_session_context(headers: &HeaderMap, ip_address: Option<String>) -> SessionContext {
    let (device_name, device_type, os_name, os_version, browser_name, browser_version, user_agent) =
        parse_user_agent(headers);

    SessionContext {
        browser_session_oids: Vec::new(),
        device_name,
        device_type,
        os_name,
        os_version,
        browser_name,
        browser_version,
        user_agent,
        ip_address,
    }
}

/// Routes the login application serves. The interaction URLs are built from
/// these and the domain recorded during installation, so only the domain has
/// to be configured.
const LOGIN_ROUTE: &str = "login";
const CONSENT_ROUTE: &str = "consent";

/// Redirect to the external login application with the protected interaction ID.
pub fn login_redirect(
    ctx: &AppState,
    login_id: &str,
    ui_locales: Option<&str>,
) -> Result<Response, AppError> {
    interaction_redirect(ctx, LOGIN_ROUTE, login_id, ui_locales)
}

/// Redirect to the external consent application with the protected interaction ID.
pub fn consent_redirect(
    ctx: &AppState,
    login_id: &str,
    ui_locales: Option<&str>,
) -> Result<Response, AppError> {
    interaction_redirect(ctx, CONSENT_ROUTE, login_id, ui_locales)
}

fn interaction_redirect(
    ctx: &AppState,
    route: &'static str,
    login_id: &str,
    ui_locales: Option<&str>,
) -> Result<Response, AppError> {
    let login_domain = ctx.services().app_settings().current().login_domain.clone();
    let login_domain = login_domain
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| authorize_http::error::LoginDomainNotConfigured::new(route).into_error())?;
    let target = Url::parse(login_domain)
        .and_then(|base| base.join(route))
        .map_err(|error| {
            authorize_http::error::LoginDomainNotConfigured::new(route).with_source(error)
        })?;
    let mut target = target;
    target.query_pairs_mut().append_pair("login_id", login_id);
    if let Some(ui_locales) = ui_locales.filter(|value| !value.is_empty() && *value != "browser") {
        target
            .query_pairs_mut()
            .append_pair("ui_locales", ui_locales);
    }

    Ok(redirect_to_response(target.as_str()))
}

#[cfg(test)]
mod tests {
    use http::{HeaderMap, HeaderValue, header::COOKIE};
    use uuid::Uuid;

    use super::{
        SESSION_HEADER_NAME, build_session_cookie_from_protected_ids, op_protected_session_ids,
        protected_session_ids,
    };

    #[cfg(feature = "oidc-conformance")]
    #[tokio::test]
    async fn conformance_requires_the_standard_login_application() {
        use identity_boot::test_app_state_with_environment;
        use identity_infrastructure::config::AppEnvironment;

        let ctx = test_app_state_with_environment(AppEnvironment::Conformance).await;
        assert!(super::login_redirect(&ctx, "login-123", None).is_err());
        assert!(super::consent_redirect(&ctx, "login-123", None).is_err());
    }

    #[test]
    fn build_session_cookie_is_always_secure_and_cross_site() {
        let cookie = build_session_cookie_from_protected_ids(
            &[Uuid::nil().to_string()],
            crate::application::setting::SessionSettings::default()
                .session_lifetime()
                .as_secs(),
        );

        assert!(cookie.starts_with("sessions="));
        assert!(cookie.contains("; HttpOnly; Secure; SameSite=None;"));
    }

    #[test]
    fn bff_header_and_op_cookie_are_distinct_transports() {
        let mut headers = HeaderMap::new();
        headers.insert(
            SESSION_HEADER_NAME,
            HeaderValue::from_static("[\"header-session\"]"),
        );
        headers.insert(
            COOKIE,
            HeaderValue::from_static("sessions=[\"op-cookie-session\"]"),
        );

        assert_eq!(protected_session_ids(&headers), vec!["header-session"]);
        assert_eq!(
            op_protected_session_ids(&headers),
            vec!["op-cookie-session"]
        );
    }

    #[test]
    fn session_id_lists_ignore_blanks_deduplicate_and_cap() {
        let too_many: Vec<String> = (0..30)
            .map(|i| {
                if i % 5 == 0 {
                    "dup".to_owned()
                } else {
                    format!("s-{i}")
                }
            })
            .chain(["   ".to_owned(), "".to_owned()])
            .collect();
        let json = serde_json::to_string(&too_many).unwrap();

        let mut headers = HeaderMap::new();
        headers.insert(SESSION_HEADER_NAME, HeaderValue::from_str(&json).unwrap());
        headers.insert(
            COOKIE,
            HeaderValue::from_str(&format!("sessions={json}")).unwrap(),
        );

        let from_header = protected_session_ids(&headers);
        let from_cookie = op_protected_session_ids(&headers);

        assert_eq!(from_header.len(), super::MAX_PROTECTED_SESSION_IDS);
        assert_eq!(from_header, from_cookie);
        assert_eq!(
            from_header.iter().filter(|id| id.as_str() == "dup").count(),
            1
        );
        assert!(!from_header.iter().any(|id| id.trim().is_empty()));
    }

    #[test]
    fn parse_user_agent_filters_woothee_unknown_placeholders() {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::USER_AGENT,
            HeaderValue::from_static("CustomClient/1.0"),
        );

        let (device_name, device_type, os_name, os_version, browser_name, browser_version, raw) =
            super::parse_user_agent(&headers);

        assert_eq!(raw.as_deref(), Some("CustomClient/1.0"));
        for field in [
            device_name,
            device_type,
            os_name,
            os_version,
            browser_name,
            browser_version,
        ] {
            assert_ne!(field.as_deref(), Some(woothee::woothee::VALUE_UNKNOWN));
            assert!(field.as_deref().is_none_or(|value| !value.is_empty()));
        }
    }
}
