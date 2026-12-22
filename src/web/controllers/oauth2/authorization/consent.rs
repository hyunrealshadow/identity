use http::{HeaderMap, StatusCode};
use identity_application::error::{
    AppError,
    codes::{authorize, authorize_http},
};
use identity_domain::{
    authentication::SessionOid,
    client::OpenIdConnectClient,
    oauth_grant::{ConsentState, StoredAuthorizationRequest},
    protocol::ScopeSet,
};
use identity_infrastructure::AppState;
use salvo::{Depot, Request, handler, handler::HoopedHandler};
use serde::Deserialize;
use url::Url;
use uuid::Uuid;

use super::{
    super::{
        device::{device_consent_api, device_consent_submit, device_login_consent_api},
        pipeline::{Endpoint, Extract, RequireState, take},
    },
    interaction::load_active_interaction,
};
use crate::{
    controllers::{
        response::{AppResponse, WebError, WebResult, app_state, json_response},
        shared::{
            ActiveSessionEntry, csrf_token, load_active_session_entries,
            protocol_continue_uri_with_handoff,
        },
    },
    views::oauth2::{
        ConsentAccount, ConsentApiResponse, ConsentDecision, ConsentDecisionPayload,
        ConsentPageData, build_scope_display,
    },
};

/// Identifies the interaction the consent UI is answering: a browser
/// authorization request (`login_id`) or a device request (`user_code`).
#[derive(Debug, Deserialize)]
struct ConsentQuery {
    login_id: Option<String>,
    user_code: Option<String>,
}

impl ConsentQuery {
    /// `Some(user_code)` for a device interaction, `None` for a browser
    /// authorization request. Anything else (both identifiers or neither) is
    /// rejected: the interaction must be unambiguous.
    fn device_target(&self) -> Result<Option<&str>, AppError> {
        match (self.login_id.as_deref(), self.user_code.as_deref()) {
            (Some(_), None) => Ok(None),
            (None, Some(user_code)) => Ok(Some(user_code)),
            _ => Err(authorize::error::InteractionUnavailable.into()),
        }
    }
}

pub fn get_endpoint() -> HoopedHandler {
    Endpoint::new("consent")
        .action("state", RequireState::<WebError>::new())
        .action("parse_query", Extract::<ConsentQuery, WebError>::query())
        .finish("load_consent", consent_get)
}

pub fn post_endpoint() -> HoopedHandler {
    Endpoint::new("consent_submit")
        .action("state", RequireState::<WebError>::new())
        .action(
            "parse_decision",
            Extract::<ConsentDecisionPayload, WebError>::json(),
        )
        .finish("submit_decision", consent_post)
}

#[handler]
async fn consent_get(depot: &mut Depot, req: &mut Request) -> WebResult {
    let ctx = app_state(depot)?;
    let query: ConsentQuery = take(depot)?;
    let headers: HeaderMap = req.headers().clone();

    if let Some(user_code) = query.device_target()? {
        return Ok(device_consent_api(&ctx, depot, user_code).await?.into());
    }
    let login_id = query.login_id.clone().unwrap_or_default();
    let login = ctx
        .services()
        .oidc_authorize()
        .load_login_by_protected_id(&login_id)
        .await?;
    if ctx
        .services()
        .oidc_device_authorization()
        .login_request(&login)
        .await?
        .is_some()
    {
        return Ok(
            device_login_consent_api(&ctx, &headers, depot, &login_id, &login)
                .await?
                .into(),
        );
    }

    let loaded = load_consent_context(&ctx, &headers, &login_id).await?;

    if loaded.stored.interaction.consent_state != ConsentState::Pending {
        return Err(authorize::error::InteractionUnavailable.into_error().into());
    }

    let session = &loaded
        .active_sessions
        .iter()
        .find(|entry| Some(entry.session.session_oid) == loaded.selected_session_oid)
        .ok_or_else(|| authorize_http::error::ConsentSessionNotFound.into_error())?
        .session;
    let previously_granted = ctx
        .services()
        .oidc_authorize()
        .user_consented_scope_names(
            session.user_oid,
            loaded.client.client().oid,
            &loaded.stored.request.resources,
        )
        .await?;

    Ok(json_response(
        StatusCode::OK,
        ConsentPageData {
            login_id,
            account: ConsentAccount {
                name: session.user_name.clone(),
                email: session.user_email.clone(),
                picture: session.user_picture.clone(),
            },
            client_name: loaded.client.client().name.clone(),
            logo_uri: loaded
                .client
                .metadata()
                .logo_uri
                .as_ref()
                .map(Url::to_string),
            client_uri: loaded
                .client
                .metadata()
                .client_uri
                .as_ref()
                .map(Url::to_string),
            scopes: build_scope_display(
                &loaded.scope,
                &previously_granted,
                &ctx.services()
                    .oidc_authorize()
                    .scope_descriptions(&loaded.scope, &loaded.stored.request.resources)
                    .await?,
            ),
            csrf_token: csrf_token(depot),
            ui_locales: loaded.stored.request.ui_locales.clone(),
        },
    )
    .into())
}

#[handler]
async fn consent_post(depot: &mut Depot, req: &mut Request) -> WebResult {
    let ctx = app_state(depot)?;
    let headers: HeaderMap = req.headers().clone();
    let payload: ConsentDecisionPayload = take(depot)?;

    match (payload.login_id.as_deref(), payload.user_code.as_deref()) {
        (Some(login_id), None) => {
            let login = ctx
                .services()
                .oidc_authorize()
                .load_login_by_protected_id(login_id)
                .await?;
            if ctx
                .services()
                .oidc_device_authorization()
                .login_request(&login)
                .await?
                .is_some()
            {
                return Ok(
                    device_consent_submit(&ctx, &headers, &login, payload.decision)
                        .await?
                        .into(),
                );
            }
            Ok(
                handle_consent_decision(ctx, headers, login_id.to_owned(), payload.decision)
                    .await?,
            )
        }
        _ => Err(authorize::error::InteractionUnavailable.into_error().into()),
    }
}

pub(super) async fn handle_consent_decision(
    ctx: AppState,
    headers: HeaderMap,
    login_id: String,
    decision: ConsentDecision,
) -> Result<AppResponse, AppError> {
    let loaded = load_consent_context(&ctx, &headers, &login_id).await?;

    if loaded.stored.interaction.consent_state != ConsentState::Pending {
        return Err(authorize::error::InteractionUnavailable.into());
    }

    let selected_session_oid =
        selected_active_session_oid(loaded.selected_session_oid, &loaded.active_sessions)
            .ok_or_else(|| authorize_http::error::ConsentSessionNotFound.into_error())?;

    let consent_state = match decision {
        ConsentDecision::Approve => ConsentState::Approved,
        ConsentDecision::Deny => ConsentState::Denied,
    };
    ctx.services()
        .oidc_authorize()
        .record_consent_by_login(&login_id, consent_state)
        .await?;

    let continue_uri =
        protocol_continue_uri_with_handoff(&ctx, &login_id, loaded.login_oid, selected_session_oid)
            .await?;

    Ok(json_response(
        StatusCode::OK,
        ConsentApiResponse {
            status: match decision {
                ConsentDecision::Approve => "approved",
                ConsentDecision::Deny => "denied",
            },
            continue_uri: Some(continue_uri),
            error: None,
        },
    )
    .into())
}

struct LoadedConsentContext {
    login_oid: Uuid,
    stored: StoredAuthorizationRequest,
    client: OpenIdConnectClient,
    scope: ScopeSet,
    selected_session_oid: Option<SessionOid>,
    active_sessions: Vec<ActiveSessionEntry>,
}

async fn load_consent_context(
    ctx: &AppState,
    headers: &HeaderMap,
    login_id: &str,
) -> Result<LoadedConsentContext, AppError> {
    let continue_context = load_active_interaction(ctx, login_id).await?;

    let request = &continue_context.stored.request;
    let scope = ScopeSet::parse_for_resources(&request.scope, &request.resources)
        .map_err(authorize::error::ScopeInvalid::map_source())?;
    let selected_session_oid = continue_context.login.session_oid;
    let active_sessions = load_active_session_entries(ctx, headers).await?;

    Ok(LoadedConsentContext {
        login_oid: continue_context.login.oid.as_uuid(),
        stored: continue_context.stored,
        client: continue_context.client,
        scope,
        selected_session_oid,
        active_sessions,
    })
}

fn selected_active_session_oid(
    selected_session_oid: Option<SessionOid>,
    active_sessions: &[ActiveSessionEntry],
) -> Option<SessionOid> {
    selected_session_oid.filter(|selected| {
        active_sessions
            .iter()
            .any(|entry| entry.session.session_oid == *selected)
    })
}
