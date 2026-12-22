//! Consent operations for a device request and its bound browser login.

use http::{HeaderMap, StatusCode};
use salvo::{Depot, Response};
use serde_json::json;

use crate::{
    application::{
        error::{AppError, codes::device},
        openid_connect::device::{DeviceVerificationDecision, DeviceVerificationUser},
    },
    domain::{
        authentication::model::{ActiveSession, Login},
        protocol::ScopeSet,
    },
    infrastructure::AppState,
    web::{
        controllers::{
            response::json_response,
            shared::{csrf_token, load_active_session_entries},
        },
        views::oauth2::{
            ConsentAccount, ConsentApiResponse, ConsentDecision, DeviceConsentPageData,
            build_scope_display,
        },
    },
};

pub(in crate::controllers::oauth2) async fn device_consent_api(
    ctx: &AppState,
    depot: &Depot,
    user_code: &str,
) -> Result<Response, AppError> {
    let description = ctx
        .services()
        .oidc_device_authorization()
        .describe_verification(user_code)
        .await?;
    Ok(json_response(
        StatusCode::OK,
        json!({
            "user_code": description.user_code,
            "status": description.status,
            "csrf_token": csrf_token(depot),
        }),
    ))
}

pub(in crate::controllers::oauth2) async fn device_login_consent_api(
    ctx: &AppState,
    headers: &HeaderMap,
    depot: &Depot,
    login_id: &str,
    login: &Login,
) -> Result<Response, AppError> {
    let description = ctx
        .services()
        .oidc_device_authorization()
        .describe_login(login)
        .await?;
    let actor = verification_actor(ctx, headers, login).await?;
    let scope =
        ScopeSet::parse_for_resources(&description.scopes.join(" "), &description.resources)
            .unwrap_or_default();
    let previously_granted = ctx
        .services()
        .oidc_authorize()
        .user_consented_scope_names(
            actor.user_oid,
            identity_domain::client::ClientOid::from_uuid(login.client_oid),
            &description.resources,
        )
        .await?;
    Ok(json_response(
        StatusCode::OK,
        DeviceConsentPageData {
            login_id: login_id.to_owned(),
            user_code: description.user_code,
            status: description.status,
            consent_required: description.consent_required,
            client_name: description.client_name,
            logo_uri: description.logo_uri,
            client_uri: description.client_uri,
            scopes: build_scope_display(
                &scope,
                &previously_granted,
                &ctx.services()
                    .oidc_authorize()
                    .scope_descriptions(&scope, &description.resources)
                    .await?,
            ),
            csrf_token: csrf_token(depot),
            account: ConsentAccount {
                name: actor.user_name,
                email: actor.user_email,
                picture: actor.user_picture,
            },
        },
    ))
}

pub(in crate::controllers::oauth2) async fn device_consent_submit(
    ctx: &AppState,
    headers: &HeaderMap,
    login: &Login,
    decision: ConsentDecision,
) -> Result<Response, AppError> {
    let actor = verification_actor(ctx, headers, login).await?;
    let decision = match decision {
        ConsentDecision::Approve => DeviceVerificationDecision::Approve,
        ConsentDecision::Deny => DeviceVerificationDecision::Deny,
    };
    ctx.services()
        .oidc_device_authorization()
        .decide_login(
            login,
            &DeviceVerificationUser {
                user_oid: actor.user_oid.as_uuid(),
                auth_time: Some(actor.authenticated_at.as_second()),
                acr: actor.acr,
                amr: actor.amr,
            },
            decision,
        )
        .await?;
    Ok(json_response(
        StatusCode::OK,
        ConsentApiResponse {
            status: match decision {
                DeviceVerificationDecision::Approve => "approved",
                DeviceVerificationDecision::Deny => "denied",
            },
            continue_uri: None,
            error: None,
        },
    ))
}

async fn verification_actor(
    ctx: &AppState,
    headers: &HeaderMap,
    login: &Login,
) -> Result<ActiveSession, AppError> {
    let entries = load_active_session_entries(ctx, headers).await?;
    entries
        .into_iter()
        .find(|entry| {
            Some(entry.session.session_oid) == login.session_oid
                && Some(entry.session.user_oid) == login.user_oid
        })
        .map(|entry| entry.session)
        .ok_or_else(|| device::error::VerificationLoginRequired.into_error())
}
