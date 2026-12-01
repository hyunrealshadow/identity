use http::StatusCode;
use identity_domain::openid_connect::BuiltInWorkload;
use salvo::{Depot, Request, Router, handler};
use serde::{Deserialize, Serialize};

use crate::{
    application::error::codes::common,
    middleware::authenticated_workload,
    web::controllers::{
        response::{
            AppResponse, JsonWebError, JsonWebResult, app_state, insert_no_store_headers,
            json_response, parse_json,
        },
        shared::{protect_session_id, unprotect_oidc_sid},
    },
};

pub fn routes() -> Router {
    Router::with_path("workloads/self/runtime-configuration").get(runtime_configuration)
}

pub fn login_session_routes() -> Router {
    Router::with_path("login/session-handle").post(login_session_handle)
}

#[derive(Debug, Deserialize)]
struct SessionHandleRequest {
    sid: String,
}

#[derive(Debug, Serialize)]
struct SessionHandleResponse {
    session_id: String,
}

#[handler]
async fn login_session_handle(depot: &mut Depot, req: &mut Request) -> JsonWebResult<AppResponse> {
    let ctx = app_state(depot).map_err(JsonWebError)?;
    let body: SessionHandleRequest = parse_json(req).await.map_err(JsonWebError)?;
    let Ok(session_oid) = unprotect_oidc_sid(&ctx, &body.sid).await else {
        return Err(JsonWebError(common::error::Unauthorized.into()));
    };
    let active = ctx
        .services()
        .session()
        .get_active_accounts(&[session_oid])
        .await
        .map_err(JsonWebError)?;
    if active.is_empty() {
        return Err(JsonWebError(common::error::Unauthorized.into()));
    }
    let session_id = protect_session_id(&ctx, session_oid)
        .await
        .map_err(JsonWebError)?;
    let mut response = json_response(StatusCode::OK, SessionHandleResponse { session_id });
    insert_no_store_headers(&mut response);
    Ok(response.into())
}

#[handler]
async fn runtime_configuration(depot: &mut Depot) -> JsonWebResult<AppResponse> {
    let ctx = app_state(depot).map_err(JsonWebError)?;
    let Some(workload) = authenticated_workload(depot) else {
        return Err(JsonWebError(common::error::Unauthorized.into()));
    };
    let mut response = match workload.0 {
        BuiltInWorkload::Login => {
            let config = ctx
                .services()
                .login_runtime()
                .runtime_config()
                .await
                .map_err(JsonWebError)?
                .ok_or_else(|| JsonWebError(common::error::NotFound.into()))?;
            json_response(StatusCode::OK, config)
        }
        BuiltInWorkload::Console => {
            let config = ctx
                .services()
                .console_runtime()
                .runtime_config(ctx.context().environment().as_str())
                .map_err(JsonWebError)?
                .ok_or_else(|| JsonWebError(common::error::NotFound.into()))?;
            json_response(StatusCode::OK, config)
        }
    };
    insert_no_store_headers(&mut response);
    Ok(response.into())
}
