//! Account selection and the first sign-in steps: identifier, passkey options and email codes.

use super::*;
use jiff::Timestamp;

/// `GET /api/auth/sessions/active`
///
/// Read `X-Sessions` and return the list of active accounts.
#[handler]
pub(super) async fn active_sessions(
    depot: &mut Depot,
    req: &mut Request,
    res: &mut Response,
) -> JsonWebResult<()> {
    let ctx = app_state(depot)?;
    let headers = req.headers().clone();
    let accounts = load_active_session_entries(&ctx, &headers).await?;
    let items: Vec<AccountItem> = accounts
        .into_iter()
        .map(|entry| AccountItem {
            id: entry.protected_session_id,
            name: entry.session.user_name,
            email: entry.session.user_email,
            picture: entry.session.user_picture,
            last_active_at: entry.session.last_active_at,
        })
        .collect();

    render_json(
        res,
        StatusCode::OK,
        ActiveAccountsResponse {
            sessions: items.iter().map(|item| item.id.clone()).collect(),
            accounts: items,
            csrf_token: csrf_token(depot),
        },
    );

    Ok(())
}

#[handler]
pub(super) async fn login_status(
    depot: &mut Depot,
    req: &mut Request,
    res: &mut Response,
) -> JsonWebResult<()> {
    let ctx = app_state(depot)?;
    let id: String = parse_param(req, "id")?;
    let login_oid = ctx
        .services()
        .oidc_authorize()
        .decrypt_login_id(&id)
        .await?;
    let mut login = ctx.services().login().prepare_challenge(login_oid).await?;

    let concealed_identifier = login.concealed_identifier().map(str::to_owned);
    let (user, credential_types, mfa_preference) = match login.user_oid {
        _ if concealed_identifier.is_some() => (
            None,
            ctx.services().login().concealed_credential_types(&login),
            Default::default(),
        ),
        Some(user_oid) => {
            let credential_types = ctx.services().login().credential_types(user_oid).await?;
            let user = ctx.services().login().get_user(user_oid).await?;
            (
                Some(UserDisplayInfo {
                    email: user.email,
                    name: user.name,
                    picture: user.picture,
                }),
                credential_types,
                user.preferred_mfa_method,
            )
        }
        None => (None, Vec::new(), Default::default()),
    };

    let now = Timestamp::now();
    let context = ctx
        .services()
        .oidc_authorize()
        .load_continue_context_by_login(&id)
        .await;
    let request_open = context.as_ref().is_ok_and(|context| context.is_open(now));
    // Signing in is pointless once the authorization request is gone, so the
    // page must not keep offering a form for it.
    let finished = matches!(
        login.status,
        LoginStatus::Authenticated | LoginStatus::Failed
    );
    if login.has_expired(now) || (!finished && context.is_ok() && !request_open) {
        login.status = LoginStatus::EXPIRED;
    }
    let restart_available = login.status == LoginStatus::EXPIRED && request_open;
    let sign_in_again_uri = match &context {
        Ok(context) if login.status == LoginStatus::EXPIRED && !request_open => ctx
            .services()
            .oidc_authorize()
            .sign_in_again_uri(&context.client)?
            .map(String::from),
        _ => None,
    };

    let (prompt, requires_reauthentication, login_hint, ui_locales, client) = match context {
        Ok(c) => (
            c.stored
                .request
                .prompt
                .unwrap_or_else(|| [PromptValue::SelectAccount].into_iter().collect()),
            c.stored.interaction.selection_source == Some(SelectionSource::Reauthentication),
            c.stored.request.login_hint,
            c.stored.request.ui_locales,
            Some(LoginClientDisplay {
                name: c.client.client().name.clone(),
                logo_uri: c
                    .client
                    .metadata()
                    .logo_uri
                    .as_ref()
                    .map(ToString::to_string),
                policy_uri: c
                    .client
                    .metadata()
                    .policy_uri
                    .as_ref()
                    .map(ToString::to_string),
                tos_uri: c
                    .client
                    .metadata()
                    .tos_uri
                    .as_ref()
                    .map(ToString::to_string),
            }),
        ),
        Err(_) => (
            [PromptValue::SelectAccount].into_iter().collect(),
            false,
            None,
            None,
            None,
        ),
    };

    let is_device = ctx
        .services()
        .oidc_device_authorization()
        .login_request(&login)
        .await?
        .is_some();
    let continue_uri = if login.status == LoginStatus::AUTHENTICATED {
        Some(if is_device {
            format!("/device?login_id={}", encode(&id))
        } else if let Some(session_oid) = login.session_oid
            && parse_session_header(&ctx, req.headers())
                .await
                .iter()
                .any(|entry| entry.session_oid == session_oid)
        {
            protocol_continue_uri_with_handoff(&ctx, &id, login.oid.as_uuid(), session_oid).await?
        } else {
            protocol_continue_uri(&ctx, &id)?
        })
    } else {
        None
    };
    let email_code_resend_available_at = ctx
        .services()
        .login()
        .email_code_resend_available_at(&login)
        .await?;
    let password_reset_available = ctx
        .services()
        .login()
        .password_reset_offered(&login)
        .await?;
    let password_reset_resend_available_at = ctx
        .services()
        .login()
        .password_reset_resend_available_at(&login)
        .await?;
    let registration_available = ctx.services().login().registration_offered(&login);
    let registration_resend_available_at = ctx
        .services()
        .login()
        .registration_resend_available_at(&login)
        .await?;
    let preferred_credential_type =
        login::preferred_credential_type(&login, &credential_types, mfa_preference);
    let credential_types = login::challenge_credential_types(&login, &credential_types);
    let enrollment_methods = if login.status == LoginStatus::MFA_ENROLLMENT_REQUIRED {
        ctx.services().login().enrollment_methods(&login)
    } else {
        Vec::new()
    };
    let challenge_uri = if login.status == LoginStatus::PASSWORD_CHANGE_REQUIRED {
        Some(login_password_change_uri(&id, ui_locales.as_deref()))
    } else if !enrollment_methods.is_empty() && user.is_some() {
        Some(login_enrollment_uri(
            &id,
            &enrollment_methods,
            ui_locales.as_deref(),
        ))
    } else if user.is_some()
        && (stored_request_has_prompt(Some(&prompt), PromptValue::Login)
            || requires_reauthentication)
        && let Some(credential_type) = preferred_credential_type
    {
        Some(login_challenge_uri(
            &id,
            credential_type.as_ref(),
            ui_locales.as_deref(),
        ))
    } else {
        None
    };

    render_json(
        res,
        StatusCode::OK,
        LoginStatusResponse {
            client,
            id,
            status: login.status,
            restart_available,
            sign_in_again_uri,
            user,
            identifier: concealed_identifier,
            credential_types,
            preferred_credential_type,
            prompt: {
                let mut values = prompt.iter().map(AsRef::as_ref).collect::<Vec<_>>();
                values.sort_unstable();
                values.join(" ")
            },
            requires_reauthentication,
            login_hint,
            challenge_uri,
            enrollment_methods,
            ui_locales,
            email_code_resend_available_at,
            password_reset_available,
            password_reset_resend_available_at,
            registration_available,
            registration_resend_available_at,
            continue_uri,
        },
    );
    Ok(())
}

pub(super) fn login_enrollment_uri(
    login_id: &str,
    methods: &[CredentialType],
    ui_locales: Option<&[String]>,
) -> String {
    // With a choice, the user picks the credential first.
    let page = match methods {
        [CredentialType::Passkey] => "passkey-setup",
        [_] => "mfa-setup",
        _ => "mfa-method",
    };
    let mut query = Serializer::new(String::new());
    query.append_pair("login_id", login_id);
    if let Some(ui_locales) = ui_locales.filter(|values| !values.is_empty()) {
        query.append_pair("ui_locales", &ui_locales.join(" "));
    }
    format!("/login/{page}?{}", query.finish())
}

pub(super) fn login_challenge_uri(
    login_id: &str,
    credential_type: &str,
    ui_locales: Option<&[String]>,
) -> String {
    let mut query = Serializer::new(String::new());
    query.append_pair("login_id", login_id);
    if let Some(ui_locales) = ui_locales.filter(|values| !values.is_empty()) {
        query.append_pair("ui_locales", &ui_locales.join(" "));
    }
    let method = match credential_type {
        "recovery_code" => "recovery-code",
        method => method,
    };
    format!("/login/{}?{}", encode(method), query.finish())
}

#[handler]
pub(super) async fn select_account(
    depot: &mut Depot,
    req: &mut Request,
    res: &mut Response,
) -> JsonWebResult<()> {
    let ctx = app_state(depot)?;
    let headers: HeaderMap = req.headers().clone();
    let body: SelectAccountRequest = parse_json(req).await?;

    let device_login = ctx
        .services()
        .oidc_authorize()
        .load_login_by_protected_id(&body.login_id)
        .await?;
    let is_device = ctx
        .services()
        .oidc_device_authorization()
        .login_request(&device_login)
        .await?
        .is_some();
    // A forced login or AAL elevation is bound to the original subject. It
    // must never become an account-selection flow.
    if !is_device {
        ctx.services()
            .oidc_authorize()
            .ensure_account_selection_allowed(&body.login_id)
            .await?;
    }

    let session_oid = unprotect_session_id(&ctx, &body.id).await?;
    let session = ctx.services().session().select_session(session_oid).await?;
    let selected = build_selected_session_state(&ctx, &headers, session.oid).await?;
    if is_device {
        ctx.services()
            .oidc_device_authorization()
            .complete_login(&device_login, session.oid)
            .await?;
    } else {
        ctx.services()
            .oidc_authorize()
            .record_selection_by_login(
                &body.login_id,
                session.oid,
                session.user_oid.as_uuid(),
                Some(selected.protected_session_id.clone()),
                SelectionSource::AccountPicker,
            )
            .await?;
    }

    let resp = SelectAccountResponse {
        status: "ok",
        session: SessionInfo {
            id: selected.protected_session_id.clone(),
            expires_at: session.expires_at,
        },
        sessions: selected.protected_session_ids,
        continue_uri: if is_device {
            format!("/device?login_id={}", encode(&body.login_id))
        } else {
            protocol_continue_uri_with_handoff(
                &ctx,
                &body.login_id,
                device_login.oid.as_uuid(),
                session.oid,
            )
            .await?
        },
    };

    render_json(res, StatusCode::OK, resp);
    Ok(())
}

#[handler]
pub(super) async fn identifier(
    depot: &mut Depot,
    req: &mut Request,
    res: &mut Response,
) -> JsonWebResult<()> {
    let ctx = app_state(depot)?;
    let body: IdentifierRequest = parse_json(req).await?;

    let login_oid = ctx
        .services()
        .oidc_authorize()
        .decrypt_login_id(&body.id)
        .await?;
    let result = ctx
        .services()
        .login()
        .identify(login_oid, &body.identifier)
        .await?;
    let protected_id = ctx
        .services()
        .oidc_authorize()
        .encrypt_login_id(result.login.oid)
        .await?;

    let resp = IdentifierResponse {
        id: protected_id,
        status: LoginStatus::IdentifierVerified,
        credential_types: result.credential_types,
        preferred_credential_type: result.preferred_credential_type,
        identifier: result.login.concealed_identifier().map(str::to_owned),
        user: result.user.map(|user| UserDisplayInfo {
            email: user.email,
            name: user.name,
            picture: user.picture,
        }),
    };

    render_json(res, StatusCode::OK, resp);
    Ok(())
}

#[handler]
pub(super) async fn restart_login(
    depot: &mut Depot,
    req: &mut Request,
    res: &mut Response,
) -> JsonWebResult<()> {
    let ctx = app_state(depot)?;
    let body: RestartLoginRequest = parse_json(req).await?;
    let id = ctx
        .services()
        .oidc_authorize()
        .restart_login_flow(&body.id)
        .await?;

    render_json(res, StatusCode::CREATED, RestartLoginResponse { id });
    Ok(())
}

#[handler]
pub(super) async fn switch_login(
    depot: &mut Depot,
    req: &mut Request,
    res: &mut Response,
) -> JsonWebResult<()> {
    let ctx = app_state(depot)?;
    let body: SwitchLoginRequest = parse_json(req).await?;
    let id = ctx
        .services()
        .oidc_authorize()
        .switch_login_account(&body.id)
        .await?;

    render_json(res, StatusCode::OK, SwitchLoginResponse { id });
    Ok(())
}

#[handler]
pub(super) async fn passkey_options(
    depot: &mut Depot,
    req: &mut Request,
    res: &mut Response,
) -> JsonWebResult<()> {
    #[derive(serde::Deserialize)]
    struct Input {
        id: String,
    }
    let ctx = app_state(depot)?;
    let body: Input = parse_json(req).await?;
    let login_oid = ctx
        .services()
        .oidc_authorize()
        .decrypt_login_id(&body.id)
        .await?;
    let options = ctx.services().login().passkey_options(login_oid).await?;
    let options =
        PasskeyOptions::try_from(options).map_err(|_| common::error::InternalError.into_error())?;
    render_json(res, StatusCode::OK, options);
    Ok(())
}

/// `POST /api/auth/login/email-code`
///
/// Email a one-time code and a sign-in link for a login waiting for its
/// first factor. While the login conceals whether an account exists, the
/// answer is the same whether or not anything was sent.
#[handler]
pub(super) async fn email_code(
    depot: &mut Depot,
    req: &mut Request,
    res: &mut Response,
) -> JsonWebResult<()> {
    let ctx = app_state(depot)?;
    let body: EmailCodeRequestBody = parse_json(req).await?;
    let target = login_email_target(&ctx, "login/email", &body.id, body.locales).await?;
    let sent = ctx
        .services()
        .login()
        .send_email_code(login::EmailCodeRequest {
            login_oid: target.login_oid,
            locales: target.locales,
            application_name: target.application_name,
            link_prefix: target.link_prefix,
        })
        .await?;
    render_email_sent(res, sent);
    Ok(())
}

/// Where an email requested for a login leads and how it is written.
pub(super) struct LoginEmailTarget {
    pub login_oid: identity_domain::authentication::LoginOid,
    /// Locales of the authorization request, then those of the browser.
    pub locales: Vec<String>,
    pub application_name: Option<String>,
    /// The page the email links to, up to the token.
    pub link_prefix: String,
}

/// Resolve an email requested for `login_id` that links to the login
/// application page `route`.
pub(super) async fn login_email_target(
    ctx: &crate::infrastructure::AppState,
    route: &str,
    login_id: &str,
    browser_locales: Vec<String>,
) -> Result<LoginEmailTarget, AppError> {
    let authorize = ctx.services().oidc_authorize();
    let login_oid = authorize.decrypt_login_id(login_id).await?;
    let (application_name, ui_locales) =
        match authorize.load_continue_context_by_login(login_id).await {
            Ok(context) => (
                Some(context.client.client().name.clone()),
                context.stored.request.ui_locales,
            ),
            Err(_) => (None, None),
        };
    let link_prefix = login_link_prefix(ctx, route, login_id, ui_locales.as_deref())?;
    let mut locales = ui_locales.unwrap_or_default();
    locales.extend(browser_locales);
    Ok(LoginEmailTarget {
        login_oid,
        locales,
        application_name,
        link_prefix,
    })
}

pub(super) fn render_email_sent(res: &mut Response, sent: login::LoginEmailSent) {
    render_json(
        res,
        StatusCode::OK,
        EmailCodeResponse {
            status: "sent",
            expires_at: sent.expires_at,
            resend_available_at: sent.resend_available_at,
        },
    );
}

/// The login application page `route` for `login_id`, ending where an
/// emailed link token is appended.
fn login_link_prefix(
    ctx: &crate::infrastructure::AppState,
    route: &str,
    login_id: &str,
    ui_locales: Option<&[String]>,
) -> Result<String, AppError> {
    let login_domain = ctx
        .services()
        .app_settings()
        .current()
        .login_domain
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| authorize_http::error::LoginDomainNotConfigured::new(route).into_error())?;
    let mut url = url::Url::parse(login_domain.trim())
        .and_then(|base| base.join(route))
        .map_err(|error| {
            authorize_http::error::LoginDomainNotConfigured::new(route).with_source(error)
        })?;
    {
        let mut query = url.query_pairs_mut();
        query.append_pair("login_id", login_id);
        if let Some(ui_locales) = ui_locales.filter(|values| !values.is_empty()) {
            query.append_pair("ui_locales", &ui_locales.join(" "));
        }
    }
    // The token is base64url, so it needs no further encoding.
    Ok(format!("{url}&token="))
}

#[cfg(test)]
mod tests {
    use identity_domain::user::CredentialType;

    use super::login_enrollment_uri;

    #[test]
    fn enrollment_leads_to_the_only_method_or_to_the_choice() {
        assert_eq!(
            login_enrollment_uri("abc", &[CredentialType::Passkey], None),
            "/login/passkey-setup?login_id=abc"
        );
        assert_eq!(
            login_enrollment_uri("abc", &[CredentialType::Otp], None),
            "/login/mfa-setup?login_id=abc"
        );
        assert_eq!(
            login_enrollment_uri(
                "abc",
                &[CredentialType::Passkey, CredentialType::Otp],
                Some(&["zh-CN".to_owned(), "en".to_owned()]),
            ),
            "/login/mfa-method?login_id=abc&ui_locales=zh-CN+en"
        );
    }
}
