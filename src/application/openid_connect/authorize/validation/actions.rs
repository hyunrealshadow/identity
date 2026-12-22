use std::collections::HashSet;

use identity_domain::authentication::AuthenticationContextClass;
use identity_domain::client::{OAuthProtocolVersion, OpenIdConnectClient};
use identity_domain::oauth_grant::{
    AccessTokenPrincipal, AuthorizationRequest, CodeChallengeMethod, Display, PromptValue,
    ResponseMode, ResponseType,
};
use identity_domain::protocol::{ScopeSet, TokenEndpointAuthMethod};
use serde_json::Value;
use url::Url;
use uuid::Uuid;

use crate::{
    error::{
        AppError,
        codes::{authorize, common},
    },
    openid_connect::{
        authorize::{AuthorizationRequestParams, AuthorizeService},
        management,
    },
};

pub(super) struct LoadedAuthorizationClient {
    pub(super) params: AuthorizationRequestParams,
    pub(super) client: OpenIdConnectClient,
    pub(super) client_id: Uuid,
    pub(super) oauth_version: OAuthProtocolVersion,
}

struct InteractionParameters {
    display: Option<Display>,
    prompt: Option<HashSet<PromptValue>>,
    max_age: Option<i32>,
    request_uri: Option<Url>,
}

impl AuthorizeService {
    pub(super) async fn load_authorization_client(
        &self,
        mut params: AuthorizationRequestParams,
        pushed: bool,
    ) -> Result<LoadedAuthorizationClient, AppError> {
        Self::validate_request_parameter_conflicts(&params)?;

        if params.client_id.trim().is_empty()
            && let Some(request) = params.request.as_deref()
            && let Some(client_id) = Self::extract_request_object_client_id(request)?
        {
            params.client_id = client_id;
        }

        if params.client_id.trim().is_empty() {
            Self::validate_required_params(&params)?;
        }

        let client_id = identity_domain::protocol::identifier::parse_client_id(&params.client_id)
            .map_err(authorize::error::ClientIdInvalid::map_source())?;

        let client = self
            .client_repo
            .find_by_oid(identity_domain::client::ClientOid::from_uuid(client_id))
            .await
            .map_err(authorize::error::ClientLookupFailed::map_source())?
            .ok_or_else(|| authorize::error::ClientNotFound.into_error())?;

        if !pushed
            && (self
                .provider_service
                .pushed_authorization_settings()
                .require_pushed_authorization_requests
                || client
                    .metadata()
                    .settings
                    .require_pushed_authorization_requests)
        {
            return Err(common::error::InvalidRequest.into_error());
        }

        let oauth_version = self.provider_service.oauth_version(&client);

        Ok(LoadedAuthorizationClient {
            params,
            client,
            client_id,
            oauth_version,
        })
    }

    pub(super) async fn process_authorization_request_object(
        &self,
        mut params: AuthorizationRequestParams,
        client: &OpenIdConnectClient,
        pushed: bool,
    ) -> Result<AuthorizationRequestParams, AppError> {
        if let Some(raw_request_object) = self.resolve_request_object(client, &params).await? {
            let payload = self
                .parse_request_object_payload(client, &raw_request_object)
                .await?;
            if pushed
                && payload.get("client_id").and_then(Value::as_str)
                    != Some(params.client_id.as_str())
            {
                return Err(authorize::error::RequestObjectFieldMismatch::new()
                    .field("client_id")
                    .into_error());
            }
            Self::validate_request_object_claims(
                &params,
                &payload,
                &self.provider_service.issuer()?,
            )?;
            params = Self::merge_request_object_params(params, &payload)?;
        }

        Self::validate_id_token_hint_issuer(
            params.id_token_hint.as_deref(),
            &self.provider_service.issuer()?,
        )?;
        Self::validate_required_params(&params)?;

        Ok(params)
    }

    pub(super) async fn parse_authorization_parameters(
        &self,
        mut params: AuthorizationRequestParams,
        client: &OpenIdConnectClient,
        client_id: Uuid,
        oauth_version: OAuthProtocolVersion,
    ) -> Result<AuthorizationRequest, AppError> {
        let response_type = params
            .response_type
            .parse::<ResponseType>()
            .map_err(|error| {
                authorize::error::ResponseTypeInvalid::new(&params.response_type).with_source(error)
            })?;

        if !client.allows_response_type(&response_type) {
            return Err(authorize::error::ClientGrantNotAllowed.into_error());
        }

        let redirect_uri_was_supplied = !params.redirect_uri.trim().is_empty();
        if !redirect_uri_was_supplied
            && !ScopeSet::parse(&params.scope).is_ok_and(|scope| scope.contains_openid())
            && let Some(only_uri) = client.single_redirect_uri()
        {
            params.redirect_uri = only_uri.to_owned();
        }
        if params.redirect_uri.trim().is_empty() {
            return Err(authorize::error::RequiredParamMissing::new("redirect_uri").into_error());
        }

        let redirect_uri = Url::parse(&params.redirect_uri)
            .map_err(authorize::error::RedirectUriInvalid::map_source())?;

        let response_mode = match params.response_mode.as_deref() {
            Some(value) => Some(value.parse::<ResponseMode>().map_err(|error| {
                authorize::error::ResponseModeInvalid::new(value).with_source(error)
            })?),
            None => None,
        };

        let scope = self
            .provider_service
            .resolve_client_scope(
                client,
                AccessTokenPrincipal::User,
                &params.resources,
                &params.scope,
            )
            .await?;
        let management = scope.has_management_scopes();
        if management {
            // Management authorization is code-only. Implicit/hybrid responses
            // would mint a front-channel management token without the required
            // code-exchange snapshot validation.
            if response_type != ResponseType::Code {
                return Err(authorize::error::ResponseTypeInvalid::new(&response_type).into_error());
            }
            if scope.contains_offline_access() {
                return Err(authorize::error::ScopeInvalid.into_error());
            }
        }

        Self::validate_client_scope_assignment(client, &scope)?;
        let resources = self
            .provider_service
            .validate_authorization_resources(&params.resources, &scope)
            .await?;
        self.provider_service
            .validate_client_resource_ceiling(
                client,
                &resources,
                &scope,
                AccessTokenPrincipal::User,
            )
            .await?;
        if management && !management::is_single_graphql_resource(&resources) {
            return Err(common::error::InvalidTarget.into_error());
        }

        // Business RBAC is code-only. The approval, exchange and online
        // validation paths all carry the same single-resource/S256 invariant.
        let rbac = self.provider_service.has_rbac_resource(&resources).await?;
        if rbac {
            if management {
                return Err(common::error::InvalidTarget.into_error());
            }
            if response_type != ResponseType::Code {
                return Err(authorize::error::ResponseTypeInvalid::new(&response_type).into_error());
            }
            if scope.has_api_scopes() {
                return Err(authorize::error::ScopeInvalid.into_error());
            }
            if resources.len() != 1 {
                return Err(common::error::InvalidTarget.into_error());
            }
        }

        // An identity token only exists in OIDC, so the response types that
        // ask for one demand `openid`. Code and token responses work as plain
        // OAuth authorizations without it (RFC 6749 §3.1.1); the token
        // endpoint then issues no ID token for that grant.
        if response_type.includes_id_token() && !scope.contains_openid() {
            return Err(authorize::error::OpenidScopeRequired.into_error());
        }
        let InteractionParameters {
            display,
            prompt,
            max_age,
            request_uri,
        } = Self::parse_interaction_parameters(&params, client, &scope)?;

        let code_challenge_method = Self::validate_authorization_pkce(
            client,
            oauth_version,
            &response_type,
            management || rbac,
            params.code_challenge.as_deref(),
            params.code_challenge_method.as_deref(),
        )?;

        let claims = params
            .claims
            .as_deref()
            .map(Self::parse_claims_request)
            .transpose()?;

        self.validate_redirect_uri(client, &params.redirect_uri)?;

        // Values this instance does not define can never be established, so
        // they are dropped; a request naming none of ours asks for nothing.
        let acr_values = params
            .acr_values
            .map(|value| AuthenticationContextClass::parse_list(value.split_whitespace()))
            .filter(|classes| !classes.is_empty())
            .or_else(|| {
                scope
                    .contains_openid()
                    .then(|| client.metadata().default_acr_values.clone())
                    .flatten()
            });
        let request = AuthorizationRequest {
            response_type,
            response_mode,
            client_id: identity_domain::client::ClientOid::from_uuid(client_id),
            redirect_uri,
            redirect_uri_raw: params.redirect_uri,
            redirect_uri_was_supplied,
            scope,
            resources,
            state: params.state,
            nonce: params.nonce,
            display,
            prompt,
            max_age,
            ui_locales: params
                .ui_locales
                .map(|value| value.split_whitespace().map(str::to_owned).collect()),
            claims_locales: params
                .claims_locales
                .map(|value| value.split_whitespace().map(str::to_owned).collect()),
            id_token_hint: params.id_token_hint,
            login_hint: params.login_hint,
            acr_values,
            claims,
            request_uri,
            code_challenge: params.code_challenge,
            code_challenge_method,
        };

        Ok(request)
    }

    fn parse_interaction_parameters(
        params: &AuthorizationRequestParams,
        client: &OpenIdConnectClient,
        scope: &ScopeSet,
    ) -> Result<InteractionParameters, AppError> {
        let display = match params.display.as_deref() {
            Some(value) => Some(value.parse::<Display>().map_err(|error| {
                authorize::error::DisplayValueInvalid::new(value).with_source(error)
            })?),
            None => None,
        };

        let prompt = match params.prompt.as_deref() {
            Some(value) => Some(
                value
                    .split_whitespace()
                    .map(|item| {
                        item.parse::<PromptValue>().map_err(|error| {
                            authorize::error::PromptValueInvalid::new(item).with_source(error)
                        })
                    })
                    .collect::<Result<HashSet<_>, _>>()?,
            ),
            None => None,
        };

        if let Some(ref prompt_set) = prompt
            && prompt_set.contains(&PromptValue::None)
            && prompt_set.len() > 1
        {
            return Err(authorize::error::PromptNoneCombined.into_error());
        }

        let max_age = params
            .max_age
            .as_deref()
            .map(|value| value.parse::<i32>())
            .transpose()
            .map_err(authorize::error::MaxAgeInvalid::map_source())?
            .or_else(|| {
                scope
                    .contains_openid()
                    .then_some(client.metadata().default_max_age)
                    .flatten()
            });
        if max_age.is_some_and(|value| value < 0) {
            return Err(authorize::error::MaxAgeInvalid.into_error());
        }

        let request_uri = params
            .request_uri
            .as_deref()
            .map(Url::parse)
            .transpose()
            .map_err(authorize::error::RequestUriInvalid::map_source())?;

        Ok(InteractionParameters {
            display,
            prompt,
            max_age,
            request_uri,
        })
    }

    fn validate_authorization_pkce(
        client: &OpenIdConnectClient,
        oauth_version: OAuthProtocolVersion,
        response_type: &ResponseType,
        management: bool,
        challenge: Option<&str>,
        method: Option<&str>,
    ) -> Result<Option<CodeChallengeMethod>, AppError> {
        let code_challenge_method = match method {
            Some(value) => Some(value.parse::<CodeChallengeMethod>().map_err(|error| {
                authorize::error::CodeChallengeMethodInvalid::new(value).with_source(error)
            })?),
            None => None,
        };

        let has_code_challenge = challenge.is_some_and(|challenge| !challenge.is_empty());
        if management {
            // Management authorization requires S256 PKCE even for
            // confidential clients, so a stolen code cannot be exchanged.
            if !has_code_challenge {
                return Err(
                    authorize::error::RequiredParamMissing::new("code_challenge").into_error(),
                );
            }
            if code_challenge_method != Some(CodeChallengeMethod::S256) {
                return Err(authorize::error::CodeChallengeMethodInvalid::new(
                    "S256 required for management",
                )
                .into_error());
            }
        }
        if challenge.is_some() || code_challenge_method.is_some() {
            if !has_code_challenge {
                return Err(
                    authorize::error::RequiredParamMissing::new("code_challenge").into_error(),
                );
            }
            if oauth_version == OAuthProtocolVersion::V2_1
                && code_challenge_method != Some(CodeChallengeMethod::S256)
            {
                return Err(
                    authorize::error::CodeChallengeMethodInvalid::new("S256 required").into_error(),
                );
            }
        }

        let public_only = client.metadata().effective_token_endpoint_auth_methods()
            == [TokenEndpointAuthMethod::None];
        if public_only && !client.metadata().settings.allow_public_client_flow {
            return Err(authorize::error::ResponseTypeInvalid::new(response_type).into_error());
        }
        if public_only && response_type.includes_code() {
            if !has_code_challenge {
                return Err(
                    authorize::error::RequiredParamMissing::new("code_challenge").into_error(),
                );
            }
            if code_challenge_method != Some(CodeChallengeMethod::S256) {
                return Err(
                    authorize::error::CodeChallengeMethodInvalid::new("S256 required").into_error(),
                );
            }
        }

        if oauth_version == OAuthProtocolVersion::V2_1 && response_type.includes_access_token() {
            return Err(authorize::error::ResponseTypeInvalid::new(response_type).into_error());
        }
        if oauth_version == OAuthProtocolVersion::V2_1
            && response_type.includes_code()
            && !has_code_challenge
        {
            return Err(authorize::error::RequiredParamMissing::new("code_challenge").into_error());
        }

        Ok(code_challenge_method)
    }
}
