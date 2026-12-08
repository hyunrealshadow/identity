use std::{collections::HashMap, sync::Arc};

use async_trait::async_trait;
use base64::Engine;
use identity_domain::{
    authentication::{SessionOid, repository::LoginRepository},
    client_authorization::{ClientAuthorization, ClientAuthorizationType},
    key::{
        JwaSigningAlgorithm, KeyData, KeyDescriptor, KeyJwk, KeyJwkOid, KeyOid, KeyType, KeyUse,
        KeyWithMaterial, PublicJwk,
        material::{AsymmetricKeyData, SymmetricKeyAlgorithm, SymmetricKeyData},
    },
    openid_connect::{
        OpenIdConnectClient, OpenIdConnectClientRepository, OpenIdConnectClientRepositoryError,
        OpenIdConnectCredential, OpenIdConnectCredentialData, OpenIdConnectCredentialRepository,
        OpenIdConnectCredentialType,
    },
    user::{User, UserOid},
};
use jiff::Timestamp;
use josekit::{
    jwe::{ECDH_ES, JweHeader, RSA_OAEP, serialize_compact},
    jwk::{
        KeyPair,
        alg::ec::{EcCurve, EcKeyPair},
    },
    jws::{JwsHeader, RS256},
    jwt,
    jwt::JwtPayload,
};
use openssl::rsa::Rsa;
use serde_json::json;
use url::Url;
use uuid::Uuid;

use super::{AuthorizationRequestParams, AuthorizeService, AuthorizeServiceDependencies};
use crate::{
    data_protection::{
        DATA_PROTECTION_KEY_SIZE, DataProtectionCipher, DataProtector, DataProtectorImpl,
    },
    openid_connect::provider::{OpenIdProviderService, SigningAlgorithmDetector},
    setting::{AppSettings, InstallationSettings},
};

mod fixtures;
mod flow;
mod flow_decision;
mod interaction;
mod par;
mod request_object;
mod third_party_initiated;
mod validation;
