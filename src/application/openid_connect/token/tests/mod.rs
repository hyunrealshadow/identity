use std::sync::Arc;

use async_trait::async_trait;
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use identity_domain::key::{DataProtectionKeyRing, JwsAlgorithm};
use jiff::{SignedDuration, Timestamp};
use josekit::{
    jwk::{
        Jwk, KeyPair,
        alg::{
            ec::{EcCurve, EcKeyPair},
            ed::{EdCurve, EdKeyPair},
            rsa::RsaKeyPair,
            rsapss::RsaPssKeyPair,
        },
    },
    jws::{
        ES256, ES256K, ES384, ES512, EdDSA, HS256, HS384, HS512, JwsHeader, PS256, PS384, PS512,
        RS256, RS384, RS512,
    },
    jwt,
    jwt::JwtPayload,
    util::{SHA_256, SHA_384, SHA_512},
};
use sha2::{Digest, Sha256, Sha384, Sha512};
use uuid::Uuid;

use self::fixtures::{
    InMemoryClientRepository, InMemoryDataProtector, InMemoryUserRepository,
    MockGrantArtifactRepository, ScopedClaimsClientRepository, cred_repo_with, provider_service,
};
use super::{
    AuthorizationCodeGrantParams, ClientCredentialsGrantParams, DeviceCodeGrantParams,
    RefreshTokenGrantParams, TokenService, TokenServiceDependencies, verify_pkce,
};
use crate::{
    application::{
        error::AppError,
        key::asymmetric::{AsymmetricKeyService, GeneratedKeyJwk, KeyJwkGenerator},
        openid_connect::provider::OpenIdProviderService,
    },
    domain::{
        client::{
            ClientCredentialData, ClientCredentialOid, ClientCredentialRecord,
            ClientCredentialSummary, ClientCredentialType, ClientOid, ClientRepository,
            OpenIdConnectClient,
        },
        key::{
            JwaSigningAlgorithm, KeyData, KeyDescriptor, KeyJwk, KeyJwkOid, KeyOid, KeyType,
            KeyUse, KeyWithMaterial,
            generator::{AsymmetricKeyGenerator, AsymmetricKeySpec, KeyMaterialError},
            material::AsymmetricKeyData,
        },
        oauth_grant::{
            AuthorizationCodeData, ClientAuthorizationData, ClientAuthorizationType,
            GrantArtifactRepository, RefreshTokenData,
        },
        protocol::claim::JwtClaimNames,
        user::{
            User, UserOid,
            repository::{UserRepository, UserRepositoryError},
        },
    },
    install::settings::InstallationSettings,
    key::runtime::{RuntimeKeyRing, RuntimeKeyRingProvider, RuntimeSigningKey},
    openid_connect::{
        signing::OidcTokenCrypto,
        tests::fixtures::{
            client::{test_client, test_metadata, test_platforms, test_scopes},
            key_ring::opened_key_ring,
            mocks::MockKeyRepository,
        },
        user_info::{UserInfoService, UserInfoServiceDependencies},
    },
    setting::AppSettings,
};

use signing::*;

mod auth;
mod exchange;
mod fixtures;
mod helpers;
mod introspection;
mod opaque_access_token;
mod revocation;

mod signing;
