mod hpke;
mod ml_dsa;

pub use self::hpke::validate_encryption_public_jwk;

use anyhow::anyhow;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use josekit::{
    JoseError,
    jwe::{
        ECDH_ES, ECDH_ES_A128KW, ECDH_ES_A256KW, JweDecrypter, JweEncrypter, JweHeader, RSA_OAEP,
        RSA_OAEP_256, deserialize_compact, serialize_compact,
    },
    jwk::Jwk,
    jws::{
        ES256, ES256K, ES384, ES512, EdDSA, HS256, HS384, HS512, JwsSigner, JwsVerifier, PS256,
        PS384, PS512, RS256, RS384, RS512,
    },
    jwt,
    jwt::JwtPayload,
};
use serde_json::to_vec;
use sha2::{Digest, Sha256, Sha384, Sha512};
use shake::{ExtendableOutput, Shake256, Update, XofReader};

use self::ml_dsa::{MlDsaJwsSigner, MlDsaJwsVerifier};
use crate::domain::key::{JwaSigningAlgorithm, PublicJwk, TokenHashAlgorithm};

pub const REQUEST_OBJECT_ENCRYPTION_ALGORITHMS: &[&str] = &[
    "HPKE-9",
    "HPKE-9-KE",
    "HPKE-12",
    "HPKE-12-KE",
    "HPKE-13",
    "HPKE-13-KE",
    "RSA-OAEP",
    "RSA-OAEP-256",
    "ECDH-ES",
    "ECDH-ES+A128KW",
    "ECDH-ES+A256KW",
];

/// Content encryption for every algorithm but HPKE Integrated Encryption,
/// whose JWE carries no "enc" (draft-ietf-jose-hpke-encrypt-22, Section 5).
pub const REQUEST_OBJECT_CONTENT_ENCRYPTION_ALGORITHMS: &[&str] =
    &["A128CBC-HS256", "A256CBC-HS512", "A128GCM", "A256GCM"];

pub fn request_object_encryption_algorithms() -> Vec<String> {
    REQUEST_OBJECT_ENCRYPTION_ALGORITHMS
        .iter()
        .map(|value| (*value).to_owned())
        .collect()
}

pub fn request_object_content_encryption_algorithms() -> Vec<String> {
    REQUEST_OBJECT_CONTENT_ENCRYPTION_ALGORITHMS
        .iter()
        .map(|value| (*value).to_owned())
        .collect()
}

pub fn asymmetric_verifier_from_pem(
    alg: &str,
    public_key_pem: &[u8],
) -> Result<Box<dyn JwsVerifier>, JoseError> {
    let jwa: JwaSigningAlgorithm = alg
        .parse()
        .map_err(|_| JoseError::InvalidJwsFormat(anyhow!("unsupported JWS alg: {alg}")))?;
    match jwa {
        JwaSigningAlgorithm::MlDsa44
        | JwaSigningAlgorithm::MlDsa65
        | JwaSigningAlgorithm::MlDsa87 => MlDsaJwsVerifier::from_pem(jwa, public_key_pem)
            .map(|value| Box::new(value) as Box<dyn JwsVerifier>),
        JwaSigningAlgorithm::Rs256 => RS256
            .verifier_from_pem(public_key_pem)
            .map(|value| Box::new(value) as Box<dyn JwsVerifier>),
        JwaSigningAlgorithm::Rs384 => RS384
            .verifier_from_pem(public_key_pem)
            .map(|value| Box::new(value) as Box<dyn JwsVerifier>),
        JwaSigningAlgorithm::Rs512 => RS512
            .verifier_from_pem(public_key_pem)
            .map(|value| Box::new(value) as Box<dyn JwsVerifier>),
        JwaSigningAlgorithm::Ps256 => PS256
            .verifier_from_pem(public_key_pem)
            .map(|value| Box::new(value) as Box<dyn JwsVerifier>),
        JwaSigningAlgorithm::Ps384 => PS384
            .verifier_from_pem(public_key_pem)
            .map(|value| Box::new(value) as Box<dyn JwsVerifier>),
        JwaSigningAlgorithm::Ps512 => PS512
            .verifier_from_pem(public_key_pem)
            .map(|value| Box::new(value) as Box<dyn JwsVerifier>),
        JwaSigningAlgorithm::Es256 => ES256
            .verifier_from_pem(public_key_pem)
            .map(|value| Box::new(value) as Box<dyn JwsVerifier>),
        JwaSigningAlgorithm::Es384 => ES384
            .verifier_from_pem(public_key_pem)
            .map(|value| Box::new(value) as Box<dyn JwsVerifier>),
        JwaSigningAlgorithm::Es512 => ES512
            .verifier_from_pem(public_key_pem)
            .map(|value| Box::new(value) as Box<dyn JwsVerifier>),
        JwaSigningAlgorithm::Es256k => ES256K
            .verifier_from_pem(public_key_pem)
            .map(|value| Box::new(value) as Box<dyn JwsVerifier>),
        JwaSigningAlgorithm::EdDsa => EdDSA
            .verifier_from_pem(public_key_pem)
            .map(|value| Box::new(value) as Box<dyn JwsVerifier>),
    }
}

pub fn asymmetric_verifier_from_public_jwk(
    alg: &str,
    jwk: &PublicJwk,
) -> Result<Box<dyn JwsVerifier>, JoseError> {
    let jwa: JwaSigningAlgorithm = alg
        .parse()
        .map_err(|_| JoseError::InvalidJwsFormat(anyhow!("unsupported JWS alg: {alg}")))?;
    if jwa.is_post_quantum() {
        return MlDsaJwsVerifier::from_public_jwk(jwa, jwk)
            .map(|value| Box::new(value) as Box<dyn JwsVerifier>);
    }

    let jwk = public_jwk_to_jose(jwk)?;
    match jwa {
        JwaSigningAlgorithm::Rs256 => RS256
            .verifier_from_jwk(&jwk)
            .map(|value| Box::new(value) as Box<dyn JwsVerifier>),
        JwaSigningAlgorithm::Rs384 => RS384
            .verifier_from_jwk(&jwk)
            .map(|value| Box::new(value) as Box<dyn JwsVerifier>),
        JwaSigningAlgorithm::Rs512 => RS512
            .verifier_from_jwk(&jwk)
            .map(|value| Box::new(value) as Box<dyn JwsVerifier>),
        JwaSigningAlgorithm::Ps256 => PS256
            .verifier_from_jwk(&jwk)
            .map(|value| Box::new(value) as Box<dyn JwsVerifier>),
        JwaSigningAlgorithm::Ps384 => PS384
            .verifier_from_jwk(&jwk)
            .map(|value| Box::new(value) as Box<dyn JwsVerifier>),
        JwaSigningAlgorithm::Ps512 => PS512
            .verifier_from_jwk(&jwk)
            .map(|value| Box::new(value) as Box<dyn JwsVerifier>),
        JwaSigningAlgorithm::Es256 => ES256
            .verifier_from_jwk(&jwk)
            .map(|value| Box::new(value) as Box<dyn JwsVerifier>),
        JwaSigningAlgorithm::Es384 => ES384
            .verifier_from_jwk(&jwk)
            .map(|value| Box::new(value) as Box<dyn JwsVerifier>),
        JwaSigningAlgorithm::Es512 => ES512
            .verifier_from_jwk(&jwk)
            .map(|value| Box::new(value) as Box<dyn JwsVerifier>),
        JwaSigningAlgorithm::Es256k => ES256K
            .verifier_from_jwk(&jwk)
            .map(|value| Box::new(value) as Box<dyn JwsVerifier>),
        JwaSigningAlgorithm::EdDsa => EdDSA
            .verifier_from_jwk(&jwk)
            .map(|value| Box::new(value) as Box<dyn JwsVerifier>),
        JwaSigningAlgorithm::MlDsa44
        | JwaSigningAlgorithm::MlDsa65
        | JwaSigningAlgorithm::MlDsa87 => unreachable!("handled above"),
    }
}

pub fn hmac_verifier_from_bytes(
    alg: &str,
    secret: &[u8],
) -> Result<Box<dyn JwsVerifier>, JoseError> {
    match alg {
        "HS256" => HS256
            .verifier_from_bytes(secret)
            .map(|value| Box::new(value) as Box<dyn JwsVerifier>),
        "HS384" => HS384
            .verifier_from_bytes(secret)
            .map(|value| Box::new(value) as Box<dyn JwsVerifier>),
        "HS512" => HS512
            .verifier_from_bytes(secret)
            .map(|value| Box::new(value) as Box<dyn JwsVerifier>),
        _ => Err(JoseError::InvalidJwsFormat(anyhow!(
            "unsupported JWS alg: {alg}"
        ))),
    }
}

pub fn asymmetric_signer_from_pem(
    alg: &str,
    private_key_pem: &[u8],
) -> Result<Box<dyn JwsSigner>, JoseError> {
    let jwa: JwaSigningAlgorithm = alg
        .parse()
        .map_err(|_| JoseError::InvalidJwsFormat(anyhow!("unsupported JWS alg: {alg}")))?;
    match jwa {
        JwaSigningAlgorithm::MlDsa44
        | JwaSigningAlgorithm::MlDsa65
        | JwaSigningAlgorithm::MlDsa87 => MlDsaJwsSigner::from_pem(jwa, private_key_pem)
            .map(|value| Box::new(value) as Box<dyn JwsSigner>),
        JwaSigningAlgorithm::Rs256 => RS256
            .signer_from_pem(private_key_pem)
            .map(|value| Box::new(value) as Box<dyn JwsSigner>),
        JwaSigningAlgorithm::Rs384 => RS384
            .signer_from_pem(private_key_pem)
            .map(|value| Box::new(value) as Box<dyn JwsSigner>),
        JwaSigningAlgorithm::Rs512 => RS512
            .signer_from_pem(private_key_pem)
            .map(|value| Box::new(value) as Box<dyn JwsSigner>),
        JwaSigningAlgorithm::Ps256 => PS256
            .signer_from_pem(private_key_pem)
            .map(|value| Box::new(value) as Box<dyn JwsSigner>),
        JwaSigningAlgorithm::Ps384 => PS384
            .signer_from_pem(private_key_pem)
            .map(|value| Box::new(value) as Box<dyn JwsSigner>),
        JwaSigningAlgorithm::Ps512 => PS512
            .signer_from_pem(private_key_pem)
            .map(|value| Box::new(value) as Box<dyn JwsSigner>),
        JwaSigningAlgorithm::Es256 => ES256
            .signer_from_pem(private_key_pem)
            .map(|value| Box::new(value) as Box<dyn JwsSigner>),
        JwaSigningAlgorithm::Es384 => ES384
            .signer_from_pem(private_key_pem)
            .map(|value| Box::new(value) as Box<dyn JwsSigner>),
        JwaSigningAlgorithm::Es512 => ES512
            .signer_from_pem(private_key_pem)
            .map(|value| Box::new(value) as Box<dyn JwsSigner>),
        JwaSigningAlgorithm::Es256k => ES256K
            .signer_from_pem(private_key_pem)
            .map(|value| Box::new(value) as Box<dyn JwsSigner>),
        JwaSigningAlgorithm::EdDsa => EdDSA
            .signer_from_pem(private_key_pem)
            .map(|value| Box::new(value) as Box<dyn JwsSigner>),
    }
}

pub fn decode_with_verifier(
    token: &str,
    verifier: &dyn JwsVerifier,
) -> Result<JwtPayload, JoseError> {
    let (payload, _) = jwt::decode_with_verifier(token, verifier)?;
    Ok(payload)
}

pub fn public_jwk_to_jose(jwk: &PublicJwk) -> Result<Jwk, JoseError> {
    let wire = crate::key::jwk_wire::PublicJwkWire::from(jwk);
    let jwk_json = to_vec(&wire).map_err(|error| JoseError::InvalidJwkFormat(error.into()))?;
    Jwk::from_bytes(&jwk_json)
}

/// Encrypts to `public_jwk`. `content_enc` is the "enc" algorithm, which HPKE
/// Integrated Encryption has none of and every other algorithm requires.
pub fn encrypt_compact_with_public_jwk_with_content_type(
    plaintext: &[u8],
    public_jwk: &PublicJwk,
    encryption_alg: &str,
    content_enc: Option<&str>,
    content_type: Option<&str>,
) -> Result<String, JoseError> {
    let suite = hpke::HpkeSuite::from_alg(encryption_alg);
    if let Some(suite) = suite
        && suite.is_integrated()
    {
        if content_enc.is_some() {
            return Err(JoseError::InvalidJweFormat(anyhow!(
                "HPKE Integrated Encryption takes no \"enc\""
            )));
        }
        return hpke::encrypt_hpke_integrated(plaintext, public_jwk, suite, content_type);
    }
    let content_enc = content_enc.ok_or_else(|| {
        JoseError::InvalidJweFormat(anyhow!("{encryption_alg} requires an \"enc\""))
    })?;
    if let Some(suite) = suite {
        let encrypter = hpke::HpkeKeyEncrypter::from_public_jwk(suite, public_jwk)?;
        let mut header = JweHeader::new();
        header.set_algorithm(encryption_alg);
        header.set_content_encryption(content_enc);
        if let Some(kid) = public_jwk.key_id() {
            header.set_key_id(kid);
        }
        if let Some(content_type) = content_type {
            header.set_content_type(content_type);
        }
        return serialize_compact(plaintext, &header, &encrypter);
    }

    let jwk = public_jwk_to_jose(public_jwk)?;
    let encrypter = jwe_encrypter_from_public_jwk(encryption_alg, &jwk)?;
    let mut header = JweHeader::new();
    header.set_algorithm(encryption_alg);
    header.set_content_encryption(content_enc);
    if let Some(content_type) = content_type {
        header.set_content_type(content_type);
    }

    serialize_compact(plaintext, &header, &*encrypter)
}

pub fn decrypt_compact_with_private_pem(
    compact: &str,
    private_key_pem: &[u8],
    encryption_alg: &str,
) -> Result<(Vec<u8>, JweHeader), JoseError> {
    if let Some(suite) = hpke::HpkeSuite::from_alg(encryption_alg) {
        if suite.is_integrated() {
            return hpke::decrypt_hpke_integrated(compact, private_key_pem, suite);
        }
        let decrypter = hpke::HpkeKeyDecrypter::from_pem(suite, private_key_pem)?;
        return deserialize_compact(compact, &decrypter);
    }
    let decrypter = jwe_decrypter_from_private_pem(encryption_alg, private_key_pem)?;
    deserialize_compact(compact, &*decrypter)
}

pub fn front_channel_hash(value: &str, alg: &str) -> Result<String, JoseError> {
    let jwa: JwaSigningAlgorithm = alg
        .parse()
        .map_err(|_| JoseError::InvalidJwsFormat(anyhow!("unsupported JWS alg: {alg}")))?;

    Ok(match jwa.token_hash_algorithm() {
        TokenHashAlgorithm::Sha384 => {
            let digest = Sha384::digest(value.as_bytes());
            URL_SAFE_NO_PAD.encode(&digest[..24])
        }
        TokenHashAlgorithm::Sha512 => {
            let digest = Sha512::digest(value.as_bytes());
            URL_SAFE_NO_PAD.encode(&digest[..32])
        }
        TokenHashAlgorithm::Shake256_64 => {
            let mut hasher = Shake256::default();
            hasher.update(value.as_bytes());
            let mut reader = hasher.finalize_xof();
            let mut digest = [0u8; 64];
            reader.read(&mut digest);
            URL_SAFE_NO_PAD.encode(&digest[..32])
        }
        TokenHashAlgorithm::Sha256 => {
            let digest = Sha256::digest(value.as_bytes());
            URL_SAFE_NO_PAD.encode(&digest[..16])
        }
    })
}

fn jwe_encrypter_from_public_jwk(alg: &str, jwk: &Jwk) -> Result<Box<dyn JweEncrypter>, JoseError> {
    match alg {
        "RSA-OAEP" => RSA_OAEP
            .encrypter_from_jwk(jwk)
            .map(|value| Box::new(value) as Box<dyn JweEncrypter>),
        "RSA-OAEP-256" => RSA_OAEP_256
            .encrypter_from_jwk(jwk)
            .map(|value| Box::new(value) as Box<dyn JweEncrypter>),
        "ECDH-ES" => ECDH_ES
            .encrypter_from_jwk(jwk)
            .map(|value| Box::new(value) as Box<dyn JweEncrypter>),
        "ECDH-ES+A128KW" => ECDH_ES_A128KW
            .encrypter_from_jwk(jwk)
            .map(|value| Box::new(value) as Box<dyn JweEncrypter>),
        "ECDH-ES+A256KW" => ECDH_ES_A256KW
            .encrypter_from_jwk(jwk)
            .map(|value| Box::new(value) as Box<dyn JweEncrypter>),
        _ => Err(JoseError::InvalidJweFormat(anyhow!(
            "unsupported JWE alg: {alg}"
        ))),
    }
}

fn jwe_decrypter_from_private_pem(
    alg: &str,
    private_key_pem: &[u8],
) -> Result<Box<dyn JweDecrypter>, JoseError> {
    match alg {
        "RSA-OAEP" => RSA_OAEP
            .decrypter_from_pem(private_key_pem)
            .map(|value| Box::new(value) as Box<dyn JweDecrypter>),
        "RSA-OAEP-256" => RSA_OAEP_256
            .decrypter_from_pem(private_key_pem)
            .map(|value| Box::new(value) as Box<dyn JweDecrypter>),
        "ECDH-ES" => ECDH_ES
            .decrypter_from_pem(private_key_pem)
            .map(|value| Box::new(value) as Box<dyn JweDecrypter>),
        "ECDH-ES+A128KW" => ECDH_ES_A128KW
            .decrypter_from_pem(private_key_pem)
            .map(|value| Box::new(value) as Box<dyn JweDecrypter>),
        "ECDH-ES+A256KW" => ECDH_ES_A256KW
            .decrypter_from_pem(private_key_pem)
            .map(|value| Box::new(value) as Box<dyn JweDecrypter>),
        _ => Err(JoseError::InvalidJweFormat(anyhow!(
            "unsupported JWE alg: {alg}"
        ))),
    }
}
