use base64::{Engine as _, engine::general_purpose::STANDARD};
use der::{Decode, Encode, Reader, SliceReader, asn1::UintRef};
use identity_domain::key::{JwaSigningAlgorithm, model::AsymmetricKeyAlgorithm};
use josekit::{
    jwk::{
        Jwk,
        alg::{
            ec::{EcCurve, EcKeyPair},
            rsapss::RsaPssKeyPair,
        },
    },
    jws::{
        ES256, ES256K, ES384, ES512, EdDSA, JwsHeader, JwsSigner, PS256, PS384, PS512, RS256,
        RS384, RS512,
    },
    jwt,
    jwt::JwtPayload,
    util::{SHA_256, SHA_384, SHA_512},
};
use serde_json::json;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use x509_cert::{
    Certificate,
    ext::pkix::{KeyUsage, KeyUsages, name::GeneralName},
};

use crate::crypto::{
    certificate::generate_self_signed_certificate,
    key::{
        base64url_encode, generate_all_jwks_for_key, generate_ed25519_key, generate_p256_key,
        generate_rsa_key, public_jwk_from_private_key_pem,
    },
    x509::certificate_der,
};

/// Generates a minimal RSA 2048 key PEM and a self-signed cert PEM for testing.
fn test_rsa_key_and_cert() -> (String, String) {
    let data = generate_rsa_key(2048).unwrap();
    let now = jiff::Timestamp::now();
    let cert = generate_self_signed_certificate(
        &data.private_key,
        "test.example.com",
        &AsymmetricKeyAlgorithm::Rsa2048,
        now,
        now + jiff::SignedDuration::from_hours(24 * 90),
    )
    .unwrap();
    (data.private_key, cert)
}

/// Parses a PEM certificate strictly, as DER.
fn parse_certificate(pem: &str) -> Certificate {
    Certificate::from_der(&certificate_der(pem).unwrap()).unwrap()
}

/// The certificate's `keyUsage` extension and whether it is critical.
fn key_usage(pem: &str) -> (bool, KeyUsage) {
    let certificate = parse_certificate(pem);
    certificate
        .tbs_certificate()
        .get_extension::<KeyUsage>()
        .unwrap()
        .expect("keyUsage extension")
}

/// The certificate's dNSName subject alternative names.
pub(crate) fn subject_alt_names(pem: &str) -> Vec<String> {
    let certificate = parse_certificate(pem);
    let (_, san) = certificate
        .tbs_certificate()
        .get_extension::<x509_cert::ext::pkix::SubjectAltName>()
        .unwrap()
        .unwrap();
    san.0
        .iter()
        .filter_map(|name| match name {
            GeneralName::DnsName(name) => Some(name.as_str().to_owned()),
            _ => None,
        })
        .collect()
}

/// `r || s` from a DER `Ecdsa-Sig-Value`, each padded to `width` bytes.
fn ecdsa_raw_signature(der: &[u8], width: usize) -> Vec<u8> {
    let mut outer = SliceReader::new(der).unwrap();
    outer
        .sequence(|seq| {
            let mut raw = Vec::new();
            for _ in 0..2 {
                let int: UintRef<'_> = seq.decode()?;
                let bytes = int.as_bytes();
                raw.extend(std::iter::repeat_n(0, width - bytes.len()));
                raw.extend(bytes);
            }
            Ok::<_, der::Error>(raw)
        })
        .unwrap()
}

/// Checks a self-signed certificate's signature with the verifiers the
/// application itself uses, keyed by the JWS algorithm of its signature.
fn assert_self_signed(pem: &str, jws_alg: &str) {
    let certificate = parse_certificate(pem);
    let tbs = certificate.tbs_certificate().to_der().unwrap();
    let spki = certificate
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .unwrap();
    let public_pem =
        pem_rfc7468::encode_string("PUBLIC KEY", pem_rfc7468::LineEnding::LF, &spki).unwrap();
    let signature = certificate.signature().raw_bytes();
    let signature = match jws_alg {
        "ES256" | "ES256K" => ecdsa_raw_signature(signature, 32),
        "ES384" => ecdsa_raw_signature(signature, 48),
        "ES512" => ecdsa_raw_signature(signature, 66),
        _ => signature.to_vec(),
    };
    let verifier = identity_application::openid_connect::jose::asymmetric_verifier_from_pem(
        jws_alg,
        public_pem.as_bytes(),
    )
    .unwrap();
    verifier
        .verify(&tbs, &signature)
        .unwrap_or_else(|error| panic!("{jws_alg} certificate signature: {error}"));
}

#[test]
fn certificates_are_well_formed_and_self_signed_for_every_signing_algorithm() {
    use identity_domain::key::generator::{AsymmetricKeyGenerator, AsymmetricKeySpec};

    use crate::crypto::key::AsymmetricKeyGeneratorImpl;

    for (algorithm, signing, jws_alg) in [
        (AsymmetricKeyAlgorithm::Rsa2048, None, "RS256"),
        (AsymmetricKeyAlgorithm::Rsa4096, None, "RS512"),
        (
            AsymmetricKeyAlgorithm::Rsa2048,
            Some(JwaSigningAlgorithm::Ps256),
            "PS256",
        ),
        (
            AsymmetricKeyAlgorithm::Rsa3072,
            Some(JwaSigningAlgorithm::Ps384),
            "PS384",
        ),
        (
            AsymmetricKeyAlgorithm::Rsa2048,
            Some(JwaSigningAlgorithm::Ps512),
            "PS512",
        ),
        (AsymmetricKeyAlgorithm::EcdsaP256, None, "ES256"),
        (AsymmetricKeyAlgorithm::EcdsaP384, None, "ES384"),
        (AsymmetricKeyAlgorithm::EcdsaP521, None, "ES512"),
        (AsymmetricKeyAlgorithm::EcdsaSecp256k1, None, "ES256K"),
        (AsymmetricKeyAlgorithm::Ed25519, None, "EdDSA"),
        (AsymmetricKeyAlgorithm::Ed448, None, "EdDSA"),
        (AsymmetricKeyAlgorithm::MlDsa44, None, "ML-DSA-44"),
        (AsymmetricKeyAlgorithm::MlDsa65, None, "ML-DSA-65"),
        (AsymmetricKeyAlgorithm::MlDsa87, None, "ML-DSA-87"),
    ] {
        let key = AsymmetricKeyGeneratorImpl
            .generate(&AsymmetricKeySpec { algorithm, signing })
            .unwrap();
        let now = jiff::Timestamp::now();
        let pem = generate_self_signed_certificate(
            &key.private_key,
            "id.example.com",
            &algorithm,
            now,
            now + jiff::SignedDuration::from_hours(24 * 90),
        )
        .unwrap_or_else(|error| panic!("{algorithm} ({jws_alg}): {error}"));
        assert_self_signed(&pem, jws_alg);
        assert_eq!(subject_alt_names(&pem), ["id.example.com"]);
        // Only signing keys carry a certificate, so every algorithm asserts
        // digitalSignature and nothing else.
        let (critical, usage) = key_usage(&pem);
        assert!(critical, "{algorithm}");
        assert_eq!(usage.0, KeyUsages::DigitalSignature, "{algorithm}");
        let certificate = parse_certificate(&pem);
        assert_eq!(
            certificate.tbs_certificate().subject(),
            certificate.tbs_certificate().issuer(),
            "{algorithm}"
        );
    }
}

#[test]
fn certificate_subject_alt_name_uses_only_domain_hostname() {
    let data = generate_p256_key().unwrap();
    let now = jiff::Timestamp::now();
    let certificate = generate_self_signed_certificate(
        &data.private_key,
        "https://id.unsvc.net:8443/",
        &AsymmetricKeyAlgorithm::EcdsaP256,
        now,
        now + jiff::SignedDuration::from_hours(24 * 90),
    )
    .unwrap();
    assert_eq!(subject_alt_names(&certificate), ["id.unsvc.net"]);
}

#[test]
fn jwk_without_certificate_has_no_x5_fields() {
    let (private_key, _cert) = test_rsa_key_and_cert();
    let jwk = public_jwk_from_private_key_pem(&private_key, None, None).unwrap();
    assert!(jwk.parameter("x5c").is_none());
    assert!(jwk.parameter("x5t").is_none());
    assert!(jwk.parameter("x5t#S256").is_none());
}

#[test]
fn x5t_s256_matches_sha256_of_der() {
    let (private_key, cert_pem) = test_rsa_key_and_cert();
    let jwk = public_jwk_from_private_key_pem(&private_key, None, Some(&cert_pem)).unwrap();

    // Independently compute expected x5t#S256
    let der = certificate_der(&cert_pem).unwrap();
    let expected = base64url_encode(&Sha256::digest(&der));

    let actual = jwk
        .parameter("x5t#S256")
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(actual, expected);
}

#[test]
fn x5t_matches_sha1_of_der() {
    let (private_key, cert_pem) = test_rsa_key_and_cert();
    let jwk = public_jwk_from_private_key_pem(&private_key, None, Some(&cert_pem)).unwrap();

    let der = certificate_der(&cert_pem).unwrap();
    let expected = base64url_encode(&Sha1::digest(&der));

    let actual = jwk.parameter("x5t").unwrap().as_str().unwrap().to_owned();
    assert_eq!(actual, expected);
}

#[test]
fn x5c_matches_base64_standard_of_der() {
    let (private_key, cert_pem) = test_rsa_key_and_cert();
    let jwk = public_jwk_from_private_key_pem(&private_key, None, Some(&cert_pem)).unwrap();

    let der = certificate_der(&cert_pem).unwrap();
    let expected = STANDARD.encode(&der);

    let actual = jwk.parameter("x5c").unwrap().as_array().unwrap()[0]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(actual, expected);
}

#[track_caller]
fn assert_generated_signing_jwk(private_key: &str, expected_alg: &str) {
    let jwks = generate_all_jwks_for_key(private_key, None).unwrap();

    let (_, jwk) = jwks
        .iter()
        .find(|(algorithm, _)| algorithm == expected_alg)
        .unwrap();
    assert_eq!(jwk.algorithm().unwrap(), expected_alg);
    // The repository names each binding when it stores it.
    assert_eq!(jwk.key_id(), None);
}

#[test]
fn generate_all_jwks_for_rsa_2048_key_produces_rs256_jwk() {
    let data = generate_rsa_key(2048).unwrap();

    assert_generated_signing_jwk(&data.private_key, "RS256");
}

#[test]
fn generate_all_jwks_for_rsa_3072_key_produces_rs384_jwk() {
    let data = generate_rsa_key(3072).unwrap();

    assert_generated_signing_jwk(&data.private_key, "RS384");
}

#[test]
fn generate_all_jwks_for_rsa_4096_key_produces_rs512_jwk() {
    let data = generate_rsa_key(4096).unwrap();

    assert_generated_signing_jwk(&data.private_key, "RS512");
}

#[test]
fn generate_all_jwks_for_plain_rsa_key_publishes_signing_algs_only() {
    let data = generate_rsa_key(2048).unwrap();

    let jwks = generate_all_jwks_for_key(&data.private_key, None).unwrap();
    let algs: Vec<&str> = jwks.iter().map(|(alg, _)| alg.as_str()).collect();

    assert_eq!(algs, vec!["RS256"]);
}

#[test]
fn generate_all_jwks_for_rsa_pss_key_produces_ps_jwk() {
    let key_pair = RsaPssKeyPair::generate(2048, SHA_256, SHA_256, 32).unwrap();
    let private_key = String::from_utf8(key_pair.to_pem_private_key()).unwrap();

    let jwks = generate_all_jwks_for_key(&private_key, None).unwrap();

    assert_eq!(jwks.len(), 1);
    assert_eq!(jwks[0].0, "PS256");
    assert_eq!(jwks[0].1.algorithm().unwrap(), "PS256");
}

#[test]
fn generate_all_jwks_for_rsa_pss_sha384_key_produces_ps384_jwk() {
    let key_pair = RsaPssKeyPair::generate(2048, SHA_384, SHA_384, 48).unwrap();
    let private_key = String::from_utf8(key_pair.to_pem_private_key()).unwrap();

    assert_generated_signing_jwk(&private_key, "PS384");
}

#[test]
fn generate_all_jwks_for_rsa_pss_sha512_key_produces_ps512_jwk() {
    let key_pair = RsaPssKeyPair::generate(2048, SHA_512, SHA_512, 64).unwrap();
    let private_key = String::from_utf8(key_pair.to_pem_private_key()).unwrap();

    assert_generated_signing_jwk(&private_key, "PS512");
}

#[test]
fn generate_all_jwks_for_ec_p256_key_produces_the_signing_jwk_only() {
    let data = generate_p256_key().unwrap();
    let jwks = generate_all_jwks_for_key(&data.private_key, None).unwrap();
    let algs: Vec<&str> = jwks.iter().map(|(alg, _)| alg.as_str()).collect();
    assert_eq!(algs, vec!["ES256"]);
}

#[test]
fn generate_all_jwks_for_ed25519_key_produces_one_jwk() {
    let data = generate_ed25519_key().unwrap();
    let jwks = generate_all_jwks_for_key(&data.private_key, None).unwrap();
    assert_eq!(jwks.len(), 1);
    assert_eq!(jwks[0].0, "EdDSA");
}

#[track_caller]
fn assert_roundtrip(private_key_pem: &str, public_key_pem: &str, alg_label: &str) {
    let jwa: JwaSigningAlgorithm = alg_label.parse().unwrap();
    let pem = private_key_pem.as_bytes();

    let signer: Box<dyn JwsSigner> = match jwa {
        JwaSigningAlgorithm::Rs256 => Box::new(RS256.signer_from_pem(pem).unwrap()),
        JwaSigningAlgorithm::Rs384 => Box::new(RS384.signer_from_pem(pem).unwrap()),
        JwaSigningAlgorithm::Rs512 => Box::new(RS512.signer_from_pem(pem).unwrap()),
        JwaSigningAlgorithm::Ps256 => Box::new(PS256.signer_from_pem(pem).unwrap()),
        JwaSigningAlgorithm::Ps384 => Box::new(PS384.signer_from_pem(pem).unwrap()),
        JwaSigningAlgorithm::Ps512 => Box::new(PS512.signer_from_pem(pem).unwrap()),
        JwaSigningAlgorithm::Es256 => Box::new(ES256.signer_from_pem(pem).unwrap()),
        JwaSigningAlgorithm::Es384 => Box::new(ES384.signer_from_pem(pem).unwrap()),
        JwaSigningAlgorithm::Es512 => Box::new(ES512.signer_from_pem(pem).unwrap()),
        JwaSigningAlgorithm::Es256k => Box::new(ES256K.signer_from_pem(pem).unwrap()),
        JwaSigningAlgorithm::EdDsa => Box::new(EdDSA.signer_from_pem(pem).unwrap()),
        JwaSigningAlgorithm::MlDsa44
        | JwaSigningAlgorithm::MlDsa65
        | JwaSigningAlgorithm::MlDsa87 => {
            identity_application::openid_connect::jose::asymmetric_signer_from_pem(alg_label, pem)
                .unwrap()
        }
    };

    let mut header = JwsHeader::new();
    header.set_algorithm(alg_label);
    let mut payload = JwtPayload::new();
    payload.set_subject("test-user");
    payload.set_claim("alg", Some(json!(alg_label))).unwrap();

    let token = jwt::encode_with_signer(&payload, &header, &*signer).unwrap();

    let public_pem = public_key_pem.as_bytes();
    let (decoded, _) = match jwa {
        JwaSigningAlgorithm::Rs256 => {
            let v = RS256.verifier_from_pem(public_pem).unwrap();
            jwt::decode_with_verifier(&token, &v).unwrap()
        }
        JwaSigningAlgorithm::Rs384 => {
            let v = RS384.verifier_from_pem(public_pem).unwrap();
            jwt::decode_with_verifier(&token, &v).unwrap()
        }
        JwaSigningAlgorithm::Rs512 => {
            let v = RS512.verifier_from_pem(public_pem).unwrap();
            jwt::decode_with_verifier(&token, &v).unwrap()
        }
        JwaSigningAlgorithm::Ps256 => {
            let v = PS256.verifier_from_pem(public_pem).unwrap();
            jwt::decode_with_verifier(&token, &v).unwrap()
        }
        JwaSigningAlgorithm::Ps384 => {
            let v = PS384.verifier_from_pem(public_pem).unwrap();
            jwt::decode_with_verifier(&token, &v).unwrap()
        }
        JwaSigningAlgorithm::Ps512 => {
            let v = PS512.verifier_from_pem(public_pem).unwrap();
            jwt::decode_with_verifier(&token, &v).unwrap()
        }
        JwaSigningAlgorithm::Es256 => {
            let v = ES256.verifier_from_pem(public_pem).unwrap();
            jwt::decode_with_verifier(&token, &v).unwrap()
        }
        JwaSigningAlgorithm::Es384 => {
            let v = ES384.verifier_from_pem(public_pem).unwrap();
            jwt::decode_with_verifier(&token, &v).unwrap()
        }
        JwaSigningAlgorithm::Es512 => {
            let v = ES512.verifier_from_pem(public_pem).unwrap();
            jwt::decode_with_verifier(&token, &v).unwrap()
        }
        JwaSigningAlgorithm::Es256k => {
            let v = ES256K.verifier_from_pem(public_pem).unwrap();
            jwt::decode_with_verifier(&token, &v).unwrap()
        }
        JwaSigningAlgorithm::EdDsa => {
            let v = EdDSA.verifier_from_pem(public_pem).unwrap();
            jwt::decode_with_verifier(&token, &v).unwrap()
        }
        JwaSigningAlgorithm::MlDsa44
        | JwaSigningAlgorithm::MlDsa65
        | JwaSigningAlgorithm::MlDsa87 => {
            let v = identity_application::openid_connect::jose::asymmetric_verifier_from_pem(
                alg_label, public_pem,
            )
            .unwrap();
            jwt::decode_with_verifier(&token, &*v).unwrap()
        }
    };

    assert_eq!(
        decoded.subject().unwrap(),
        "test-user",
        "roundtrip failed for {alg_label}"
    );
    assert_eq!(
        decoded.claim("alg").and_then(|v| v.as_str()),
        Some(alg_label),
        "alg claim mismatch for {alg_label}"
    );
}

#[test]
fn rs256_roundtrip() {
    let data = generate_rsa_key(2048).unwrap();
    assert_roundtrip(&data.private_key, &data.public_key, "RS256");
}

#[test]
fn rs384_roundtrip() {
    let data = generate_rsa_key(3072).unwrap();
    assert_roundtrip(&data.private_key, &data.public_key, "RS384");
}

#[test]
fn rs512_roundtrip() {
    let data = generate_rsa_key(4096).unwrap();
    assert_roundtrip(&data.private_key, &data.public_key, "RS512");
}

#[test]
fn ps256_roundtrip() {
    let key_pair = RsaPssKeyPair::generate(2048, SHA_256, SHA_256, 32).unwrap();
    let private = String::from_utf8(key_pair.to_pem_private_key()).unwrap();
    let public_pem = String::from_utf8(key_pair.to_pem_public_key()).unwrap();
    assert_roundtrip(&private, &public_pem, "PS256");
}

#[test]
fn ps384_roundtrip() {
    let key_pair = RsaPssKeyPair::generate(2048, SHA_384, SHA_384, 48).unwrap();
    let private = String::from_utf8(key_pair.to_pem_private_key()).unwrap();
    let public_pem = String::from_utf8(key_pair.to_pem_public_key()).unwrap();
    assert_roundtrip(&private, &public_pem, "PS384");
}

#[test]
fn ps512_roundtrip() {
    let key_pair = RsaPssKeyPair::generate(2048, SHA_512, SHA_512, 64).unwrap();
    let private = String::from_utf8(key_pair.to_pem_private_key()).unwrap();
    let public_pem = String::from_utf8(key_pair.to_pem_public_key()).unwrap();
    assert_roundtrip(&private, &public_pem, "PS512");
}

#[test]
fn es256_roundtrip() {
    let data = generate_p256_key().unwrap();
    assert_roundtrip(&data.private_key, &data.public_key, "ES256");
}

#[test]
fn es384_roundtrip() {
    let jwk = Jwk::generate_ec_key(EcCurve::P384).unwrap();
    let key_pair = EcKeyPair::from_jwk(&jwk).unwrap();
    let private = String::from_utf8(key_pair.to_pem_private_key()).unwrap();
    let public = String::from_utf8(key_pair.to_pem_public_key()).unwrap();
    assert_roundtrip(&private, &public, "ES384");
}

#[test]
fn es512_roundtrip() {
    let jwk = Jwk::generate_ec_key(EcCurve::P521).unwrap();
    let key_pair = EcKeyPair::from_jwk(&jwk).unwrap();
    let private = String::from_utf8(key_pair.to_pem_private_key()).unwrap();
    let public = String::from_utf8(key_pair.to_pem_public_key()).unwrap();
    assert_roundtrip(&private, &public, "ES512");
}

#[test]
fn es256k_roundtrip() {
    let jwk = Jwk::generate_ec_key(EcCurve::Secp256k1).unwrap();
    let key_pair = EcKeyPair::from_jwk(&jwk).unwrap();
    let private = String::from_utf8(key_pair.to_pem_private_key()).unwrap();
    let public = String::from_utf8(key_pair.to_pem_public_key()).unwrap();
    assert_roundtrip(&private, &public, "ES256K");
}

#[test]
fn eddsa_roundtrip() {
    let data = generate_ed25519_key().unwrap();
    assert_roundtrip(&data.private_key, &data.public_key, "EdDSA");
}

#[test]
fn every_offered_signing_algorithm_creates_a_key_that_publishes_and_signs_only_with_it() {
    use identity_application::key::asymmetric::KeyJwkGenerator;
    use identity_domain::key::generator::{AsymmetricKeyGenerator, AsymmetricKeySpec};

    use crate::crypto::{key::AsymmetricKeyGeneratorImpl, key_jwk::KeyJwkGeneratorImpl};

    // RSA 4096 is slow to generate; the 512 variants share their code path
    // with the 384 ones, so cover the cheaper sizes here.
    for (algorithm, key) in JwaSigningAlgorithm::all()
        .iter()
        .copied()
        .filter(|algorithm| {
            !matches!(
                algorithm,
                JwaSigningAlgorithm::Rs512 | JwaSigningAlgorithm::Ps512
            )
        })
        .flat_map(|algorithm| {
            algorithm
                .key_algorithms()
                .iter()
                .map(move |key| (algorithm, *key))
        })
    {
        let spec = AsymmetricKeySpec::for_signing(algorithm, key);
        let data = AsymmetricKeyGeneratorImpl.generate(&spec).unwrap();
        let now = jiff::Timestamp::now();
        let certificate = generate_self_signed_certificate(
            &data.private_key,
            "id.example.test",
            &spec.algorithm,
            now,
            now + jiff::SignedDuration::from_hours(24 * 90),
        )
        .unwrap_or_else(|error| panic!("{algorithm} {}: certificate: {error}", spec.algorithm));
        let jwks = KeyJwkGeneratorImpl
            .generate_for(&data.private_key, Some(&certificate), &[algorithm])
            .unwrap_or_else(|error| panic!("{algorithm} {}: bindings: {error}", spec.algorithm));
        let signing = jwks
            .iter()
            .map(|generated| generated.algorithm.as_str())
            .filter(|name| name.parse::<JwaSigningAlgorithm>().is_ok())
            .collect::<Vec<_>>();
        assert_eq!(signing, [algorithm.as_str()], "{algorithm}");
    }
}

#[test]
fn ml_dsa_keys_sign_verify_and_emit_rfc9881_certs_and_akp_jwks() {
    use identity_application::key::asymmetric::KeyJwkGenerator;
    use identity_domain::key::{
        PublicJwk,
        generator::{AsymmetricKeyGenerator, AsymmetricKeySpec},
    };

    use crate::crypto::{
        key::AsymmetricKeyGeneratorImpl,
        key_jwk::KeyJwkGeneratorImpl,
        x509::{extract_x509_cn, extract_x509_spki_and_not_after},
    };

    for (alg, jwa) in [
        (
            AsymmetricKeyAlgorithm::MlDsa44,
            JwaSigningAlgorithm::MlDsa44,
        ),
        (
            AsymmetricKeyAlgorithm::MlDsa65,
            JwaSigningAlgorithm::MlDsa65,
        ),
        (
            AsymmetricKeyAlgorithm::MlDsa87,
            JwaSigningAlgorithm::MlDsa87,
        ),
    ] {
        let data = AsymmetricKeyGeneratorImpl
            .generate(&AsymmetricKeySpec::for_signing(jwa, alg))
            .unwrap();
        assert_roundtrip(&data.private_key, &data.public_key, jwa.as_str());

        let now = jiff::Timestamp::now();
        let cert = generate_self_signed_certificate(
            &data.private_key,
            "https://id.unsvc.net/",
            &alg,
            now,
            now + jiff::SignedDuration::from_hours(24 * 90),
        )
        .unwrap();
        assert_eq!(extract_x509_cn(&cert).unwrap(), "id.unsvc.net");
        let (spki_pem, not_after) = extract_x509_spki_and_not_after(&cert).unwrap();
        assert_eq!(spki_pem.trim(), data.public_key.trim());
        assert!(not_after > jiff::Timestamp::now());

        let bindings = KeyJwkGeneratorImpl
            .generate_for(&data.private_key, Some(&cert), &[jwa])
            .unwrap();
        assert_eq!(bindings.len(), 1);
        match &bindings[0].jwk {
            PublicJwk::Akp {
                key_use,
                alg: jwk_alg,
                kid,
                pub_key,
                x5c,
                x5t,
                x5t_s256,
            } => {
                assert_eq!(key_use.as_deref(), Some("sig"));
                assert_eq!(jwk_alg, jwa.as_str());
                assert_eq!(kid.as_deref(), None);
                assert!(!pub_key.is_empty());
                assert_eq!(x5c.as_ref().map(Vec::len), Some(1));
                assert!(x5t.is_some());
                assert!(x5t_s256.is_some());
            }
            other => panic!("expected AKP JWK, got {other:?}"),
        }
    }
}

#[test]
fn pq_hpke_suites_round_trip_compact_jwe_enforce_enc_and_reject_tampered_aad() {
    use identity_application::{
        client::public_key::ClientPublicKeyReader,
        key::{
            asymmetric::KeyJwkGenerator, jwk_wire::PublicJwkWire,
            rotation::KeyRotationMaterialGenerator,
        },
        openid_connect::jose::{
            decrypt_compact_with_private_pem, encrypt_compact_with_public_jwk_with_content_type,
        },
    };
    use identity_domain::key::{
        KeyData, KeyDescriptor, KeyOid, KeyType, KeyUse, KeyWithMaterial,
        generator::{AsymmetricKeyGenerator, AsymmetricKeySpec},
    };
    use jiff::Timestamp;

    use crate::crypto::{
        certificate::generate_self_signed_certificate,
        client_public_key::ClientPublicKeyReaderImpl, key::AsymmetricKeyGeneratorImpl,
        key_jwk::KeyJwkGeneratorImpl, key_rotation::KeyRotationMaterialGeneratorImpl,
    };

    let suites = [
        (
            AsymmetricKeyAlgorithm::MlKem768X25519,
            "HPKE-9",
            "HPKE-9-KE",
        ),
        (AsymmetricKeyAlgorithm::MlKem768, "HPKE-12", "HPKE-12-KE"),
        (AsymmetricKeyAlgorithm::MlKem1024, "HPKE-13", "HPKE-13-KE"),
    ];

    for (alg, integrated_alg, ke_alg) in suites {
        let data = AsymmetricKeyGeneratorImpl
            .generate(&AsymmetricKeySpec::new(alg))
            .unwrap();
        let now = Timestamp::now();
        assert!(
            generate_self_signed_certificate(
                &data.private_key,
                "id.unsvc.net",
                &alg,
                now,
                now + jiff::SignedDuration::from_hours(24),
            )
            .is_err()
        );

        // One binding per call; both modes share this key here only to
        // exercise the two code paths.
        let jwks = [integrated_alg, ke_alg].map(|encryption| {
            KeyJwkGeneratorImpl
                .generate_for_encryption(&data.private_key, encryption.parse().unwrap())
                .unwrap()
        });
        assert_eq!(jwks[0].algorithm.as_str(), integrated_alg);
        assert_eq!(jwks[1].algorithm.as_str(), ke_alg);

        // Client public key reader accepts AKP enc JWK.
        let mut published = jwks[0].jwk.clone();
        published.set_key_id("kid-kem");
        let jwk_json = serde_json::to_string(&PublicJwkWire::from(published)).unwrap();
        let read = ClientPublicKeyReaderImpl.read(&jwk_json).unwrap();
        assert_eq!(read.hint, "kid-kem");

        // Integrated Encryption takes no "enc" and produces empty IV and tag
        // (draft-ietf-jose-hpke-encrypt-22, Section 5).
        assert!(
            encrypt_compact_with_public_jwk_with_content_type(
                b"secret",
                &jwks[0].jwk,
                integrated_alg,
                Some("A256GCM"),
                None,
            )
            .is_err()
        );
        let compact_int = encrypt_compact_with_public_jwk_with_content_type(
            b"hello-pq-integrated",
            &jwks[0].jwk,
            integrated_alg,
            None,
            Some("JWT"),
        )
        .unwrap();
        let parts: Vec<&str> = compact_int.split('.').collect();
        assert_eq!(parts.len(), 5);
        assert!(parts[2].is_empty());
        assert!(parts[4].is_empty());

        let (pt_int, hdr_int) = decrypt_compact_with_private_pem(
            &compact_int,
            data.private_key.as_bytes(),
            integrated_alg,
        )
        .unwrap();
        assert_eq!(pt_int, b"hello-pq-integrated");
        assert_eq!(hdr_int.algorithm(), Some(integrated_alg));
        assert_eq!(hdr_int.content_encryption(), None);
        assert!(hdr_int.claim("ek").is_none());
        assert_eq!(hdr_int.content_type(), Some("JWT"));

        // Tampering AAD (protected header) must fail decryption.
        let mut tampered_header = parts[0].to_owned();
        let last = tampered_header.pop().unwrap();
        tampered_header.push(if last == 'A' { 'B' } else { 'A' });
        let tampered_compact = format!("{tampered_header}.{}..{}.", parts[1], parts[3]);
        assert!(
            decrypt_compact_with_private_pem(
                &tampered_compact,
                data.private_key.as_bytes(),
                integrated_alg,
            )
            .is_err()
        );

        // Key Encryption needs an "enc" and round-trips A256GCM.
        assert!(
            encrypt_compact_with_public_jwk_with_content_type(
                b"secret",
                &jwks[1].jwk,
                ke_alg,
                None,
                None,
            )
            .is_err()
        );
        let compact_ke = encrypt_compact_with_public_jwk_with_content_type(
            b"hello-pq-ke",
            &jwks[1].jwk,
            ke_alg,
            Some("A256GCM"),
            Some("JWT"),
        )
        .unwrap();
        let (pt_ke, hdr_ke) =
            decrypt_compact_with_private_pem(&compact_ke, data.private_key.as_bytes(), ke_alg)
                .unwrap();
        assert_eq!(pt_ke, b"hello-pq-ke");
        assert_eq!(hdr_ke.algorithm(), Some(ke_alg));
        assert_eq!(hdr_ke.content_encryption(), Some("A256GCM"));
        assert!(hdr_ke.claim("ek").is_some());

        // Rotation keeps the KEM and the one JWE algorithm published.
        let now = Timestamp::now();
        let rotated = KeyRotationMaterialGeneratorImpl::default()
            .generate(
                &super::stored(&KeyWithMaterial {
                    descriptor: KeyDescriptor {
                        oid: KeyOid::generate(),
                        key_type: KeyType::Asymmetric,
                        key_use: KeyUse::RequestEncryption,
                        algorithms: vec![ke_alg.to_owned()],
                        key_ids: vec![],
                        has_certificate: false,
                        rotated_from: None,
                        created_at: Timestamp::now(),
                        expires_at: None,
                        rotated_at: None,
                        revoked_at: None,
                        updated_at: None,
                    },
                    data: KeyData::Asymmetric(data.clone()),
                }),
                now,
                now + jiff::SignedDuration::from_hours(24 * 90),
            )
            .unwrap();
        let KeyData::Asymmetric(next_data) = rotated.data else {
            panic!("expected asymmetric key");
        };
        assert_ne!(next_data.public_key, data.public_key);
        assert_eq!(rotated.jwks.len(), 1);
        assert_eq!(rotated.jwks[0].algorithm.as_str(), ke_alg);
    }
}

#[test]
fn self_signed_certificates_honor_caller_validity_bounds_and_reject_inverted_range() {
    use identity_domain::key::generator::{AsymmetricKeyGenerator, AsymmetricKeySpec};
    use jiff::{SignedDuration, Timestamp};

    use crate::crypto::{
        certificate::generate_self_signed_certificate, key::AsymmetricKeyGeneratorImpl,
        x509::extract_x509_spki_and_not_after,
    };

    let not_before = Timestamp::from_second(1_760_000_000).unwrap();
    let not_after = not_before + SignedDuration::from_hours(24 * 45);

    for alg in [
        AsymmetricKeyAlgorithm::EcdsaP256,
        AsymmetricKeyAlgorithm::MlDsa65,
    ] {
        let data = AsymmetricKeyGeneratorImpl
            .generate(&AsymmetricKeySpec::new(alg))
            .unwrap();
        let cert = generate_self_signed_certificate(
            &data.private_key,
            "id.unsvc.net",
            &alg,
            not_before,
            not_after,
        )
        .unwrap();
        let (_, parsed_not_after) = extract_x509_spki_and_not_after(&cert).unwrap();
        assert_eq!(parsed_not_after, not_after, "{alg}");

        assert!(
            generate_self_signed_certificate(
                &data.private_key,
                "id.unsvc.net",
                &alg,
                not_before,
                not_before,
            )
            .is_err(),
            "{alg} must reject not_after <= not_before"
        );
    }
}

mod request_encryption {
    use identity_application::{
        key::asymmetric::KeyJwkGenerator,
        openid_connect::jose::{
            decrypt_compact_with_private_pem, encrypt_compact_with_public_jwk_with_content_type,
        },
    };
    use identity_domain::key::{
        AsymmetricKeyAlgorithm, JwaEncryptionAlgorithm, JwkAlgorithm,
        REQUEST_ENCRYPTION_KEY_ALGORITHMS,
        generator::{AsymmetricKeyGenerator, AsymmetricKeySpec},
    };

    use crate::crypto::{
        key::{AsymmetricKeyGeneratorImpl, generate_ed25519_key},
        key_jwk::KeyJwkGeneratorImpl,
    };

    #[test]
    fn every_request_encryption_key_decrypts_what_its_published_jwks_encrypt() {
        for &algorithm in REQUEST_ENCRYPTION_KEY_ALGORITHMS {
            let data = AsymmetricKeyGeneratorImpl
                .generate(&AsymmetricKeySpec::new(algorithm))
                .unwrap();
            for &encryption in algorithm.encryption_algorithms() {
                let jwk = KeyJwkGeneratorImpl
                    .generate_for_encryption(&data.private_key, encryption)
                    .unwrap_or_else(|error| panic!("{algorithm:?} {encryption}: {error:?}"));
                assert_eq!(jwk.algorithm, JwkAlgorithm::Encryption(encryption));
                assert_eq!(jwk.jwk.key_id(), None);
                let content = (!encryption.is_hpke_integrated()).then_some("A256GCM");
                let compact = encrypt_compact_with_public_jwk_with_content_type(
                    b"request",
                    &jwk.jwk,
                    encryption.as_str(),
                    content,
                    Some("JWT"),
                )
                .unwrap_or_else(|error| panic!("{algorithm:?} {encryption}: {error:?}"));
                let (plain, _) = decrypt_compact_with_private_pem(
                    &compact,
                    data.private_key.as_bytes(),
                    encryption.as_str(),
                )
                .unwrap_or_else(|error| panic!("{algorithm:?} {encryption}: {error:?}"));
                assert_eq!(plain, b"request");
            }
        }
    }

    #[test]
    fn a_key_gets_no_binding_for_an_algorithm_its_type_does_not_decrypt() {
        let data = generate_ed25519_key().unwrap();
        assert!(
            KeyJwkGeneratorImpl
                .generate_for_encryption(&data.private_key, JwaEncryptionAlgorithm::EcdhEs)
                .is_err()
        );
        for (algorithm, foreign) in [
            (
                AsymmetricKeyAlgorithm::MlKem768X25519,
                JwaEncryptionAlgorithm::Hpke12,
            ),
            (
                AsymmetricKeyAlgorithm::MlKem768,
                JwaEncryptionAlgorithm::Hpke13Ke,
            ),
            (
                AsymmetricKeyAlgorithm::Rsa2048,
                JwaEncryptionAlgorithm::EcdhEs,
            ),
            (
                AsymmetricKeyAlgorithm::EcdsaP256,
                JwaEncryptionAlgorithm::RsaOaep,
            ),
        ] {
            let data = AsymmetricKeyGeneratorImpl
                .generate(&AsymmetricKeySpec::new(algorithm))
                .unwrap();
            assert!(
                KeyJwkGeneratorImpl
                    .generate_for_encryption(&data.private_key, foreign)
                    .is_err(),
                "{algorithm:?} {foreign}"
            );
        }
    }
}

#[test]
fn signing_algorithms_from_the_public_key_match_those_of_the_private_key() {
    use identity_domain::key::{
        AsymmetricKeyData, KeyData, KeyDescriptor, KeyOid, KeyType, KeyUse, KeyWithMaterial,
        generator::{AsymmetricKeyGenerator, AsymmetricKeySpec},
    };
    use strum::IntoEnumIterator;

    use crate::crypto::{
        key::{
            AsymmetricKeyGeneratorImpl, generate_rsa_pss_key, infer_algorithm_from_private_key_pem,
            infer_algorithm_from_public_key_pem, signing_algorithms_for_public_key_pem,
        },
        signing_algorithm::private_key_signing_algorithms,
    };

    let mut keys: Vec<(String, AsymmetricKeyData)> = AsymmetricKeyAlgorithm::iter()
        .map(|algorithm| {
            let data = AsymmetricKeyGeneratorImpl
                .generate(&AsymmetricKeySpec {
                    algorithm,
                    signing: None,
                })
                .unwrap();
            (algorithm.to_string(), data)
        })
        .collect();
    for signing in [
        JwaSigningAlgorithm::Ps256,
        JwaSigningAlgorithm::Ps384,
        JwaSigningAlgorithm::Ps512,
    ] {
        keys.push((
            format!("rsa-pss {signing}"),
            generate_rsa_pss_key(2048, signing).unwrap(),
        ));
    }

    for (name, data) in keys {
        assert_eq!(
            infer_algorithm_from_public_key_pem(&data.public_key),
            infer_algorithm_from_private_key_pem(&data.private_key).ok(),
            "{name}"
        );
        let from_private = private_key_signing_algorithms(&data.private_key);
        let from_public = signing_algorithms_for_public_key_pem(&data.public_key);
        assert_eq!(from_public, from_private, "{name}");

        let stored = KeyWithMaterial {
            descriptor: KeyDescriptor {
                oid: KeyOid::generate(),
                key_type: KeyType::Asymmetric,
                key_use: KeyUse::Signing,
                algorithms: vec![],
                key_ids: vec![],
                has_certificate: false,
                rotated_from: None,
                created_at: jiff::Timestamp::now(),
                expires_at: None,
                rotated_at: None,
                revoked_at: None,
                updated_at: None,
            },
            data: KeyData::Asymmetric(data),
        };
        assert_eq!(
            identity_application::openid_connect::provider::key_signing_algorithms(
                &crate::crypto::signing_algorithm::SigningAlgorithmDetectorImpl,
                &stored
            ),
            from_private,
            "{name}"
        );
    }
}
