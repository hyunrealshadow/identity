use anyhow::anyhow;
use aws_lc_rs::signature::{
    ML_DSA_44, ML_DSA_44_SIGNING, ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87, ML_DSA_87_SIGNING,
    ParsedPublicKey, PqdsaKeyPair, PqdsaSigningAlgorithm, PqdsaVerificationAlgorithm,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use josekit::{
    JoseError,
    jws::{JwsAlgorithm, JwsSigner, JwsVerifier},
};

use crate::domain::key::{JwaSigningAlgorithm, PublicJwk};

#[derive(Debug, Clone, Copy)]
pub(super) struct MlDsaJwsAlgorithm {
    jwa: JwaSigningAlgorithm,
}

impl MlDsaJwsAlgorithm {
    const fn new(jwa: JwaSigningAlgorithm) -> Self {
        Self { jwa }
    }
}

impl JwsAlgorithm for MlDsaJwsAlgorithm {
    fn name(&self) -> &str {
        self.jwa.as_str()
    }

    fn box_clone(&self) -> Box<dyn JwsAlgorithm> {
        Box::new(*self)
    }
}

fn signing_alg(jwa: JwaSigningAlgorithm) -> Result<&'static PqdsaSigningAlgorithm, JoseError> {
    match jwa {
        JwaSigningAlgorithm::MlDsa44 => Ok(&ML_DSA_44_SIGNING),
        JwaSigningAlgorithm::MlDsa65 => Ok(&ML_DSA_65_SIGNING),
        JwaSigningAlgorithm::MlDsa87 => Ok(&ML_DSA_87_SIGNING),
        other => Err(JoseError::InvalidJwsFormat(anyhow!(
            "unsupported ML-DSA signing algorithm: {other}"
        ))),
    }
}

fn verification_alg(
    jwa: JwaSigningAlgorithm,
) -> Result<&'static PqdsaVerificationAlgorithm, JoseError> {
    match jwa {
        JwaSigningAlgorithm::MlDsa44 => Ok(&ML_DSA_44),
        JwaSigningAlgorithm::MlDsa65 => Ok(&ML_DSA_65),
        JwaSigningAlgorithm::MlDsa87 => Ok(&ML_DSA_87),
        other => Err(JoseError::InvalidJwsFormat(anyhow!(
            "unsupported ML-DSA verification algorithm: {other}"
        ))),
    }
}

#[derive(Debug, Clone)]
pub(super) struct MlDsaJwsSigner {
    algorithm: MlDsaJwsAlgorithm,
    key_pair: PqdsaKeyPair,
}

impl MlDsaJwsSigner {
    pub(super) fn from_pem(
        jwa: JwaSigningAlgorithm,
        private_key_pem: &[u8],
    ) -> Result<Self, JoseError> {
        let (label, der) = pem_rfc7468::decode_vec(private_key_pem)
            .map_err(|error| JoseError::InvalidKeyFormat(anyhow!("invalid PEM: {error}")))?;
        if label != "PRIVATE KEY" {
            return Err(JoseError::InvalidKeyFormat(anyhow!(
                "expected PRIVATE KEY PEM, got {label}"
            )));
        }
        let alg = signing_alg(jwa)?;
        let key_pair = PqdsaKeyPair::from_pkcs8(alg, &der)
            .map_err(|_| JoseError::InvalidKeyFormat(anyhow!("invalid {jwa} private key")))?;
        Ok(Self {
            algorithm: MlDsaJwsAlgorithm::new(jwa),
            key_pair,
        })
    }
}

impl JwsSigner for MlDsaJwsSigner {
    fn algorithm(&self) -> &dyn JwsAlgorithm {
        &self.algorithm
    }

    fn key_id(&self) -> Option<&str> {
        None
    }

    fn signature_len(&self) -> usize {
        self.key_pair.algorithm().signature_len()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JoseError> {
        let mut signature = vec![0u8; self.signature_len()];
        let len = self
            .key_pair
            .sign(message, &mut signature)
            .map_err(|_| JoseError::InvalidSignature(anyhow!("ML-DSA signing failed")))?;
        signature.truncate(len);
        Ok(signature)
    }

    fn box_clone(&self) -> Box<dyn JwsSigner> {
        Box::new(self.clone())
    }
}

#[derive(Debug, Clone)]
pub(super) struct MlDsaJwsVerifier {
    algorithm: MlDsaJwsAlgorithm,
    key_id: Option<String>,
    public_key: ParsedPublicKey,
}

impl MlDsaJwsVerifier {
    pub(super) fn from_pem(
        jwa: JwaSigningAlgorithm,
        public_key_pem: &[u8],
    ) -> Result<Self, JoseError> {
        let (label, der) = pem_rfc7468::decode_vec(public_key_pem)
            .map_err(|error| JoseError::InvalidKeyFormat(anyhow!("invalid PEM: {error}")))?;
        if label != "PUBLIC KEY" {
            return Err(JoseError::InvalidKeyFormat(anyhow!(
                "expected PUBLIC KEY PEM, got {label}"
            )));
        }
        let alg = verification_alg(jwa)?;
        let public_key = ParsedPublicKey::new(alg, &der)
            .map_err(|_| JoseError::InvalidKeyFormat(anyhow!("invalid {jwa} public key")))?;
        Ok(Self {
            algorithm: MlDsaJwsAlgorithm::new(jwa),
            key_id: None,
            public_key,
        })
    }

    pub(super) fn from_public_jwk(
        jwa: JwaSigningAlgorithm,
        jwk: &PublicJwk,
    ) -> Result<Self, JoseError> {
        let PublicJwk::Akp {
            key_use,
            alg,
            kid,
            pub_key,
            ..
        } = jwk
        else {
            return Err(JoseError::InvalidJwkFormat(anyhow!(
                "ML-DSA requires AKP JWK"
            )));
        };
        if alg != jwa.as_str() {
            return Err(JoseError::InvalidJwkFormat(anyhow!(
                "JWK alg {alg} does not match {jwa}"
            )));
        }
        if key_use.as_deref().is_some_and(|value| value != "sig") {
            return Err(JoseError::InvalidJwkFormat(anyhow!(
                "JWK use must be sig for ML-DSA verification"
            )));
        }
        let raw = URL_SAFE_NO_PAD
            .decode(pub_key.as_bytes())
            .map_err(|error| JoseError::InvalidJwkFormat(anyhow!("invalid AKP pub: {error}")))?;
        let expected_len = signing_alg(jwa)?.public_key_len();
        if raw.len() != expected_len {
            return Err(JoseError::InvalidJwkFormat(anyhow!(
                "unexpected {jwa} public key length: {} (expected {expected_len})",
                raw.len()
            )));
        }
        let public_key = ParsedPublicKey::new(verification_alg(jwa)?, &raw)
            .map_err(|_| JoseError::InvalidJwkFormat(anyhow!("invalid {jwa} public key")))?;
        Ok(Self {
            algorithm: MlDsaJwsAlgorithm::new(jwa),
            key_id: kid.clone(),
            public_key,
        })
    }
}

impl JwsVerifier for MlDsaJwsVerifier {
    fn algorithm(&self) -> &dyn JwsAlgorithm {
        &self.algorithm
    }

    fn key_id(&self) -> Option<&str> {
        self.key_id.as_deref()
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), JoseError> {
        self.public_key
            .verify_sig(message, signature)
            .map_err(|_| JoseError::InvalidSignature(anyhow!("invalid ML-DSA signature")))
    }

    fn box_clone(&self) -> Box<dyn JwsVerifier> {
        Box::new(self.clone())
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::{
        encoding::AsDer,
        signature::{KeyPair, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, ML_DSA_87_SIGNING},
    };
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use josekit::{
        jws::JwsHeader,
        jwt::{self, JwtPayload},
    };
    use pem_rfc7468::LineEnding;

    use super::{MlDsaJwsSigner, MlDsaJwsVerifier};
    use crate::{
        domain::key::{JwaSigningAlgorithm, PublicJwk},
        openid_connect::jose::front_channel_hash,
    };

    #[test]
    fn ml_dsa_signs_and_verifies_via_pem_and_akp_jwk() {
        for (jwa, aws_alg) in [
            (JwaSigningAlgorithm::MlDsa44, &ML_DSA_44_SIGNING),
            (JwaSigningAlgorithm::MlDsa65, &ML_DSA_65_SIGNING),
            (JwaSigningAlgorithm::MlDsa87, &ML_DSA_87_SIGNING),
        ] {
            let key_pair = aws_lc_rs::signature::PqdsaKeyPair::generate(aws_alg).unwrap();
            let priv_der = key_pair.to_pkcs8v1().unwrap();
            let pub_der = key_pair.public_key().as_der().unwrap();
            let priv_pem =
                pem_rfc7468::encode_string("PRIVATE KEY", LineEnding::LF, priv_der.as_ref())
                    .unwrap();
            let pub_pem =
                pem_rfc7468::encode_string("PUBLIC KEY", LineEnding::LF, pub_der.as_ref()).unwrap();

            let signer = MlDsaJwsSigner::from_pem(jwa, priv_pem.as_bytes()).unwrap();
            let mut header = JwsHeader::new();
            header.set_algorithm(jwa.as_str());
            header.set_key_id("kid-pq");
            let mut payload = JwtPayload::new();
            payload.set_subject("user-1");

            let token = jwt::encode_with_signer(&payload, &header, &signer).unwrap();

            let pem_verifier = MlDsaJwsVerifier::from_pem(jwa, pub_pem.as_bytes()).unwrap();
            let (decoded, _) = jwt::decode_with_verifier(&token, &pem_verifier).unwrap();
            assert_eq!(decoded.subject(), Some("user-1"));

            let jwk = PublicJwk::Akp {
                key_use: Some("sig".to_owned()),
                alg: jwa.as_str().to_owned(),
                kid: Some("kid-pq".to_owned()),
                pub_key: URL_SAFE_NO_PAD.encode(key_pair.public_key().as_ref()),
                x5c: None,
                x5t: None,
                x5t_s256: None,
            };
            let jwk_verifier = MlDsaJwsVerifier::from_public_jwk(jwa, &jwk).unwrap();
            let (decoded, _) = jwt::decode_with_verifier(&token, &jwk_verifier).unwrap();
            assert_eq!(decoded.subject(), Some("user-1"));

            // Tampering fails verification.
            let mut tampered = token.clone();
            let last = tampered.pop().unwrap();
            tampered.push(if last == 'A' { 'B' } else { 'A' });
            assert!(jwt::decode_with_verifier(&tampered, &jwk_verifier).is_err());

            // Wrong variant fails construction/verification.
            let other = if jwa == JwaSigningAlgorithm::MlDsa65 {
                JwaSigningAlgorithm::MlDsa44
            } else {
                JwaSigningAlgorithm::MlDsa65
            };
            assert!(MlDsaJwsVerifier::from_public_jwk(other, &jwk).is_err());
        }
    }

    #[test]
    fn akp_enc_key_is_rejected_for_signing_verification() {
        let key_pair = aws_lc_rs::signature::PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
        let jwk = PublicJwk::Akp {
            key_use: Some("enc".to_owned()),
            alg: "ML-DSA-65".to_owned(),
            kid: None,
            pub_key: URL_SAFE_NO_PAD.encode(key_pair.public_key().as_ref()),
            x5c: None,
            x5t: None,
            x5t_s256: None,
        };
        assert!(MlDsaJwsVerifier::from_public_jwk(JwaSigningAlgorithm::MlDsa65, &jwk).is_err());
    }

    #[test]
    fn ml_dsa_front_channel_hash_uses_shake256_left_32_bytes() {
        let hash44 = front_channel_hash("sample-access-token", "ML-DSA-44").unwrap();
        let hash65 = front_channel_hash("sample-access-token", "ML-DSA-65").unwrap();
        let hash87 = front_channel_hash("sample-access-token", "ML-DSA-87").unwrap();
        assert_eq!(hash44, hash65);
        assert_eq!(hash65, hash87);
        assert_eq!(URL_SAFE_NO_PAD.decode(&hash65).unwrap().len(), 32);
    }
}
