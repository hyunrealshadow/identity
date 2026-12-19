//! Client credentials on their way to and from storage.

use identity_domain::{
    client::{
        ClientCredentialData, ClientCredentialOid, ClientCredentialRecord, ClientCredentialSummary,
        NewClientCredential,
    },
    secret::SecretError,
};

use crate::secret::SecretSealer;

/// `data` as a new credential `oid`: its hint is taken from the plaintext,
/// then its secret, if any, is sealed for `oid`.
pub fn seal_credential(
    sealer: &SecretSealer,
    oid: ClientCredentialOid,
    data: ClientCredentialData,
) -> Result<NewClientCredential, SecretError> {
    let hint = data.hint();
    Ok(NewClientCredential {
        oid,
        data: sealer.seal_record(oid.as_uuid(), data)?,
        hint,
    })
}

/// Each shared secret among `credentials`, opened, with its summary, in the
/// order given. A secret that cannot be opened is left out and reported, so
/// one damaged credential never hides the others.
pub fn open_client_secrets(
    sealer: &SecretSealer,
    credentials: Vec<ClientCredentialRecord>,
) -> Vec<(ClientCredentialSummary, String)> {
    credentials
        .into_iter()
        .filter_map(|credential| {
            let oid = credential.summary.oid;
            match sealer.open_record(oid.as_uuid(), credential.data) {
                Ok(ClientCredentialData::ClientSecret { secret }) => {
                    Some((credential.summary, secret))
                }
                Ok(_) => None,
                Err(error) => {
                    tracing::warn!(
                        credential_oid = %oid,
                        error = %error,
                        "client secret could not be opened"
                    );
                    None
                }
            }
        })
        .collect()
}

/// A stored shared secret, sealed for the credential `summary` describes.
#[cfg(test)]
pub(crate) fn sealed_secret_record(
    summary: ClientCredentialSummary,
    secret: String,
) -> ClientCredentialRecord {
    ClientCredentialRecord {
        data: crate::secret::testing::stored(
            &crate::secret::testing::test_sealer(),
            summary.oid.as_uuid(),
            ClientCredentialData::ClientSecret { secret },
        ),
        summary,
    }
}

#[cfg(test)]
mod tests {
    use identity_domain::{
        client::{
            ClientCredentialData, ClientCredentialOid, ClientCredentialRecord,
            ClientCredentialSummary, ClientCredentialType, ClientOid,
        },
        secret::held,
    };
    use jiff::Timestamp;

    use super::{open_client_secrets, seal_credential};
    use crate::secret::testing::{stored_without_secret, test_sealer};

    fn record(
        oid: ClientCredentialOid,
        data: ClientCredentialData<identity_domain::secret::HeldSecret>,
    ) -> ClientCredentialRecord {
        ClientCredentialRecord {
            summary: ClientCredentialSummary {
                oid,
                client_oid: ClientOid::generate(),
                kind: ClientCredentialType::ClientSecret,
                hint: String::new(),
                expires_at: None,
                revoked_at: None,
                created_at: Timestamp::now(),
                updated_at: None,
            },
            data,
        }
    }

    fn secret(value: &str) -> ClientCredentialData {
        ClientCredentialData::ClientSecret {
            secret: value.to_owned(),
        }
    }

    #[test]
    fn a_new_secret_is_sealed_with_the_hint_of_its_plaintext() {
        let sealer = test_sealer();
        let oid = ClientCredentialOid::generate();
        let credential = seal_credential(&sealer, oid, secret("first-secret")).unwrap();

        assert_eq!(credential.hint, "cret");
        assert_eq!(
            sealer
                .open_record(oid.as_uuid(), held(credential.data))
                .unwrap(),
            secret("first-secret")
        );
    }

    #[test]
    fn a_secret_that_cannot_be_opened_does_not_hide_the_others() {
        let sealer = test_sealer();
        let good = ClientCredentialOid::generate();
        let damaged = ClientCredentialOid::generate();
        let moved = ClientCredentialOid::generate();
        let sealed = |oid: ClientCredentialOid, value| {
            held(seal_credential(&sealer, oid, secret(value)).unwrap().data)
        };
        let credentials = vec![
            record(damaged, stored_without_secret(secret("damaged"))),
            // Sealed for another credential: it never opens as this one.
            record(moved, sealed(ClientCredentialOid::generate(), "moved")),
            record(good, sealed(good, "good-secret")),
        ];

        let opened = open_client_secrets(&sealer, credentials);

        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].0.oid, good);
        assert_eq!(opened[0].1, "good-secret");
    }
}
