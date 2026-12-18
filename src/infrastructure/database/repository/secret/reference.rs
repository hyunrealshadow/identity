//! How an owner's JSON holds a secret: `{"secret_ref": "<uuid>"}` in place
//! of the secret itself.

use identity_domain::secret::SecretRef;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRefJson {
    secret_ref: Uuid,
}

impl From<SecretRef> for SecretRefJson {
    fn from(reference: SecretRef) -> Self {
        Self {
            secret_ref: reference.as_uuid(),
        }
    }
}

impl From<SecretRefJson> for SecretRef {
    fn from(json: SecretRefJson) -> Self {
        Self::from_uuid(json.secret_ref)
    }
}
