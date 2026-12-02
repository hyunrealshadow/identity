use serde::{Deserialize, Serialize};

use super::password::Password;

/// A stored recovery code: the code under a salted Argon2id hash, the
/// password hashing scheme NIST SP 800-63B §3.1.2.2 requires for look-up
/// secrets with less than 112 bits of entropy. `Password` redacts itself in
/// debug output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryCodeCredentialData {
    pub secret: Password,
}

impl RecoveryCodeCredentialData {
    /// Whether both are the same stored code: the same salt and hash, as a
    /// prepared batch is compared with the batch already installed.
    #[must_use]
    pub fn is_same_stored_code(&self, other: &Self) -> bool {
        match (&self.secret, &other.secret) {
            (Password::Argon2(left), Password::Argon2(right)) => {
                left.salt == right.salt && left.hash == right.hash
            }
        }
    }
}
