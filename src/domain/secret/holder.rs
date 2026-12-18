//! Records that hold secrets. A record is generic over how it holds them: the
//! plaintext while it is in use, [`SealedSecret`] on its way to storage and
//! [`HeldSecret`] once read back. A record may hold none, one or several, each
//! for its own purpose. One trait covers every such record, so sealing and
//! opening are written once.

use super::{
    model::SecretPurpose,
    sealed::{HeldSecret, SealedSecret},
};

/// A record holding each of its secrets as `S`.
pub trait HoldsSecret<S>: Sized {
    /// The same record holding its secrets as `T`.
    type Holding<T>: HoldsSecret<T, Holding<S> = Self>;

    /// The same record with each secret it holds put in another form by
    /// `map`, which is told what that secret is for.
    fn try_map_secrets<T, E>(
        self,
        map: impl FnMut(SecretPurpose, S) -> Result<T, E>,
    ) -> Result<Self::Holding<T>, E>;
}

/// `R`, a record in use, with its secrets sealed for storage.
pub type Sealed<R> = <R as HoldsSecret<String>>::Holding<SealedSecret>;

/// `R`, a record in use, as stored: its secrets are held sealed.
pub type Stored<R> = <R as HoldsSecret<String>>::Holding<HeldSecret>;

/// A sealed record as it reads back from storage.
pub fn held<R: HoldsSecret<SealedSecret>>(sealed: R) -> R::Holding<HeldSecret> {
    match sealed.try_map_secrets(|_, secret| Ok::<_, std::convert::Infallible>(secret.into())) {
        Ok(held) => held,
        Err(never) => match never {},
    }
}
