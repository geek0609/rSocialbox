//! The signed-object convention.

use crate::crypto::{Algorithm, TypedKey, hash};
use crate::encoding::LpWriter;

/// A signed object: `signed bytes = str("SB " || name) || fields || key(signer)`.
pub trait Signed {
    /// The signed bytes.
    fn tbs(&self) -> Vec<u8>;

    /// The key that signed it.
    fn signer(&self) -> Option<&TypedKey>;

    /// The signature.
    fn signature(&self) -> &[u8];

    /// Whether the object's fields are well formed (checked before the signature).
    fn is_well_formed(&self) -> bool {
        true
    }

    /// `H(lp(signed bytes))`. The signature is not covered, so an object with a known hash still needs its own checked.
    fn hash(&self) -> [u8; 32] {
        hash(&LpWriter::new().lp(&self.tbs()).finish())
    }

    /// Whether the object is well formed and its signature verifies under its signer.
    fn verify_signature(&self) -> bool {
        match self.signer() {
            Some(signer) if signer.algorithm() == Algorithm::MlDsa65 && self.is_well_formed() => {
                signer.verify(&self.tbs(), self.signature())
            }
            _ => false,
        }
    }
}
