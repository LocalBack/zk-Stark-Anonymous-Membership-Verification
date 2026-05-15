use crate::air::{AirPublicInputs, CompactMembershipAir};
use winterfell::crypto::{hashers::Blake3_256, DefaultRandomCoin};
use winterfell::math::fields::f64::BaseElement;
use winterfell::{verify, AcceptableOptions, StarkProof, VerifierError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompactVerificationStatus {
    Verified,
    Rejected,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CompactVerifierError {
    #[error("Winterfell verification failed: {0}")]
    VerificationFailed(VerifierError),
}

impl From<VerifierError> for CompactVerifierError {
    fn from(error: VerifierError) -> Self {
        Self::VerificationFailed(error)
    }
}

pub struct CompactMembershipVerifier;

impl CompactMembershipVerifier {
    pub fn verify(
        proof: StarkProof,
        public_inputs: AirPublicInputs,
    ) -> Result<(), CompactVerifierError> {
        verify::<
            CompactMembershipAir,
            Blake3_256<BaseElement>,
            DefaultRandomCoin<Blake3_256<BaseElement>>,
        >(
            proof,
            public_inputs,
            &AcceptableOptions::OptionSet(vec![CompactMembershipAir::default_proof_options()]),
        )
        .map_err(CompactVerifierError::from)
    }

    pub fn verify_status(
        proof: StarkProof,
        public_inputs: AirPublicInputs,
    ) -> CompactVerificationStatus {
        match Self::verify(proof, public_inputs) {
            Ok(()) => CompactVerificationStatus::Verified,
            Err(_) => CompactVerificationStatus::Rejected,
        }
    }
}
