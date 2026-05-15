pub mod compact_membership_prover;

pub use compact_membership_prover::{
    CompactMembershipFixture, CompactMembershipProofArtifact, CompactMembershipProver,
    CompactProverError, PROVING_PATH_NOTICE,
};

pub fn status() -> &'static str {
    "prover:compact-membership-first-path"
}
