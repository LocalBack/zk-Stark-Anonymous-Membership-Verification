pub mod compact_membership_verifier;

pub use compact_membership_verifier::{
    CompactMembershipVerifier, CompactVerificationStatus, CompactVerifierError,
};

pub fn status() -> &'static str {
    "verifier:compact-membership-first-path"
}
