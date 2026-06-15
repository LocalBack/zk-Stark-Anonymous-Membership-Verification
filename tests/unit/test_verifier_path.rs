use zk_membership_stark::prover::{CompactMembershipFixture, CompactMembershipProver};
use zk_membership_stark::verifier::{
    CompactMembershipVerifier, CompactVerificationStatus, CompactVerifierError,
};

#[test]
fn test_canonical_fixture_proof_verifies() {
    let artifact = CompactMembershipProver::prove_fixture(&CompactMembershipFixture::canonical())
        .expect("canonical fixture should prove");

    CompactMembershipVerifier::verify(artifact.proof, artifact.public_inputs)
        .expect("canonical proof should verify");
}

#[test]
fn test_wrong_merkle_root_proof_fails_verification() {
    let artifact = CompactMembershipProver::prove_fixture(&CompactMembershipFixture::canonical())
        .expect("canonical fixture should prove");
    let bad_inputs = CompactMembershipFixture::wrong_root_public_inputs(&artifact.public_inputs);

    assert!(matches!(
        CompactMembershipVerifier::verify(artifact.proof, bad_inputs).unwrap_err(),
        CompactVerifierError::VerificationFailed(_)
    ));
}

#[test]
fn test_wrong_nullifier_or_wrong_freshness_fails_verification() {
    let artifact = CompactMembershipProver::prove_fixture(&CompactMembershipFixture::canonical())
        .expect("canonical fixture should prove");
    let bad_inputs =
        CompactMembershipFixture::wrong_freshness_public_inputs(&artifact.public_inputs);

    assert!(matches!(
        CompactMembershipVerifier::verify(artifact.proof, bad_inputs).unwrap_err(),
        CompactVerifierError::VerificationFailed(_)
    ));
}

#[test]
fn test_verifier_api_distinguishes_success_from_failure() {
    let valid = CompactMembershipProver::prove_fixture(&CompactMembershipFixture::canonical())
        .expect("canonical fixture should prove");
    let status = CompactMembershipVerifier::verify_status(valid.proof, valid.public_inputs);
    assert_eq!(status, CompactVerificationStatus::Verified);

    let invalid = CompactMembershipProver::prove_fixture(&CompactMembershipFixture::canonical())
        .expect("canonical fixture should prove");
    let bad_inputs = CompactMembershipFixture::wrong_root_public_inputs(&invalid.public_inputs);
    let status = CompactMembershipVerifier::verify_status(invalid.proof, bad_inputs);
    assert_eq!(status, CompactVerificationStatus::Rejected);
}
