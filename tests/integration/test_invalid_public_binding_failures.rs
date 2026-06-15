use zk_membership_stark::prover::{CompactMembershipFixture, CompactMembershipProver};
use zk_membership_stark::verifier::{
    CompactMembershipVerifier, CompactVerificationStatus, CompactVerifierError,
};

#[test]
fn test_end_to_end_wrong_root_flow_fails() {
    let artifact = CompactMembershipProver::prove_fixture(&CompactMembershipFixture::canonical())
        .expect("canonical fixture should prove");
    let bad_inputs = CompactMembershipFixture::wrong_root_public_inputs(&artifact.public_inputs);

    assert_eq!(
        CompactMembershipVerifier::verify_status(artifact.proof, bad_inputs),
        CompactVerificationStatus::Rejected
    );
}

#[test]
fn test_end_to_end_wrong_terminal_binding_flow_fails() {
    let artifact = CompactMembershipProver::prove_fixture(&CompactMembershipFixture::canonical())
        .expect("canonical fixture should prove");
    let bad_inputs =
        CompactMembershipFixture::wrong_nullifier_public_inputs(&artifact.public_inputs);

    assert!(matches!(
        CompactMembershipVerifier::verify(artifact.proof, bad_inputs).unwrap_err(),
        CompactVerifierError::VerificationFailed(_)
    ));
}
