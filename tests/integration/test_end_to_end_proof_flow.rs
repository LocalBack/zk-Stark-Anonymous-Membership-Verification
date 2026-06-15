use zk_membership_stark::prover::{CompactMembershipFixture, CompactMembershipProver};
use zk_membership_stark::verifier::CompactMembershipVerifier;

#[test]
fn test_end_to_end_valid_compact_statement_flow_succeeds() {
    let fixture = CompactMembershipFixture::canonical();
    let artifact = CompactMembershipProver::prove_fixture(&fixture).unwrap();

    CompactMembershipVerifier::verify(artifact.proof, artifact.public_inputs).unwrap();
}

#[test]
fn test_public_input_semantics_remain_consistent_across_air_prover_and_verifier() {
    let fixture = CompactMembershipFixture::canonical();
    let artifact = CompactMembershipProver::prove_fixture(&fixture).unwrap();

    assert_eq!(
        artifact.public_inputs.statement.merkle_root,
        fixture.public_inputs.merkle_root
    );
    assert_eq!(
        artifact.public_inputs.statement.epoch_id,
        fixture.public_inputs.epoch_id
    );
    assert_eq!(
        artifact.public_inputs.statement.action_tag,
        fixture.public_inputs.action_tag
    );
    assert_eq!(
        artifact.public_inputs.statement.challenge_nonce,
        fixture.public_inputs.challenge_nonce
    );
    assert_eq!(
        artifact.public_inputs.statement.statement_version,
        fixture.public_inputs.statement_version
    );
}
