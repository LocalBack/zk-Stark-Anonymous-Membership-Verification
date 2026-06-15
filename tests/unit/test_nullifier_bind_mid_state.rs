use winterfell::math::ToElements;
use zk_membership_stark::air::{AirPublicInputs, AirValidationError, CompactMembershipAir};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::poseidon_baseline::{
    nullifier_bind_intermediate, nullifier_hash_from_commitment,
};
use zk_membership_stark::prover::{CompactMembershipFixture, CompactMembershipProver};
use zk_membership_stark::trace::TraceTable;
use zk_membership_stark::verifier::{CompactMembershipVerifier, CompactVerificationStatus};

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

#[test]
fn test_nullifier_bind_mid_state_is_nonzero_for_canonical_fixture() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let mid = trace.rows()[0].nullifier_bind_mid_state;
    assert_ne!(mid, GoldilocksElement::ZERO);
}

#[test]
fn test_nullifier_bind_mid_state_depends_on_commitment() {
    let mid1 = nullifier_bind_intermediate(fe(100), fe(2_026));
    let mid2 = nullifier_bind_intermediate(fe(101), fe(2_026));
    assert_ne!(
        mid1, mid2,
        "different commitments must yield different mid-states"
    );
}

#[test]
fn test_nullifier_bind_mid_state_depends_on_epoch() {
    let mid1 = nullifier_bind_intermediate(fe(100), fe(2_026));
    let mid2 = nullifier_bind_intermediate(fe(100), fe(2_027));
    assert_ne!(
        mid1, mid2,
        "different epoch values must yield different mid-states"
    );
}

#[test]
fn test_nullifier_bind_mid_state_is_in_public_inputs() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    assert_eq!(
        air_inputs.nullifier_bind_mid_state,
        trace.rows()[0].nullifier_bind_mid_state
    );
    assert_ne!(air_inputs.nullifier_bind_mid_state, GoldilocksElement::ZERO);
}

#[test]
fn test_public_inputs_serializes_eleven_elements_with_mid_state() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    assert_eq!(air_inputs.to_elements().len(), 24);
}

#[test]
fn test_mid_state_is_consistent_with_nullifier_output() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    let commitment = air_inputs.nullifier_input_commitment;
    let epoch = air_inputs.statement.epoch_id;
    let action = air_inputs.statement.action_tag;

    let expected_mid = nullifier_bind_intermediate(commitment, epoch);
    assert_eq!(air_inputs.nullifier_bind_mid_state, expected_mid);

    let expected_nullifier = nullifier_hash_from_commitment(commitment, epoch, action);
    assert_eq!(air_inputs.nullifier, expected_nullifier);
}

#[test]
fn test_mid_state_distinct_from_nullifier_output() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    assert_ne!(
        air_inputs.nullifier_bind_mid_state, air_inputs.nullifier,
        "intermediate state must differ from final nullifier output"
    );
}

#[test]
fn test_nullifier_bind_mid_state_constant_across_all_rows() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let expected = trace.rows()[0].nullifier_bind_mid_state;
    for (idx, row) in trace.rows().iter().enumerate() {
        assert_eq!(
            row.nullifier_bind_mid_state, expected,
            "nullifier_bind_mid_state must be constant at row {idx}"
        );
    }
}

#[test]
fn test_mid_state_tamper_in_trace_continuity_rejected() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    let air = CompactMembershipAir::new(trace.fixed_depth(), air_inputs);

    let mut rows = trace.rows().to_vec();
    rows[1].nullifier_bind_mid_state = rows[1].nullifier_bind_mid_state.add_mod(fe(1));
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert_eq!(
        air.validate_transition_constraints(&tampered).unwrap_err(),
        AirValidationError::NullifierBindMidStateMismatch { row: 1 }
    );
}

#[test]
fn test_wrong_mid_state_in_public_inputs_fails_boundary() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let mut bad_inputs = AirPublicInputs::from_trace(&trace);
    bad_inputs.nullifier_bind_mid_state = bad_inputs.nullifier_bind_mid_state.add_mod(fe(1));
    let air = CompactMembershipAir::new(trace.fixed_depth(), bad_inputs);

    assert_eq!(
        air.validate_boundary_constraints(&trace).unwrap_err(),
        AirValidationError::InitialNullifierBindMidStateMismatch
    );
}

#[test]
fn test_mid_state_anchored_proof_verifies_end_to_end() {
    let artifact = CompactMembershipProver::prove_fixture(&CompactMembershipFixture::canonical())
        .expect("canonical fixture must prove");

    assert_eq!(
        CompactMembershipVerifier::verify_status(artifact.proof, artifact.public_inputs),
        CompactVerificationStatus::Verified
    );
}

#[test]
fn test_wrong_mid_state_public_input_fails_verification() {
    let artifact = CompactMembershipProver::prove_fixture(&CompactMembershipFixture::canonical())
        .expect("canonical fixture must prove");
    let bad_inputs = CompactMembershipFixture::wrong_nullifier_bind_mid_state_public_inputs(
        &artifact.public_inputs,
    );

    assert_eq!(
        CompactMembershipVerifier::verify_status(artifact.proof, bad_inputs),
        CompactVerificationStatus::Rejected
    );
}
