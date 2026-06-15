use winterfell::math::ToElements;
use zk_membership_stark::air::{
    AirPublicInputs, AirValidationError, CompactMembershipAir,
    COMPACT_AIR_NUM_TRANSITION_CONSTRAINTS,
};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::poseidon_baseline::{
    nullifier_bind_absorb_s1, NULLIFIER_BIND_INPUT_COUNT,
};
use zk_membership_stark::prover::{CompactMembershipFixture, CompactMembershipProver};
use zk_membership_stark::trace::TraceTable;
use zk_membership_stark::verifier::{CompactMembershipVerifier, CompactVerificationStatus};

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

#[test]
fn test_nullifier_bind_absorb_s1_equals_commitment_plus_length_encoding() {
    let commitment = fe(12_345);
    let result = nullifier_bind_absorb_s1(commitment);
    assert_eq!(
        result,
        commitment.add_mod(fe(NULLIFIER_BIND_INPUT_COUNT)),
        "absorb s1 must equal commitment + NULLIFIER_BIND_INPUT_COUNT"
    );
}

#[test]
fn test_nullifier_bind_absorb_s1_depends_on_commitment() {
    let a = nullifier_bind_absorb_s1(fe(100));
    let b = nullifier_bind_absorb_s1(fe(101));
    assert_ne!(a, b, "different commitments must yield different absorb_s1");
}

#[test]
fn test_nullifier_bind_absorb_s1_is_in_public_inputs() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    assert_eq!(
        air_inputs.nullifier_bind_absorb_s1,
        trace.rows()[0].nullifier_bind_absorb_s1
    );
    assert_ne!(air_inputs.nullifier_bind_absorb_s1, GoldilocksElement::ZERO);
}

#[test]
fn test_public_inputs_serializes_eleven_elements_with_absorb_state() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    assert_eq!(air_inputs.to_elements().len(), 24);
}

#[test]
fn test_absorb_s1_matches_commitment_plus_three_in_canonical_trace() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let first = &trace.rows()[0];
    let expected = first
        .nullifier_input_commitment
        .add_mod(fe(NULLIFIER_BIND_INPUT_COUNT));
    assert_eq!(first.nullifier_bind_absorb_s1, expected);
}

#[test]
fn test_absorption_polynomial_constraint_evaluates_to_zero_for_valid_trace() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    let air = CompactMembershipAir::new(trace.fixed_depth(), air_inputs);
    let rows = trace.rows();

    for idx in 0..rows.len() - 1 {
        let residuals = air.evaluate_transition_pair(&rows[idx], &rows[idx + 1]);
        // Constraint 21 is the absorption constraint: absorb_s1 = commitment + 3
        assert_eq!(
            residuals[21],
            GoldilocksElement::ZERO,
            "absorption constraint must be zero at row {idx}"
        );
    }
}

#[test]
fn test_absorption_constraint_count_includes_sprint13_constraint() {
    assert!(COMPACT_AIR_NUM_TRANSITION_CONSTRAINTS >= 39);
}

#[test]
fn test_absorb_s1_tamper_breaks_absorption_constraint() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    let air = CompactMembershipAir::new(trace.fixed_depth(), air_inputs);

    let mut rows = trace.rows().to_vec();
    // Set absorb_s1 to something inconsistent with the commitment
    rows[2].nullifier_bind_absorb_s1 = rows[2].nullifier_bind_absorb_s1.add_mod(fe(1));
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert_eq!(
        air.validate_transition_constraints(&tampered).unwrap_err(),
        AirValidationError::NullifierBindAbsorbS1Mismatch { row: 2 }
    );
}

#[test]
fn test_absorb_s1_tamper_detected_by_polynomial_evaluator() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    let air = CompactMembershipAir::new(trace.fixed_depth(), air_inputs);

    let mut rows = trace.rows().to_vec();
    rows[1].nullifier_bind_absorb_s1 = rows[1].nullifier_bind_absorb_s1.add_mod(fe(1));
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    // The polynomial evaluator (evaluate_transition_pair) detects the mismatch
    // at the transition from row 0 → row 1 (constraint 21 is non-zero)
    let rows = tampered.rows();
    let residuals = air.evaluate_transition_pair(&rows[0], &rows[1]);
    assert_ne!(
        residuals[21],
        GoldilocksElement::ZERO,
        "absorption constraint must be non-zero when absorb_s1 is tampered"
    );
}

#[test]
fn test_wrong_absorb_s1_in_public_inputs_fails_boundary() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let mut bad_inputs = AirPublicInputs::from_trace(&trace);
    bad_inputs.nullifier_bind_absorb_s1 = bad_inputs.nullifier_bind_absorb_s1.add_mod(fe(1));
    let air = CompactMembershipAir::new(trace.fixed_depth(), bad_inputs);

    assert_eq!(
        air.validate_boundary_constraints(&trace).unwrap_err(),
        AirValidationError::InitialNullifierBindAbsorbS1Mismatch
    );
}

#[test]
fn test_absorb_s1_anchored_proof_verifies_end_to_end() {
    let artifact = CompactMembershipProver::prove_fixture(&CompactMembershipFixture::canonical())
        .expect("canonical fixture must prove");

    assert_eq!(
        CompactMembershipVerifier::verify_status(artifact.proof, artifact.public_inputs),
        CompactVerificationStatus::Verified
    );
}

#[test]
fn test_wrong_absorb_s1_public_input_fails_verification() {
    let artifact = CompactMembershipProver::prove_fixture(&CompactMembershipFixture::canonical())
        .expect("canonical fixture must prove");
    let bad_inputs = CompactMembershipFixture::wrong_nullifier_bind_absorb_s1_public_inputs(
        &artifact.public_inputs,
    );

    assert_eq!(
        CompactMembershipVerifier::verify_status(artifact.proof, bad_inputs),
        CompactVerificationStatus::Rejected
    );
}
