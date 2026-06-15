use winterfell::math::ToElements;
use zk_membership_stark::air::{AirPublicInputs, AirValidationError, CompactMembershipAir};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::poseidon_baseline::{
    leaf_perm_mds_s0, leaf_perm_mds_s1, leaf_perm_mds_s2, leaf_perm_sbox_s0_const,
    leaf_perm_sbox_s1, leaf_perm_sbox_s2,
};
use zk_membership_stark::prover::{CompactMembershipFixture, CompactMembershipProver};
use zk_membership_stark::trace::TraceTable;
use zk_membership_stark::verifier::{CompactMembershipVerifier, CompactVerificationStatus};

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

// --- correctness ---

#[test]
fn test_leaf_perm_mds_s0_formula() {
    let s1 = fe(100);
    let s2 = fe(200);
    let expected = leaf_perm_sbox_s0_const().mul_u64(2).add_mod(s1).add_mod(s2);
    assert_eq!(leaf_perm_mds_s0(s1, s2), expected);
}

#[test]
fn test_leaf_perm_mds_s1_formula() {
    let s1 = fe(100);
    let s2 = fe(200);
    let expected = leaf_perm_sbox_s0_const().add_mod(s1.mul_u64(2)).add_mod(s2);
    assert_eq!(leaf_perm_mds_s1(s1, s2), expected);
}

#[test]
fn test_leaf_perm_mds_s2_formula() {
    let s1 = fe(100);
    let s2 = fe(200);
    let expected = leaf_perm_sbox_s0_const().add_mod(s1).add_mod(s2.mul_u64(2));
    assert_eq!(leaf_perm_mds_s2(s1, s2), expected);
}

#[test]
fn test_leaf_mds_values_are_nonzero() {
    let s1 = leaf_perm_sbox_s1(fe(10));
    let s2 = leaf_perm_sbox_s2(fe(20));
    assert_ne!(leaf_perm_mds_s0(s1, s2), GoldilocksElement::ZERO);
    assert_ne!(leaf_perm_mds_s1(s1, s2), GoldilocksElement::ZERO);
    assert_ne!(leaf_perm_mds_s2(s1, s2), GoldilocksElement::ZERO);
}

#[test]
fn test_leaf_mds_values_change_with_inputs() {
    let s1a = leaf_perm_sbox_s1(fe(10));
    let s2a = leaf_perm_sbox_s2(fe(20));
    let s1b = leaf_perm_sbox_s1(fe(11));
    let s2b = leaf_perm_sbox_s2(fe(21));
    assert_ne!(leaf_perm_mds_s0(s1a, s2a), leaf_perm_mds_s0(s1b, s2b));
    assert_ne!(leaf_perm_mds_s1(s1a, s2a), leaf_perm_mds_s1(s1b, s2b));
    assert_ne!(leaf_perm_mds_s2(s1a, s2a), leaf_perm_mds_s2(s1b, s2b));
}

// --- trace consistency ---

#[test]
fn test_leaf_perm_mds_in_canonical_trace_nonzero() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let row = &trace.rows()[0];
    assert_ne!(row.leaf_perm_mds_s0, GoldilocksElement::ZERO);
    assert_ne!(row.leaf_perm_mds_s1, GoldilocksElement::ZERO);
    assert_ne!(row.leaf_perm_mds_s2, GoldilocksElement::ZERO);
}

#[test]
fn test_leaf_perm_mds_constant_across_all_rows() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let expected_s0 = trace.rows()[0].leaf_perm_mds_s0;
    let expected_s1 = trace.rows()[0].leaf_perm_mds_s1;
    let expected_s2 = trace.rows()[0].leaf_perm_mds_s2;
    for (idx, row) in trace.rows().iter().enumerate() {
        assert_eq!(
            row.leaf_perm_mds_s0, expected_s0,
            "mds_s0 must be constant at row {idx}"
        );
        assert_eq!(
            row.leaf_perm_mds_s1, expected_s1,
            "mds_s1 must be constant at row {idx}"
        );
        assert_eq!(
            row.leaf_perm_mds_s2, expected_s2,
            "mds_s2 must be constant at row {idx}"
        );
    }
}

#[test]
fn test_leaf_perm_mds_in_public_inputs_matches_trace() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    assert_eq!(
        air_inputs.leaf_perm_mds_s0,
        trace.rows()[0].leaf_perm_mds_s0
    );
    assert_eq!(
        air_inputs.leaf_perm_mds_s1,
        trace.rows()[0].leaf_perm_mds_s1
    );
    assert_eq!(
        air_inputs.leaf_perm_mds_s2,
        trace.rows()[0].leaf_perm_mds_s2
    );
}

#[test]
fn test_public_inputs_serializes_twenty_one_elements() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    assert_eq!(air_inputs.to_elements().len(), 24);
}

// --- polynomial constraint evaluates to zero ---

#[test]
fn test_mds_polynomial_constraints_zero_for_valid_trace() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    let air = CompactMembershipAir::new(trace.fixed_depth(), air_inputs);
    let rows = trace.rows();

    for idx in 0..rows.len() - 1 {
        let residuals = air.evaluate_transition_pair(&rows[idx], &rows[idx + 1]);
        assert_eq!(
            residuals[33],
            GoldilocksElement::ZERO,
            "mds_s0 constraint nonzero at row {idx}"
        );
        assert_eq!(
            residuals[34],
            GoldilocksElement::ZERO,
            "mds_s1 constraint nonzero at row {idx}"
        );
        assert_eq!(
            residuals[35],
            GoldilocksElement::ZERO,
            "mds_s2 constraint nonzero at row {idx}"
        );
    }
}

// --- tamper detection ---

#[test]
fn test_mds_s0_tamper_in_trace_rejected() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    let air = CompactMembershipAir::new(trace.fixed_depth(), air_inputs);

    let mut rows = trace.rows().to_vec();
    rows[1].leaf_perm_mds_s0 = rows[1].leaf_perm_mds_s0.add_mod(fe(1));
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert_eq!(
        air.validate_transition_constraints(&tampered).unwrap_err(),
        AirValidationError::LeafPermMdsS0Mismatch { row: 1 }
    );
}

#[test]
fn test_mds_s1_tamper_in_trace_rejected() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    let air = CompactMembershipAir::new(trace.fixed_depth(), air_inputs);

    let mut rows = trace.rows().to_vec();
    rows[1].leaf_perm_mds_s1 = rows[1].leaf_perm_mds_s1.add_mod(fe(1));
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert_eq!(
        air.validate_transition_constraints(&tampered).unwrap_err(),
        AirValidationError::LeafPermMdsS1Mismatch { row: 1 }
    );
}

#[test]
fn test_mds_s2_tamper_in_trace_rejected() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    let air = CompactMembershipAir::new(trace.fixed_depth(), air_inputs);

    let mut rows = trace.rows().to_vec();
    rows[1].leaf_perm_mds_s2 = rows[1].leaf_perm_mds_s2.add_mod(fe(1));
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert_eq!(
        air.validate_transition_constraints(&tampered).unwrap_err(),
        AirValidationError::LeafPermMdsS2Mismatch { row: 1 }
    );
}

#[test]
fn test_mds_s0_tamper_detected_by_polynomial_evaluator() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    let air = CompactMembershipAir::new(trace.fixed_depth(), air_inputs);

    let mut rows = trace.rows().to_vec();
    rows[1].leaf_perm_mds_s0 = rows[1].leaf_perm_mds_s0.add_mod(fe(1));
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);
    let rows = tampered.rows();
    let residuals = air.evaluate_transition_pair(&rows[0], &rows[1]);
    assert_ne!(
        residuals[33],
        GoldilocksElement::ZERO,
        "mds_s0 constraint must fire on tamper"
    );
}

// --- boundary assertion failures ---

#[test]
fn test_wrong_mds_s0_in_public_inputs_fails_boundary() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let mut bad_inputs = AirPublicInputs::from_trace(&trace);
    bad_inputs.leaf_perm_mds_s0 = bad_inputs.leaf_perm_mds_s0.add_mod(fe(1));
    let air = CompactMembershipAir::new(trace.fixed_depth(), bad_inputs);

    assert_eq!(
        air.validate_boundary_constraints(&trace).unwrap_err(),
        AirValidationError::InitialLeafPermMdsS0Mismatch
    );
}

#[test]
fn test_wrong_mds_s1_in_public_inputs_fails_boundary() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let mut bad_inputs = AirPublicInputs::from_trace(&trace);
    bad_inputs.leaf_perm_mds_s1 = bad_inputs.leaf_perm_mds_s1.add_mod(fe(1));
    let air = CompactMembershipAir::new(trace.fixed_depth(), bad_inputs);

    assert_eq!(
        air.validate_boundary_constraints(&trace).unwrap_err(),
        AirValidationError::InitialLeafPermMdsS1Mismatch
    );
}

#[test]
fn test_wrong_mds_s2_in_public_inputs_fails_boundary() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let mut bad_inputs = AirPublicInputs::from_trace(&trace);
    bad_inputs.leaf_perm_mds_s2 = bad_inputs.leaf_perm_mds_s2.add_mod(fe(1));
    let air = CompactMembershipAir::new(trace.fixed_depth(), bad_inputs);

    assert_eq!(
        air.validate_boundary_constraints(&trace).unwrap_err(),
        AirValidationError::InitialLeafPermMdsS2Mismatch
    );
}

// --- end-to-end ---

#[test]
fn test_leaf_perm_mds_anchored_proof_verifies() {
    let artifact = CompactMembershipProver::prove_fixture(&CompactMembershipFixture::canonical())
        .expect("canonical fixture must prove");

    assert_eq!(
        CompactMembershipVerifier::verify_status(artifact.proof, artifact.public_inputs),
        CompactVerificationStatus::Verified
    );
}

#[test]
fn test_wrong_mds_s0_public_input_fails_verification() {
    let artifact = CompactMembershipProver::prove_fixture(&CompactMembershipFixture::canonical())
        .expect("canonical fixture must prove");
    let bad_inputs =
        CompactMembershipFixture::wrong_leaf_perm_mds_s0_public_inputs(&artifact.public_inputs);

    assert_eq!(
        CompactMembershipVerifier::verify_status(artifact.proof, bad_inputs),
        CompactVerificationStatus::Rejected
    );
}

#[test]
fn test_wrong_mds_s1_public_input_fails_verification() {
    let artifact = CompactMembershipProver::prove_fixture(&CompactMembershipFixture::canonical())
        .expect("canonical fixture must prove");
    let bad_inputs =
        CompactMembershipFixture::wrong_leaf_perm_mds_s1_public_inputs(&artifact.public_inputs);

    assert_eq!(
        CompactMembershipVerifier::verify_status(artifact.proof, bad_inputs),
        CompactVerificationStatus::Rejected
    );
}

#[test]
fn test_wrong_mds_s2_public_input_fails_verification() {
    let artifact = CompactMembershipProver::prove_fixture(&CompactMembershipFixture::canonical())
        .expect("canonical fixture must prove");
    let bad_inputs =
        CompactMembershipFixture::wrong_leaf_perm_mds_s2_public_inputs(&artifact.public_inputs);

    assert_eq!(
        CompactMembershipVerifier::verify_status(artifact.proof, bad_inputs),
        CompactVerificationStatus::Rejected
    );
}
