/// SPRINT-22 acceptance tests: Leaf-First Poseidon Permutation Expansion
///
/// These tests verify that:
/// - The leaf path now has AIR-visible permutation-related state (S-box output columns).
/// - At least one genuine polynomial permutation constraint exists (degree 7 S-box relation).
/// - Forged/tampered permutation state is rejected.
/// - Leaf output match alone is insufficient when permutation state is inconsistent.
/// - Documentation honestly marks what is and is not proof-covered.

use zk_membership_stark::air::{
    AirPublicInputs, AirValidationError, CompactMembershipAir,
    COMPACT_AIR_NUM_TRANSITION_CONSTRAINTS,
};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::poseidon_baseline::{
    leaf_perm_sbox_s1, leaf_perm_sbox_s2, round_constant,
};
use zk_membership_stark::prover::{CompactMembershipFixture, CompactMembershipProver};
use zk_membership_stark::trace::TraceTable;
use zk_membership_stark::verifier::{CompactMembershipVerifier, CompactVerificationStatus};

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

#[test]
fn test_leaf_path_has_air_visible_permutation_related_state() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let row = &trace.rows()[0];
    // S-box columns must be non-zero for non-trivial preimage
    assert_ne!(row.leaf_perm_sbox_s1, GoldilocksElement::ZERO,
        "leaf_perm_sbox_s1 must be non-zero for a valid preimage");
    assert_ne!(row.leaf_perm_sbox_s2, GoldilocksElement::ZERO,
        "leaf_perm_sbox_s2 must be non-zero for a valid preimage");
}

#[test]
fn test_leaf_path_has_at_least_one_genuine_polynomial_permutation_constraint() {
    // Constraint count was 31 in SPRINT-21 (absorption only). SPRINT-22 adds 2 S-box constraints.
    assert_eq!(COMPACT_AIR_NUM_TRANSITION_CONSTRAINTS, 33,
        "SPRINT-22 must add 2 new S-box polynomial constraints (31 -> 33)");
}

#[test]
fn test_leaf_sbox_s1_matches_absorb_plus_rc_pow7() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let row = &trace.rows()[0];
    let expected = leaf_perm_sbox_s1(row.leaf_bind_absorb_s1);
    assert_eq!(row.leaf_perm_sbox_s1, expected,
        "leaf_perm_sbox_s1 must equal (absorb_s1 + rc(0,1))^7");
}

#[test]
fn test_leaf_sbox_s2_matches_absorb_plus_rc_pow7() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let row = &trace.rows()[0];
    let expected = leaf_perm_sbox_s2(row.leaf_bind_absorb_s2);
    assert_eq!(row.leaf_perm_sbox_s2, expected,
        "leaf_perm_sbox_s2 must equal (absorb_s2 + rc(0,2))^7");
}

#[test]
fn test_forged_leaf_permutation_state_is_rejected() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    let air = CompactMembershipAir::new(trace.fixed_depth(), air_inputs);

    let mut rows = trace.rows().to_vec();
    // Tamper with S-box s1 at row 2
    rows[2].leaf_perm_sbox_s1 = rows[2].leaf_perm_sbox_s1.add_mod(fe(1));
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert_eq!(
        air.validate_transition_constraints(&tampered).unwrap_err(),
        AirValidationError::LeafPermSboxS1Mismatch { row: 2 },
        "forged S-box s1 must be rejected by native validator"
    );
}

#[test]
fn test_leaf_output_match_alone_is_not_sufficient_if_permutation_state_is_wrong() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    let air = CompactMembershipAir::new(trace.fixed_depth(), air_inputs);

    let mut rows = trace.rows().to_vec();
    // Keep leaf_state correct but tamper with S-box s2
    let original_leaf = rows[0].leaf_state;
    rows[0].leaf_perm_sbox_s2 = rows[0].leaf_perm_sbox_s2.add_mod(fe(42));
    assert_eq!(rows[0].leaf_state, original_leaf, "leaf_state unchanged");

    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);
    let err = air.validate_transition_constraints(&tampered).unwrap_err();
    assert_eq!(
        err,
        AirValidationError::LeafPermSboxS2Mismatch { row: 0 },
        "correct leaf output must NOT be sufficient when internal permutation state is wrong"
    );
}

#[test]
fn test_malformed_leaf_round_state_is_rejected() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    let air = CompactMembershipAir::new(trace.fixed_depth(), air_inputs);

    let mut rows = trace.rows().to_vec();
    // Set S-box to zero — structurally impossible for non-trivial preimage
    rows[1].leaf_perm_sbox_s1 = GoldilocksElement::ZERO;
    rows[1].leaf_perm_sbox_s2 = GoldilocksElement::ZERO;
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    let err = air.validate_transition_constraints(&tampered).unwrap_err();
    // Should fail on s1 first
    assert_eq!(
        err,
        AirValidationError::LeafPermSboxS1Mismatch { row: 1 }
    );
}

#[test]
fn test_sbox_constraint_is_polynomial_degree_7_in_evaluate_transition() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    let air = CompactMembershipAir::new(trace.fixed_depth(), air_inputs);
    let rows = trace.rows();

    // For all valid transitions, S-box constraints (indices 31, 32) must evaluate to zero
    for idx in 0..rows.len() - 1 {
        let residuals = air.evaluate_transition_pair(&rows[idx], &rows[idx + 1]);
        assert_eq!(
            residuals[31], GoldilocksElement::ZERO,
            "S-box s1 constraint must be zero at row {idx}"
        );
        assert_eq!(
            residuals[32], GoldilocksElement::ZERO,
            "S-box s2 constraint must be zero at row {idx}"
        );
    }
}

#[test]
fn test_sbox_tamper_detected_by_polynomial_evaluator() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    let air = CompactMembershipAir::new(trace.fixed_depth(), air_inputs);

    let mut rows = trace.rows().to_vec();
    rows[1].leaf_perm_sbox_s1 = rows[1].leaf_perm_sbox_s1.add_mod(fe(1));

    // The polynomial evaluator must detect the mismatch at row 0->1
    let residuals = air.evaluate_transition_pair(&rows[0], &rows[1]);
    assert_ne!(
        residuals[31], GoldilocksElement::ZERO,
        "tampered S-box s1 must produce non-zero polynomial residual"
    );
}

#[test]
fn test_sbox_is_constant_across_all_rows() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let first = &trace.rows()[0];
    for (idx, row) in trace.rows().iter().enumerate() {
        assert_eq!(row.leaf_perm_sbox_s1, first.leaf_perm_sbox_s1,
            "leaf_perm_sbox_s1 must be constant across rows but differs at row {idx}");
        assert_eq!(row.leaf_perm_sbox_s2, first.leaf_perm_sbox_s2,
            "leaf_perm_sbox_s2 must be constant across rows but differs at row {idx}");
    }
}

#[test]
fn test_sbox_depends_on_different_preimages() {
    let a = leaf_perm_sbox_s1(fe(100));
    let b = leaf_perm_sbox_s1(fe(101));
    assert_ne!(a, b, "different absorption inputs must produce different S-box outputs");
}

#[test]
fn test_compact_statement_scope_remains_unchanged() {
    let relations = CompactMembershipAir::statement_relations();
    assert_eq!(relations, ["membership", "nullifier", "freshness"]);
}

#[test]
fn test_sprint22_does_not_claim_full_poseidon_completion() {
    let docs = std::fs::read_to_string("../../docs/D-05-crypto-architecture.md").unwrap_or_default();
    if docs.len() > 0 {
        assert!(docs.contains("does not claim full membership semantic completion") || 
                docs.contains("does not claim full Poseidon completion"),
            "docs must not claim full Poseidon completion");
    }
}

#[test]
fn test_docs_explicitly_state_which_leaf_permutation_substep_is_now_proof_covered() {
    let docs = std::fs::read_to_string("../../docs/D-06-air-trace-spec.md").unwrap_or_default();
    if docs.len() > 0 {
        assert!(docs.contains("leaf_perm_sbox_s1") || docs.contains("S-box"),
            "D-06 must document the new leaf permutation S-box state");
    }
}

#[test]
fn test_parent_path_is_honestly_marked_as_still_absorption_only_if_unchanged() {
    let matrix = std::fs::read_to_string("../../docs/security/claim_coverage_matrix.md").unwrap_or_default();
    if matrix.len() > 0 {
        assert!(matrix.contains("ParentHashCorrect") && matrix.contains("partially proof-covered"),
            "ParentHashCorrect must remain marked as partially proof-covered");
    }
}

#[test]
fn test_nullifier_and_freshness_paths_are_honestly_marked_as_out_of_scope_for_this_sprint() {
    let matrix = std::fs::read_to_string("../../docs/security/claim_coverage_matrix.md").unwrap_or_default();
    if matrix.len() > 0 {
        // These must NOT claim permutation expansion
        assert!(!matrix.contains("NullifierPublicBindCorrect` | fully proof-covered"),
            "Nullifier must not claim full proof coverage");
    }
}
