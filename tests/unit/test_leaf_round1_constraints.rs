use zk_membership_stark::air::{AirPublicInputs, AirValidationError, CompactMembershipAir};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::prover::CompactMembershipFixture;

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

fn read_doc(path: &str) -> String {
    std::fs::read_to_string(path)
        .or_else(|_| std::fs::read_to_string(format!("../../{path}")))
        .unwrap_or_default()
}

#[test]
fn test_leaf_round1_internal_tamper_fails_polynomial_evaluator() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    let air = CompactMembershipAir::new(trace.fixed_depth(), air_inputs);

    let mut rows = trace.rows().to_vec();
    rows[1].leaf_round1_pre_sbox_s0 = rows[1].leaf_round1_pre_sbox_s0.add_mod(fe(1));

    let residuals = air.evaluate_transition_pair(&rows[0], &rows[1]);
    assert_ne!(
        residuals[36],
        GoldilocksElement::ZERO,
        "round-1 pre-S-box lane formation must be polynomially checked"
    );
}

#[test]
fn test_wrong_round1_public_input_fails_boundary() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let mut bad_inputs = AirPublicInputs::from_trace(&trace);
    bad_inputs.leaf_round1_pre_sbox_s0 = bad_inputs.leaf_round1_pre_sbox_s0.add_mod(fe(1));
    let air = CompactMembershipAir::new(trace.fixed_depth(), bad_inputs);

    assert_eq!(
        air.validate_boundary_constraints(&trace).unwrap_err(),
        AirValidationError::InitialLeafRound1PreSboxS0Mismatch
    );
}

#[test]
fn test_round1_state_is_constant_across_all_rows() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let first = &trace.rows()[0];

    for (idx, row) in trace.rows().iter().enumerate() {
        assert_eq!(
            row.leaf_round1_pre_sbox_s0, first.leaf_round1_pre_sbox_s0,
            "round1 pre-S-box s0 changed at row {idx}"
        );
        assert_eq!(
            row.leaf_round1_pre_sbox_s1, first.leaf_round1_pre_sbox_s1,
            "round1 pre-S-box s1 changed at row {idx}"
        );
        assert_eq!(
            row.leaf_round1_pre_sbox_s2, first.leaf_round1_pre_sbox_s2,
            "round1 pre-S-box s2 changed at row {idx}"
        );
    }
}

#[test]
fn test_compact_statement_scope_remains_unchanged() {
    assert_eq!(
        CompactMembershipAir::statement_relations(),
        ["membership", "nullifier", "freshness"]
    );
}

#[test]
fn test_sprint24_does_not_claim_full_poseidon_completion() {
    let docs = read_doc("docs/D-05-crypto-architecture.md");
    assert!(
        docs.contains("does not claim full Poseidon completion")
            || docs.contains("does not complete the full Poseidon permutation"),
        "SPRINT-24 docs must not claim full Poseidon completion"
    );
}

#[test]
fn test_docs_explicitly_state_which_round1_substep_is_now_proof_covered() {
    let docs = read_doc("docs/D-06-air-trace-spec.md");
    assert!(
        docs.contains("leaf_round1_pre_sbox_s0")
            && docs.contains("round-1 pre-S-box lane formation"),
        "D-06 must name the exact SPRINT-24 round-1 substep"
    );
}

#[test]
fn test_parent_path_is_honestly_marked_as_next_merkle_priority() {
    let backlog = read_doc("docs/security/remediation_backlog.md");
    assert!(
        backlog.contains("parent expansion is the next Merkle priority")
            || backlog.contains("ParentHashCorrect is the next Merkle priority"),
        "backlog must identify parent expansion as the next Merkle priority"
    );
}
