use std::fs;

use zk_membership_stark::air::{
    AirPublicInputs, AirValidationError, CompactMembershipAir, TraceColumn,
    COMPACT_AIR_NUM_TRANSITION_CONSTRAINTS,
};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::prover::{CompactMembershipFixture, PROVING_PATH_NOTICE};
use zk_membership_stark::trace::TraceTable;

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

#[test]
fn test_action_tag_absorption_relation_is_polynomially_enforced() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air = CompactMembershipAir::new(trace.fixed_depth(), AirPublicInputs::from_trace(&trace));

    for idx in 0..trace.rows().len() - 1 {
        let residuals = air.evaluate_transition_pair(&trace.rows()[idx], &trace.rows()[idx + 1]);
        assert_eq!(
            residuals[23],
            GoldilocksElement::ZERO,
            "second absorption residual must be zero at transition {idx}"
        );
    }

    assert!(COMPACT_AIR_NUM_TRANSITION_CONSTRAINTS >= 25);
}

#[test]
fn test_tampering_with_second_absorption_state_is_rejected() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air = CompactMembershipAir::new(trace.fixed_depth(), AirPublicInputs::from_trace(&trace));
    let mut rows = trace.rows().to_vec();
    rows[3].nullifier_bind_absorb_s2 = rows[3].nullifier_bind_absorb_s2.add_mod(fe(1));
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert_eq!(
        air.validate_transition_constraints(&tampered).unwrap_err(),
        AirValidationError::NullifierBindAbsorbS2Mismatch { row: 3 }
    );
}

#[test]
fn test_docs_explicitly_describe_second_absorption_stage() {
    let spec = fs::read_to_string("docs/D-06-air-trace-spec.md").unwrap();
    let baseline = fs::read_to_string("docs/crypto/air_trace_baseline.toml").unwrap();

    assert!(spec.contains("nullifier_bind_mid_h2"));
    assert!(spec.contains("mid[1] + action_tag"));
    assert!(spec.contains("second permutation input"));
    assert!(baseline.contains("nullifier_bind_mid_h2"));
    assert!(baseline.contains("nullifier_bind_absorb_s2"));
}

#[test]
fn test_compact_statement_scope_remains_unchanged() {
    assert_eq!(
        CompactMembershipAir::statement_relations(),
        ["membership", "nullifier", "freshness"]
    );
    assert_eq!(TraceColumn::ordered_names().len(), TraceColumn::COUNT);
}

#[test]
fn test_nullifier_second_stage_deepening_does_not_claim_full_poseidon_completion() {
    let notice = PROVING_PATH_NOTICE.to_ascii_lowercase();
    let strategy = fs::read_to_string("docs/crypto/poseidon_strategy.toml")
        .unwrap()
        .to_ascii_lowercase();

    assert!(notice.contains("not production"));
    assert!(strategy.contains("native-only"));
    assert!(strategy.contains("full_poseidon_round_expansion = false"));
    assert!(!strategy.contains("benchmark_ready = true"));
}
