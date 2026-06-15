use std::fs;

use zk_membership_stark::air::{
    AirPublicInputs, AirValidationError, CompactMembershipAir, TraceColumn,
};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::poseidon_baseline::{
    freshness_bind_absorb_s1, freshness_bind_intermediate,
};
use zk_membership_stark::prover::CompactMembershipFixture;
use zk_membership_stark::trace::TraceTable;

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

#[test]
fn test_freshness_new_intermediate_state_is_present_and_used() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let first = &trace.rows()[0];

    assert_eq!(
        first.freshness_bind_absorb_s1,
        freshness_bind_absorb_s1(trace.public_inputs().merkle_root)
    );
    assert_eq!(
        first.freshness_bind_mid_state,
        freshness_bind_intermediate(
            trace.public_inputs().merkle_root,
            trace.public_inputs().epoch_id
        )
    );
}

#[test]
fn test_freshness_new_intermediate_state_is_air_visible() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let aligned = CompactMembershipAir::map_trace_columns(&trace).unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);

    assert!(TraceColumn::ordered_names().contains(&"freshness_bind_absorb_s1"));
    assert!(TraceColumn::ordered_names().contains(&"freshness_bind_mid_state"));
    assert_eq!(
        aligned
            .column(TraceColumn::FreshnessBindMidState)
            .unwrap()
            .first()
            .copied()
            .unwrap(),
        air_inputs.freshness_bind_mid_state
    );
}

#[test]
fn test_tampering_with_freshness_internal_state_is_rejected() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air = CompactMembershipAir::new(trace.fixed_depth(), AirPublicInputs::from_trace(&trace));
    let mut rows = trace.rows().to_vec();
    rows[2].freshness_bind_mid_state = rows[2].freshness_bind_mid_state.add_mod(fe(1));
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert_eq!(
        air.validate_transition_constraints(&tampered).unwrap_err(),
        AirValidationError::FreshnessBindMidStateMismatch { row: 2 }
    );
}

#[test]
fn test_context_change_without_consistent_freshness_update_is_rejected() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let mut air_inputs = AirPublicInputs::from_trace(&trace);
    air_inputs.statement.merkle_root = air_inputs.statement.merkle_root.add_mod(fe(1));
    let air = CompactMembershipAir::new(trace.fixed_depth(), air_inputs);

    assert_eq!(
        air.validate_transition_constraints(&trace).unwrap_err(),
        AirValidationError::FreshnessBindAbsorbS1Mismatch { row: 0 }
    );
}

#[test]
fn test_terminal_freshness_match_alone_is_not_sufficient_after_deepening() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air = CompactMembershipAir::new(trace.fixed_depth(), AirPublicInputs::from_trace(&trace));
    let mut rows = trace.rows().to_vec();
    let terminal = trace.freshness_output();
    for row in rows.iter_mut() {
        row.freshness_state = terminal;
    }
    rows[1].freshness_bind_absorb_s1 = rows[1].freshness_bind_absorb_s1.add_mod(fe(1));
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert_eq!(
        air.validate_transition_constraints(&tampered).unwrap_err(),
        AirValidationError::FreshnessBindAbsorbS1Mismatch { row: 1 }
    );
}

#[test]
fn test_docs_explicitly_describe_the_new_freshness_state_and_substep() {
    let spec = fs::read_to_string("docs/D-06-air-trace-spec.md").unwrap();
    let baseline = fs::read_to_string("docs/crypto/air_trace_baseline.toml").unwrap();

    assert!(spec.contains("freshness_bind_absorb_s1"));
    assert!(spec.contains("freshness_bind_mid_state"));
    assert!(spec.contains("freshness_bind_absorb_s1 = merkle_root + FRESHNESS_BIND_INPUT_COUNT"));
    assert!(baseline.contains("freshness_bind_absorb_s1"));
    assert!(baseline.contains("freshness_bind_mid_state"));
}

#[test]
fn test_compact_statement_scope_remains_unchanged() {
    assert_eq!(
        CompactMembershipAir::statement_relations(),
        ["membership", "nullifier", "freshness"]
    );
}
