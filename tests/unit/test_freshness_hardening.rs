use zk_membership_stark::air::{AirPublicInputs, AirValidationError, CompactMembershipAir};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::poseidon_baseline::freshness_relation_guard;
use zk_membership_stark::prover::CompactMembershipFixture;
use zk_membership_stark::trace::TraceTable;

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

fn canonical_trace() -> TraceTable {
    CompactMembershipFixture::canonical().build_trace().unwrap()
}

#[test]
fn test_freshness_relation_is_enforced_beyond_terminal_binding() {
    let trace = canonical_trace();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    let air = CompactMembershipAir::new(trace.fixed_depth(), air_inputs.clone());
    let freshness_row = &trace.rows()[trace.fixed_depth() + 2];

    assert_eq!(
        freshness_row.freshness_relation_guard,
        freshness_relation_guard(
            air_inputs.freshness_binding,
            air_inputs.statement.merkle_root,
            air_inputs.statement.epoch_id,
            air_inputs.statement.action_tag,
            air_inputs.statement.challenge_nonce,
        )
    );
    air.validate(&trace).unwrap();
}

#[test]
fn test_wrong_internal_freshness_progression_is_rejected() {
    let trace = canonical_trace();
    let mut rows = trace.rows().to_vec();
    let row = trace.fixed_depth() + 2;
    rows[row].freshness_relation_guard = rows[row].freshness_relation_guard.add_mod(fe(1));
    let invalid = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);
    let air = CompactMembershipAir::new(trace.fixed_depth(), AirPublicInputs::from_trace(&trace));

    assert_eq!(
        air.validate_transition_constraints(&invalid).unwrap_err(),
        AirValidationError::FreshnessRelationGuardMismatch { row }
    );
}

#[test]
fn test_context_change_affects_freshness_relation_as_expected() {
    let trace = canonical_trace();
    let inputs = AirPublicInputs::from_trace(&trace);
    let base = freshness_relation_guard(
        inputs.freshness_binding,
        inputs.statement.merkle_root,
        inputs.statement.epoch_id,
        inputs.statement.action_tag,
        inputs.statement.challenge_nonce,
    );

    assert_ne!(
        base,
        freshness_relation_guard(
            inputs.freshness_binding,
            inputs.statement.merkle_root.add_mod(fe(1)),
            inputs.statement.epoch_id,
            inputs.statement.action_tag,
            inputs.statement.challenge_nonce,
        )
    );
    assert_ne!(
        base,
        freshness_relation_guard(
            inputs.freshness_binding,
            inputs.statement.merkle_root,
            inputs.statement.epoch_id,
            inputs.statement.action_tag,
            inputs.statement.challenge_nonce.add_mod(fe(1)),
        )
    );
}
