use zk_membership_stark::air::{AirPublicInputs, AirValidationError, CompactMembershipAir};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::poseidon_baseline::{
    nullifier_relation_guard, relation_guard_with_domain, DOMAIN_FRESHNESS,
};
use zk_membership_stark::prover::CompactMembershipFixture;
use zk_membership_stark::trace::TraceTable;

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

fn canonical_trace() -> TraceTable {
    CompactMembershipFixture::canonical().build_trace().unwrap()
}

#[test]
fn test_nullifier_relation_is_enforced_beyond_terminal_binding() {
    let trace = canonical_trace();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    let air = CompactMembershipAir::new(trace.fixed_depth(), air_inputs.clone());
    let nullifier_row = &trace.rows()[trace.fixed_depth() + 1];

    assert_eq!(
        nullifier_row.nullifier_relation_guard,
        nullifier_relation_guard(
            air_inputs.nullifier,
            air_inputs.statement.epoch_id,
            air_inputs.statement.action_tag
        )
    );
    air.validate(&trace).unwrap();
}

#[test]
fn test_wrong_internal_nullifier_progression_is_rejected() {
    let trace = canonical_trace();
    let mut rows = trace.rows().to_vec();
    let row = trace.fixed_depth() + 1;
    rows[row].nullifier_relation_guard = rows[row].nullifier_relation_guard.add_mod(fe(1));
    let invalid = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);
    let air = CompactMembershipAir::new(trace.fixed_depth(), AirPublicInputs::from_trace(&trace));

    assert_eq!(
        air.validate_transition_constraints(&invalid).unwrap_err(),
        AirValidationError::NullifierRelationGuardMismatch { row }
    );
}

#[test]
fn test_context_change_affects_nullifier_relation_as_expected() {
    let trace = canonical_trace();
    let inputs = AirPublicInputs::from_trace(&trace);
    let base = nullifier_relation_guard(
        inputs.nullifier,
        inputs.statement.epoch_id,
        inputs.statement.action_tag,
    );
    let changed_epoch = nullifier_relation_guard(
        inputs.nullifier,
        inputs.statement.epoch_id.add_mod(fe(1)),
        inputs.statement.action_tag,
    );
    let changed_action = nullifier_relation_guard(
        inputs.nullifier,
        inputs.statement.epoch_id,
        inputs.statement.action_tag.add_mod(fe(1)),
    );

    assert_ne!(base, changed_epoch);
    assert_ne!(base, changed_action);
}

#[test]
fn test_domain_separation_misuse_is_detectable_or_rejected() {
    let trace = canonical_trace();
    let mut rows = trace.rows().to_vec();
    let row = trace.fixed_depth() + 1;
    rows[row].nullifier_relation_guard = relation_guard_with_domain(
        DOMAIN_FRESHNESS,
        &[
            rows.last().unwrap().nullifier_state,
            trace.public_inputs().epoch_id,
            trace.public_inputs().action_tag,
        ],
    );
    let invalid = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);
    let air = CompactMembershipAir::new(trace.fixed_depth(), AirPublicInputs::from_trace(&trace));

    assert_eq!(
        air.validate_transition_constraints(&invalid).unwrap_err(),
        AirValidationError::NullifierRelationGuardMismatch { row }
    );
}
