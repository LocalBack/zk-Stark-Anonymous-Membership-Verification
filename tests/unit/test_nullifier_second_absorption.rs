use zk_membership_stark::air::{AirPublicInputs, AirValidationError, CompactMembershipAir};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::poseidon_baseline::nullifier_bind_absorb_s2;
use zk_membership_stark::prover::CompactMembershipFixture;
use zk_membership_stark::trace::TraceTable;

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

#[test]
fn test_second_absorption_input_state_is_present_and_used() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let first = &trace.rows()[0];
    let expected = nullifier_bind_absorb_s2(
        first.nullifier_bind_mid_h1,
        trace.public_inputs().action_tag,
    );

    assert_eq!(first.nullifier_bind_absorb_s2, expected);
    assert_eq!(
        AirPublicInputs::from_trace(&trace).nullifier_bind_absorb_s2,
        expected
    );
}

#[test]
fn test_action_tag_change_without_consistent_internal_update_is_rejected() {
    let fixture = CompactMembershipFixture::canonical();
    let trace = fixture.build_trace().unwrap();
    let mut public_inputs = AirPublicInputs::from_trace(&trace);
    public_inputs.statement.action_tag = public_inputs.statement.action_tag.add_mod(fe(1));
    let air = CompactMembershipAir::new(trace.fixed_depth(), public_inputs);

    assert_eq!(
        air.validate_transition_constraints(&trace).unwrap_err(),
        AirValidationError::NullifierBindAbsorbS2Mismatch { row: 0 }
    );
}

#[test]
fn test_terminal_nullifier_match_alone_is_not_sufficient_after_second_stage_deepening() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air = CompactMembershipAir::new(trace.fixed_depth(), AirPublicInputs::from_trace(&trace));
    let mut rows = trace.rows().to_vec();
    let terminal_nullifier = trace.nullifier_output();
    for row in rows.iter_mut() {
        row.nullifier_state = terminal_nullifier;
    }
    rows[1].nullifier_bind_absorb_s2 = rows[1].nullifier_bind_absorb_s2.add_mod(fe(1));
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert_eq!(
        air.validate_transition_constraints(&tampered).unwrap_err(),
        AirValidationError::NullifierBindAbsorbS2Mismatch { row: 1 }
    );
}
