use zk_membership_stark::air::{
    AirPublicInputs, AirValidationError, CompactMembershipAir, TraceColumn,
};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::poseidon_baseline::{
    nullifier_bind_intermediate_full, nullifier_bind_mid_h1, nullifier_bind_mid_h2,
};
use zk_membership_stark::prover::CompactMembershipFixture;
use zk_membership_stark::trace::TraceTable;

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

#[test]
fn test_nullifier_first_permutation_remaining_lanes_are_present_and_used() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let first = &trace.rows()[0];
    let (expected_h0, expected_h1, expected_h2) = nullifier_bind_intermediate_full(
        first.nullifier_input_commitment,
        trace.public_inputs().epoch_id,
    );

    assert_eq!(first.nullifier_bind_mid_state, expected_h0);
    assert_eq!(first.nullifier_bind_mid_h1, expected_h1);
    assert_eq!(first.nullifier_bind_mid_h2, expected_h2);
    assert_eq!(
        nullifier_bind_mid_h1(
            first.nullifier_input_commitment,
            trace.public_inputs().epoch_id
        ),
        expected_h1
    );
    assert_eq!(
        nullifier_bind_mid_h2(
            first.nullifier_input_commitment,
            trace.public_inputs().epoch_id
        ),
        expected_h2
    );
}

#[test]
fn test_nullifier_first_permutation_remaining_lanes_are_air_visible() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let aligned = CompactMembershipAir::map_trace_columns(&trace).unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);

    assert!(TraceColumn::ordered_names().contains(&"nullifier_bind_mid_h1"));
    assert!(TraceColumn::ordered_names().contains(&"nullifier_bind_mid_h2"));
    assert_eq!(
        aligned
            .column(TraceColumn::NullifierBindMidH2)
            .unwrap()
            .first()
            .copied()
            .unwrap(),
        air_inputs.nullifier_bind_mid_h2
    );
}

#[test]
fn test_tampering_with_mid_lane_state_is_rejected() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air = CompactMembershipAir::new(trace.fixed_depth(), AirPublicInputs::from_trace(&trace));
    let mut rows = trace.rows().to_vec();
    rows[2].nullifier_bind_mid_h2 = rows[2].nullifier_bind_mid_h2.add_mod(fe(1));
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert_eq!(
        air.validate_transition_constraints(&tampered).unwrap_err(),
        AirValidationError::NullifierBindMidH2Mismatch { row: 2 }
    );
}
