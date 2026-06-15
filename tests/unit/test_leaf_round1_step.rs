use winterfell::math::ToElements;
use zk_membership_stark::air::{
    AirPublicInputs, AirValidationError, CompactMembershipAir, TraceColumn,
    COMPACT_AIR_NUM_TRANSITION_CONSTRAINTS,
};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::poseidon_baseline::{
    leaf_round1_pre_sbox_s0, leaf_round1_pre_sbox_s1, leaf_round1_pre_sbox_s2,
};
use zk_membership_stark::prover::CompactMembershipFixture;
use zk_membership_stark::trace::TraceTable;

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

#[test]
fn test_leaf_round1_state_is_air_visible() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let row = &trace.rows()[0];

    assert!(TraceColumn::ordered_names().contains(&"leaf_round1_pre_sbox_s0"));
    assert!(TraceColumn::ordered_names().contains(&"leaf_round1_pre_sbox_s1"));
    assert!(TraceColumn::ordered_names().contains(&"leaf_round1_pre_sbox_s2"));
    assert_ne!(row.leaf_round1_pre_sbox_s0, GoldilocksElement::ZERO);
    assert_ne!(row.leaf_round1_pre_sbox_s1, GoldilocksElement::ZERO);
    assert_ne!(row.leaf_round1_pre_sbox_s2, GoldilocksElement::ZERO);
}

#[test]
fn test_leaf_round1_has_at_least_one_genuine_polynomial_constraint() {
    assert!(
        COMPACT_AIR_NUM_TRANSITION_CONSTRAINTS >= 39,
        "SPRINT-24 must retain at least three round-1 pre-S-box lane-formation constraints"
    );
}

#[test]
fn test_leaf_round1_pre_sbox_matches_round0_mds_plus_round1_constants() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let row = &trace.rows()[0];

    assert_eq!(
        row.leaf_round1_pre_sbox_s0,
        leaf_round1_pre_sbox_s0(row.leaf_perm_mds_s0)
    );
    assert_eq!(
        row.leaf_round1_pre_sbox_s1,
        leaf_round1_pre_sbox_s1(row.leaf_perm_mds_s1)
    );
    assert_eq!(
        row.leaf_round1_pre_sbox_s2,
        leaf_round1_pre_sbox_s2(row.leaf_perm_mds_s2)
    );
}

#[test]
fn test_forged_leaf_round1_state_is_rejected() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    let air = CompactMembershipAir::new(trace.fixed_depth(), air_inputs);

    let mut rows = trace.rows().to_vec();
    rows[2].leaf_round1_pre_sbox_s1 = rows[2].leaf_round1_pre_sbox_s1.add_mod(fe(1));
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert_eq!(
        air.validate_transition_constraints(&tampered).unwrap_err(),
        AirValidationError::LeafRound1PreSboxS1Mismatch { row: 2 }
    );
}

#[test]
fn test_leaf_output_match_alone_is_not_sufficient_if_round1_state_is_wrong() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    let air = CompactMembershipAir::new(trace.fixed_depth(), air_inputs);

    let mut rows = trace.rows().to_vec();
    let original_leaf = rows[0].leaf_state;
    rows[0].leaf_round1_pre_sbox_s2 = rows[0].leaf_round1_pre_sbox_s2.add_mod(fe(42));
    assert_eq!(rows[0].leaf_state, original_leaf);

    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);
    assert_eq!(
        air.validate_transition_constraints(&tampered).unwrap_err(),
        AirValidationError::LeafRound1PreSboxS2Mismatch { row: 0 }
    );
}

#[test]
fn test_malformed_round1_state_formation_is_rejected() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    let air = CompactMembershipAir::new(trace.fixed_depth(), air_inputs);

    let mut rows = trace.rows().to_vec();
    rows[1].leaf_round1_pre_sbox_s0 = rows[1].leaf_perm_mds_s0;
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert_eq!(
        air.validate_transition_constraints(&tampered).unwrap_err(),
        AirValidationError::LeafRound1PreSboxS0Mismatch { row: 1 }
    );
}

#[test]
fn test_round1_pre_sbox_polynomial_constraints_zero_for_valid_trace() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    let air = CompactMembershipAir::new(trace.fixed_depth(), air_inputs);
    let rows = trace.rows();

    for idx in 0..rows.len() - 1 {
        let residuals = air.evaluate_transition_pair(&rows[idx], &rows[idx + 1]);
        assert_eq!(
            residuals[36],
            GoldilocksElement::ZERO,
            "round1 lane 0 at row {idx}"
        );
        assert_eq!(
            residuals[37],
            GoldilocksElement::ZERO,
            "round1 lane 1 at row {idx}"
        );
        assert_eq!(
            residuals[38],
            GoldilocksElement::ZERO,
            "round1 lane 2 at row {idx}"
        );
    }
}

#[test]
fn test_public_inputs_serializes_twenty_four_elements_after_round1_expansion() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    assert_eq!(air_inputs.to_elements().len(), 24);
}
