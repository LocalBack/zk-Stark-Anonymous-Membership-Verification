use zk_membership_stark::air::{AirPublicInputs, AirValidationError, CompactMembershipAir};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::poseidon_baseline::{
    nullifier_bind_absorb_s1 as compute_absorb_s1, nullifier_bind_absorb_s2 as compute_absorb_s2,
    nullifier_bind_intermediate, nullifier_bind_mid_h1 as compute_mid_h1,
    nullifier_bind_mid_h2 as compute_mid_h2,
};
use zk_membership_stark::prover::CompactMembershipFixture;
use zk_membership_stark::trace::TraceTable;

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

fn canonical_trace() -> TraceTable {
    CompactMembershipFixture::canonical().build_trace().unwrap()
}

fn canonical_air(trace: &TraceTable) -> CompactMembershipAir {
    CompactMembershipAir::new(trace.fixed_depth(), AirPublicInputs::from_trace(trace))
}

#[test]
fn test_nullifier_input_commitment_continuity_tamper_rejected() {
    let trace = canonical_trace();
    let air = canonical_air(&trace);
    let mut rows = trace.rows().to_vec();
    rows[2].nullifier_input_commitment = rows[2].nullifier_input_commitment.add_mod(fe(1));
    let invalid = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert_eq!(
        air.validate_transition_constraints(&invalid).unwrap_err(),
        AirValidationError::NullifierInputCommitmentMismatch { row: 2 }
    );
}

#[test]
fn test_freshness_input_commitment_continuity_tamper_rejected() {
    let trace = canonical_trace();
    let air = canonical_air(&trace);
    let mut rows = trace.rows().to_vec();
    rows[3].freshness_input_commitment = rows[3].freshness_input_commitment.add_mod(fe(1));
    let invalid = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert_eq!(
        air.validate_transition_constraints(&invalid).unwrap_err(),
        AirValidationError::FreshnessInputCommitmentMismatch { row: 3 }
    );
}

#[test]
fn test_nullifier_input_binding_tamper_rejected() {
    let trace = canonical_trace();
    let air = canonical_air(&trace);
    let mut rows = trace.rows().to_vec();
    let nullifier_row = trace.fixed_depth() + 1;
    rows[nullifier_row].nullifier_state = rows[nullifier_row].nullifier_state.add_mod(fe(1));
    let invalid = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert_eq!(
        air.validate_transition_constraints(&invalid).unwrap_err(),
        AirValidationError::NullifierInputBindingMismatch { row: nullifier_row }
    );
}

#[test]
fn test_freshness_input_binding_tamper_rejected() {
    let trace = canonical_trace();
    let air = canonical_air(&trace);
    let mut rows = trace.rows().to_vec();
    let freshness_row = trace.fixed_depth() + 2;
    rows[freshness_row].freshness_state = rows[freshness_row].freshness_state.add_mod(fe(1));
    let invalid = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert_eq!(
        air.validate_transition_constraints(&invalid).unwrap_err(),
        AirValidationError::FreshnessInputBindingMismatch { row: freshness_row }
    );
}

#[test]
fn test_nullifier_commitment_replaced_with_altered_value_breaks_binding() {
    let trace = canonical_trace();
    let air = canonical_air(&trace);
    let mut rows = trace.rows().to_vec();
    let altered_commitment = fe(9_999_999);
    let altered_mid =
        nullifier_bind_intermediate(altered_commitment, trace.public_inputs().epoch_id);
    let altered_absorb = compute_absorb_s1(altered_commitment);
    let altered_mid_h1 = compute_mid_h1(altered_commitment, trace.public_inputs().epoch_id);
    let altered_mid_h2 = compute_mid_h2(altered_commitment, trace.public_inputs().epoch_id);
    let altered_absorb_s2 = compute_absorb_s2(altered_mid_h1, trace.public_inputs().action_tag);
    for row in rows.iter_mut() {
        row.nullifier_input_commitment = altered_commitment;
        // Also update derived columns so those checks pass and only binding check fires
        row.nullifier_bind_mid_state = altered_mid;
        row.nullifier_bind_absorb_s1 = altered_absorb;
        row.nullifier_bind_mid_h1 = altered_mid_h1;
        row.nullifier_bind_mid_h2 = altered_mid_h2;
        row.nullifier_bind_absorb_s2 = altered_absorb_s2;
    }
    let invalid = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert_eq!(
        air.validate_transition_constraints(&invalid).unwrap_err(),
        AirValidationError::NullifierInputBindingMismatch {
            row: trace.fixed_depth() + 1
        }
    );
}

#[test]
fn test_freshness_commitment_replaced_with_altered_value_breaks_binding() {
    let trace = canonical_trace();
    let air = canonical_air(&trace);
    let mut rows = trace.rows().to_vec();
    let altered_commitment = fe(8_888_888);
    for row in rows.iter_mut() {
        row.freshness_input_commitment = altered_commitment;
    }
    let invalid = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert_eq!(
        air.validate_transition_constraints(&invalid).unwrap_err(),
        AirValidationError::FreshnessInputBindingMismatch {
            row: trace.fixed_depth() + 2
        }
    );
}

#[test]
fn test_leaf_state_internal_tamper_rejected() {
    let trace = canonical_trace();
    let air = canonical_air(&trace);
    let mut rows = trace.rows().to_vec();
    rows[2].leaf_state = rows[2].leaf_state.add_mod(fe(1));
    let invalid = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert_eq!(
        air.validate_transition_constraints(&invalid).unwrap_err(),
        AirValidationError::LeafStateContinuityMismatch { row: 2 }
    );
}

#[test]
fn test_path_direction_bit_tamper_rejected() {
    let trace = canonical_trace();
    let air = canonical_air(&trace);
    let mut rows = trace.rows().to_vec();
    let original_bit = rows[1].path_direction_bit.as_u64();
    rows[1].path_direction_bit = fe(1 - original_bit);
    let invalid = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert!(air.validate_transition_constraints(&invalid).is_err());
}

#[test]
fn test_valid_canonical_trace_passes_all_internal_checks() {
    let trace = canonical_trace();
    let air = canonical_air(&trace);

    air.validate_transition_constraints(&trace).unwrap();
    air.validate_boundary_constraints(&trace).unwrap();
}
