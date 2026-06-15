use zk_membership_stark::air::{AirPublicInputs, AirValidationError, CompactMembershipAir};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::poseidon_baseline::leaf_hash;
use zk_membership_stark::merkle::{compute_merkle_root, MerklePathElement, PathDirection};
use zk_membership_stark::trace::{PublicInputs, Stage, TraceBuilder, TraceTable, WitnessInputs};

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

fn sample_trace(depth: usize) -> TraceTable {
    let witness = WitnessInputs {
        membership_secret: vec![fe(3), fe(5)],
        leaf_preimage: vec![fe(8), fe(13)],
        merkle_authentication_path: (0..depth)
            .map(|idx| MerklePathElement {
                sibling: fe(1_100 + idx as u64),
            })
            .collect(),
        path_direction_bits: (0..depth)
            .map(|idx| {
                if idx % 2 == 0 {
                    PathDirection::Left
                } else {
                    PathDirection::Right
                }
            })
            .collect(),
        nullifier_secret_material: vec![fe(21)],
        freshness_binding_material: vec![fe(34)],
    };
    let leaf = leaf_hash(&witness.leaf_preimage);
    let siblings = witness
        .merkle_authentication_path
        .iter()
        .map(|element| element.sibling)
        .collect::<Vec<_>>();
    let public_inputs = PublicInputs {
        merkle_root: compute_merkle_root(leaf, &siblings, &witness.path_direction_bits).unwrap(),
        epoch_id: fe(55),
        action_tag: fe(89),
        challenge_nonce: fe(144),
        statement_version: fe(1),
    };

    TraceBuilder::new(depth)
        .build(public_inputs, witness)
        .unwrap()
}

#[test]
fn test_transition_constraints_accept_valid_stage_progression() {
    let trace = sample_trace(4);
    let air = CompactMembershipAir::new(4, AirPublicInputs::from_trace(&trace));

    air.validate_transition_constraints(&trace).unwrap();
    for idx in 0..trace.rows().len() - 1 {
        assert!(air
            .evaluate_transition_pair(&trace.rows()[idx], &trace.rows()[idx + 1])
            .iter()
            .all(|value| *value == GoldilocksElement::ZERO));
    }
}

#[test]
fn test_transition_constraints_reject_invalid_stage_progression() {
    let trace = sample_trace(4);
    let mut rows = trace.rows().to_vec();
    rows[2].stage = Stage::Freshness;
    let invalid = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);
    let air = CompactMembershipAir::new(4, AirPublicInputs::from_trace(&trace));

    assert_eq!(
        air.validate_transition_constraints(&invalid).unwrap_err(),
        AirValidationError::InvalidStageProgression { row: 2 }
    );
}

#[test]
fn test_transition_constraints_respect_merkle_direction_structure() {
    let trace = sample_trace(4);
    let mut rows = trace.rows().to_vec();
    rows[1].path_direction_bit = fe(1);
    let invalid = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);
    let air = CompactMembershipAir::new(4, AirPublicInputs::from_trace(&trace));

    assert_eq!(
        air.validate_transition_constraints(&invalid).unwrap_err(),
        AirValidationError::PathDirectionEffectMismatch { row: 1 }
    );
}

#[test]
fn test_transition_constraints_preserve_nullifier_relation_structure() {
    let trace = sample_trace(4);
    let mut rows = trace.rows().to_vec();
    rows[6].nullifier_state = rows[6].nullifier_state.add_mod(fe(1));
    let invalid = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);
    let air = CompactMembershipAir::new(4, AirPublicInputs::from_trace(&trace));

    assert_eq!(
        air.validate_transition_constraints(&invalid).unwrap_err(),
        AirValidationError::NullifierContinuityMismatch { row: 6 }
    );
}

#[test]
fn test_transition_constraints_preserve_freshness_relation_structure() {
    let trace = sample_trace(4);
    let mut rows = trace.rows().to_vec();
    rows[7].freshness_state = rows[7].freshness_state.add_mod(fe(1));
    let invalid = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);
    let air = CompactMembershipAir::new(4, AirPublicInputs::from_trace(&trace));

    assert_eq!(
        air.validate_transition_constraints(&invalid).unwrap_err(),
        AirValidationError::FreshnessContinuityMismatch { row: 7 }
    );
}
