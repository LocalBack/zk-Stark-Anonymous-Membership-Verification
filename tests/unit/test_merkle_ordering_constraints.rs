use zk_membership_stark::air::{AirPublicInputs, CompactMembershipAir};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::poseidon_baseline::leaf_hash;
use zk_membership_stark::merkle::{compute_merkle_root, MerklePathElement, PathDirection};
use zk_membership_stark::trace::{PublicInputs, TraceBuilder, TraceTable, WitnessInputs};

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

fn sample_trace() -> TraceTable {
    let depth = 4;
    let witness = WitnessInputs {
        membership_secret: vec![fe(7), fe(11)],
        leaf_preimage: vec![fe(17), fe(19)],
        merkle_authentication_path: (0..depth)
            .map(|idx| MerklePathElement {
                sibling: fe(1_100 + idx as u64),
            })
            .collect(),
        path_direction_bits: vec![
            PathDirection::Left,
            PathDirection::Right,
            PathDirection::Left,
            PathDirection::Right,
        ],
        nullifier_secret_material: vec![fe(23)],
        freshness_binding_material: vec![fe(29)],
    };
    let leaf = leaf_hash(&witness.leaf_preimage);
    let siblings = witness
        .merkle_authentication_path
        .iter()
        .map(|element| element.sibling)
        .collect::<Vec<_>>();
    let public_inputs = PublicInputs {
        merkle_root: compute_merkle_root(leaf, &siblings, &witness.path_direction_bits).unwrap(),
        epoch_id: fe(31),
        action_tag: fe(37),
        challenge_nonce: fe(41),
        statement_version: fe(1),
    };

    TraceBuilder::new(depth)
        .build(public_inputs, witness)
        .unwrap()
}

fn air(trace: &TraceTable) -> CompactMembershipAir {
    CompactMembershipAir::new(trace.fixed_depth(), AirPublicInputs::from_trace(trace))
}

#[test]
fn test_swapped_child_order_is_rejected() {
    let trace = sample_trace();
    let mut rows = trace.rows().to_vec();
    let left = rows[1].merkle_left;
    rows[1].merkle_left = rows[1].merkle_right;
    rows[1].merkle_right = left;
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert!(air(&trace)
        .validate_transition_constraints(&tampered)
        .is_err());
}

#[test]
fn test_path_direction_mismatch_is_rejected_under_strengthened_parent_logic() {
    let trace = sample_trace();
    let mut rows = trace.rows().to_vec();
    rows[1].path_direction_bit = fe(1);
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert!(air(&trace)
        .validate_transition_constraints(&tampered)
        .is_err());
}

#[test]
fn test_parent_absorb_state_tracks_swapped_ordering() {
    let trace = sample_trace();
    let mut rows = trace.rows().to_vec();
    rows[2].merkle_parent_absorb_left = rows[2].merkle_parent_absorb_right;
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert!(air(&trace)
        .validate_transition_constraints(&tampered)
        .is_err());
}
