use zk_membership_stark::air::{AirPublicInputs, CompactMembershipAir, TraceColumn};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::poseidon_baseline::{leaf_hash, merkle_parent_absorb_left};
use zk_membership_stark::merkle::{compute_merkle_root, MerklePathElement, PathDirection};
use zk_membership_stark::trace::{PublicInputs, TraceBuilder, TraceTable, WitnessInputs};

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

fn sample_trace() -> TraceTable {
    let depth = 4;
    let witness = WitnessInputs {
        membership_secret: vec![fe(5), fe(8)],
        leaf_preimage: vec![fe(13), fe(21)],
        merkle_authentication_path: (0..depth)
            .map(|idx| MerklePathElement {
                sibling: fe(900 + idx as u64),
            })
            .collect(),
        path_direction_bits: vec![
            PathDirection::Left,
            PathDirection::Right,
            PathDirection::Left,
            PathDirection::Right,
        ],
        nullifier_secret_material: vec![fe(34)],
        freshness_binding_material: vec![fe(55)],
    };
    let leaf = leaf_hash(&witness.leaf_preimage);
    let siblings = witness
        .merkle_authentication_path
        .iter()
        .map(|element| element.sibling)
        .collect::<Vec<_>>();
    let public_inputs = PublicInputs {
        merkle_root: compute_merkle_root(leaf, &siblings, &witness.path_direction_bits).unwrap(),
        epoch_id: fe(2),
        action_tag: fe(3),
        challenge_nonce: fe(4),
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
fn test_parent_hash_path_has_air_visible_state() {
    let names = TraceColumn::ordered_names();
    assert!(names.contains(&"merkle_parent_absorb_left"));
    assert!(names.contains(&"merkle_parent_absorb_right"));

    let trace = sample_trace();
    let row = &trace.rows()[1];
    assert_eq!(
        row.merkle_parent_absorb_left,
        merkle_parent_absorb_left(row.merkle_left)
    );
    assert_eq!(row.merkle_parent_absorb_right, row.merkle_right);
}

#[test]
fn test_parent_hash_path_is_no_longer_only_native_checked() {
    let trace = sample_trace();
    let evaluations = air(&trace).evaluate_transition_pair(&trace.rows()[0], &trace.rows()[1]);

    assert!(
        evaluations
            .iter()
            .any(|value| *value == GoldilocksElement::ZERO),
        "transition evaluation should include polynomial parent absorb constraints"
    );
    assert!(TraceColumn::ordered_names().contains(&"merkle_parent_absorb_left"));
}

#[test]
fn test_forged_parent_state_is_rejected() {
    let trace = sample_trace();
    let mut rows = trace.rows().to_vec();
    rows[1].merkle_parent_absorb_left = rows[1].merkle_parent_absorb_left.add_mod(fe(1));
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert!(air(&trace)
        .validate_transition_constraints(&tampered)
        .is_err());
}

#[test]
fn test_terminal_root_match_alone_is_not_sufficient_if_parent_internal_state_is_wrong() {
    let trace = sample_trace();
    let mut rows = trace.rows().to_vec();
    rows[2].merkle_parent_absorb_right = rows[2].merkle_parent_absorb_right.add_mod(fe(1));
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert_eq!(
        tampered.rows().last().unwrap().merkle_state,
        trace.public_inputs().merkle_root
    );
    assert!(air(&trace).validate_boundary_constraints(&tampered).is_ok());
    assert!(air(&trace)
        .validate_transition_constraints(&tampered)
        .is_err());
}

#[test]
fn test_compact_statement_scope_remains_unchanged() {
    assert_eq!(
        CompactMembershipAir::statement_relations(),
        ["membership", "nullifier", "freshness"]
    );
}
