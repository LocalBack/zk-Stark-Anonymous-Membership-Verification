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
fn test_parent_round1_pre_sbox_polynomial_constraints_zero_for_valid_trace() {
    let trace = sample_trace();
    let air = air(&trace);
    let rows = trace.rows();

    for idx in 0..rows.len() - 1 {
        let residuals = air.evaluate_transition_pair(&rows[idx], &rows[idx + 1]);
        assert_eq!(
            residuals[46],
            GoldilocksElement::ZERO,
            "parent round-1 pre-S-box s0 constraint failed at transition {idx}"
        );
        assert_eq!(
            residuals[47],
            GoldilocksElement::ZERO,
            "parent round-1 pre-S-box s1 constraint failed at transition {idx}"
        );
        assert_eq!(
            residuals[48],
            GoldilocksElement::ZERO,
            "parent round-1 pre-S-box s2 constraint failed at transition {idx}"
        );
    }
}

#[test]
fn test_parent_round0_mds_to_round1_transition_tamper_is_rejected() {
    let trace = sample_trace();
    let air = air(&trace);
    let mut rows = trace.rows().to_vec();
    rows[1].merkle_parent_round1_pre_sbox_s1 =
        rows[1].merkle_parent_round1_pre_sbox_s1.add_mod(fe(1));

    let residuals = air.evaluate_transition_pair(&rows[0], &rows[1]);
    assert_ne!(
        residuals[47],
        GoldilocksElement::ZERO,
        "parent round-1 formation must be polynomially checked"
    );
}

#[test]
fn test_swapped_children_plus_inconsistent_parent_round1_state_is_rejected() {
    let trace = sample_trace();
    let mut rows = trace.rows().to_vec();
    let left = rows[1].merkle_left;
    rows[1].merkle_left = rows[1].merkle_right;
    rows[1].merkle_right = left;
    rows[1].merkle_parent_round1_pre_sbox_s1 =
        rows[1].merkle_parent_round1_pre_sbox_s1.add_mod(fe(1));
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert!(air(&trace)
        .validate_transition_constraints(&tampered)
        .is_err());
}

#[test]
fn test_parent_round1_state_is_zero_outside_membership_rows() {
    let trace = sample_trace();
    for (idx, row) in trace.rows().iter().enumerate() {
        if idx == 0 || idx > trace.fixed_depth() {
            assert_eq!(
                row.merkle_parent_round1_pre_sbox_s0,
                GoldilocksElement::ZERO,
                "parent round-1 s0 should be inactive at row {idx}"
            );
            assert_eq!(
                row.merkle_parent_round1_pre_sbox_s1,
                GoldilocksElement::ZERO,
                "parent round-1 s1 should be inactive at row {idx}"
            );
            assert_eq!(
                row.merkle_parent_round1_pre_sbox_s2,
                GoldilocksElement::ZERO,
                "parent round-1 s2 should be inactive at row {idx}"
            );
        }
    }
}
