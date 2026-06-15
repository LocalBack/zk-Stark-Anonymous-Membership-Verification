use winterfell::Air;
use zk_membership_stark::air::{AirPublicInputs, AirValidationError, CompactMembershipAir};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::poseidon_baseline::leaf_hash;
use zk_membership_stark::merkle::{compute_merkle_root, MerklePathElement, PathDirection};
use zk_membership_stark::trace::{PublicInputs, TraceBuilder, WitnessInputs};

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

fn sample_trace(depth: usize) -> zk_membership_stark::trace::TraceTable {
    let witness = WitnessInputs {
        membership_secret: vec![fe(2), fe(3)],
        leaf_preimage: vec![fe(5), fe(8)],
        merkle_authentication_path: (0..depth)
            .map(|idx| MerklePathElement {
                sibling: fe(900 + idx as u64),
            })
            .collect(),
        path_direction_bits: (0..depth)
            .map(|idx| {
                if idx % 2 == 0 {
                    PathDirection::Right
                } else {
                    PathDirection::Left
                }
            })
            .collect(),
        nullifier_secret_material: vec![fe(13)],
        freshness_binding_material: vec![fe(21)],
    };
    let leaf = leaf_hash(&witness.leaf_preimage);
    let siblings = witness
        .merkle_authentication_path
        .iter()
        .map(|element| element.sibling)
        .collect::<Vec<_>>();
    let public_inputs = PublicInputs {
        merkle_root: compute_merkle_root(leaf, &siblings, &witness.path_direction_bits).unwrap(),
        epoch_id: fe(34),
        action_tag: fe(55),
        challenge_nonce: fe(89),
        statement_version: fe(1),
    };

    TraceBuilder::new(depth)
        .build(public_inputs, witness)
        .unwrap()
}

#[test]
fn test_boundary_assertions_bind_merkle_root_nullifier_and_freshness() {
    let trace = sample_trace(4);
    let air = CompactMembershipAir::new(4, AirPublicInputs::from_trace(&trace));

    air.validate_boundary_constraints(&trace).unwrap();
    let assertions = air.get_assertions();
    assert!(assertions.len() >= 5);
}

#[test]
fn test_boundary_assertions_reject_wrong_terminal_bindings() {
    let trace = sample_trace(4);
    let mut bad_root = AirPublicInputs::from_trace(&trace);
    bad_root.statement.merkle_root = bad_root.statement.merkle_root.add_mod(fe(1));
    assert_eq!(
        CompactMembershipAir::new(4, bad_root)
            .validate_boundary_constraints(&trace)
            .unwrap_err(),
        AirValidationError::TerminalMerkleRootMismatch
    );

    let mut bad_nullifier = AirPublicInputs::from_trace(&trace);
    bad_nullifier.nullifier = bad_nullifier.nullifier.add_mod(fe(1));
    assert_eq!(
        CompactMembershipAir::new(4, bad_nullifier)
            .validate_boundary_constraints(&trace)
            .unwrap_err(),
        AirValidationError::TerminalNullifierMismatch
    );

    let mut bad_freshness = AirPublicInputs::from_trace(&trace);
    bad_freshness.freshness_binding = bad_freshness.freshness_binding.add_mod(fe(1));
    assert_eq!(
        CompactMembershipAir::new(4, bad_freshness)
            .validate_boundary_constraints(&trace)
            .unwrap_err(),
        AirValidationError::TerminalFreshnessMismatch
    );
}
