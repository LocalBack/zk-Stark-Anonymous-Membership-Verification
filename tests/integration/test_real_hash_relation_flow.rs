use std::fs;

use zk_membership_stark::air::{AirPublicInputs, AirValidationError, CompactMembershipAir};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::poseidon_baseline::{
    freshness_hash, leaf_hash, nullifier_hash, POSEIDON_BASELINE_IS_PLACEHOLDER_ONLY,
};
use zk_membership_stark::merkle::{compute_merkle_root, MerklePathElement, PathDirection};
use zk_membership_stark::trace::{PublicInputs, TraceBuilder, WitnessInputs};

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

fn sample_witness(depth: usize) -> WitnessInputs {
    WitnessInputs {
        membership_secret: vec![fe(5), fe(8)],
        leaf_preimage: vec![fe(13), fe(21), fe(34)],
        merkle_authentication_path: (0..depth)
            .map(|idx| MerklePathElement {
                sibling: fe(1_000 + idx as u64),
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
        nullifier_secret_material: vec![fe(55)],
        freshness_binding_material: vec![fe(89)],
    }
}

fn sample_inputs(depth: usize) -> (PublicInputs, WitnessInputs) {
    let witness = sample_witness(depth);
    let leaf = leaf_hash(&witness.leaf_preimage);
    let siblings: Vec<GoldilocksElement> = witness
        .merkle_authentication_path
        .iter()
        .map(|element| element.sibling)
        .collect();
    let root = compute_merkle_root(leaf, &siblings, &witness.path_direction_bits).unwrap();

    let public_inputs = PublicInputs {
        merkle_root: root,
        epoch_id: fe(2026),
        action_tag: fe(17),
        challenge_nonce: fe(44_001),
        statement_version: fe(1),
    };

    (public_inputs, witness)
}

#[test]
fn test_sample_witness_to_real_hash_trace_flow_succeeds() {
    let depth = 4;
    let (public_inputs, witness) = sample_inputs(depth);
    let trace = TraceBuilder::new(depth)
        .build(public_inputs.clone(), witness.clone())
        .unwrap();
    let air = CompactMembershipAir::new(depth, AirPublicInputs::from_trace(&trace));

    air.validate(&trace).unwrap();
    assert_eq!(
        trace.rows().last().unwrap().merkle_state,
        public_inputs.merkle_root
    );
}

#[test]
fn test_terminal_public_bindings_match_real_hash_relations() {
    let depth = 4;
    let (public_inputs, witness) = sample_inputs(depth);
    let trace = TraceBuilder::new(depth)
        .build(public_inputs.clone(), witness.clone())
        .unwrap();

    let expected_nullifier = nullifier_hash(
        &witness.membership_secret,
        &witness.nullifier_secret_material,
        public_inputs.epoch_id,
        public_inputs.action_tag,
    );
    let expected_freshness = freshness_hash(
        public_inputs.merkle_root,
        public_inputs.epoch_id,
        public_inputs.action_tag,
        public_inputs.challenge_nonce,
        &witness.freshness_binding_material,
    );

    assert_eq!(trace.nullifier_output(), expected_nullifier);
    assert_eq!(trace.freshness_output(), expected_freshness);
}

#[test]
fn test_wrong_terminal_merkle_root_is_rejected() {
    let depth = 4;
    let (public_inputs, witness) = sample_inputs(depth);
    let trace = TraceBuilder::new(depth)
        .build(public_inputs, witness)
        .unwrap();
    let mut air_inputs = AirPublicInputs::from_trace(&trace);
    air_inputs.statement.merkle_root = air_inputs.statement.merkle_root.add_mod(fe(1));
    let air = CompactMembershipAir::new(depth, air_inputs);

    assert_eq!(
        air.validate_boundary_constraints(&trace).unwrap_err(),
        AirValidationError::TerminalMerkleRootMismatch
    );
}

#[test]
fn test_wrong_terminal_nullifier_is_rejected() {
    let depth = 4;
    let (public_inputs, witness) = sample_inputs(depth);
    let trace = TraceBuilder::new(depth)
        .build(public_inputs, witness)
        .unwrap();
    let mut air_inputs = AirPublicInputs::from_trace(&trace);
    air_inputs.nullifier = air_inputs.nullifier.add_mod(fe(1));
    let air = CompactMembershipAir::new(depth, air_inputs);

    assert_eq!(
        air.validate_boundary_constraints(&trace).unwrap_err(),
        AirValidationError::TerminalNullifierMismatch
    );
}

#[test]
fn test_wrong_terminal_freshness_binding_is_rejected() {
    let depth = 4;
    let (public_inputs, witness) = sample_inputs(depth);
    let trace = TraceBuilder::new(depth)
        .build(public_inputs, witness)
        .unwrap();
    let mut air_inputs = AirPublicInputs::from_trace(&trace);
    air_inputs.freshness_binding = air_inputs.freshness_binding.add_mod(fe(1));
    let air = CompactMembershipAir::new(depth, air_inputs);

    assert_eq!(
        air.validate_boundary_constraints(&trace).unwrap_err(),
        AirValidationError::TerminalFreshnessMismatch
    );
}

#[test]
fn test_poseidon_strategy_is_consistent_across_docs_and_code() {
    let strategy = fs::read_to_string("docs/crypto/poseidon_strategy.toml").unwrap();

    for marker in [
        "POSEIDON_LEAF",
        "POSEIDON_NODE",
        "POSEIDON_NULLIFIER",
        "POSEIDON_FRESHNESS",
    ] {
        assert!(strategy.contains(marker));
    }
    assert!(!POSEIDON_BASELINE_IS_PLACEHOLDER_ONLY);
}
