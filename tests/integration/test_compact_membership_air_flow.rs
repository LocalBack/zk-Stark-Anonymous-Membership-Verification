use std::fs;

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
        membership_secret: vec![fe(7), fe(11)],
        leaf_preimage: vec![fe(13), fe(17)],
        merkle_authentication_path: (0..depth)
            .map(|idx| MerklePathElement {
                sibling: fe(1_500 + idx as u64),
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
        nullifier_secret_material: vec![fe(19)],
        freshness_binding_material: vec![fe(23)],
    };
    let leaf = leaf_hash(&witness.leaf_preimage);
    let siblings = witness
        .merkle_authentication_path
        .iter()
        .map(|element| element.sibling)
        .collect::<Vec<_>>();
    let public_inputs = PublicInputs {
        merkle_root: compute_merkle_root(leaf, &siblings, &witness.path_direction_bits).unwrap(),
        epoch_id: fe(29),
        action_tag: fe(31),
        challenge_nonce: fe(37),
        statement_version: fe(1),
    };

    TraceBuilder::new(depth)
        .build(public_inputs, witness)
        .unwrap()
}

#[test]
fn test_invalid_terminal_bindings_fail_air_checks() {
    let trace = sample_trace(4);
    let mut air_inputs = AirPublicInputs::from_trace(&trace);
    air_inputs.nullifier = air_inputs.nullifier.add_mod(fe(1));
    let air = CompactMembershipAir::new(4, air_inputs);

    assert_eq!(
        air.validate(&trace).unwrap_err(),
        AirValidationError::TerminalNullifierMismatch
    );
}

#[test]
fn test_docs_and_air_public_input_semantics_remain_consistent() {
    let d06 = fs::read_to_string("docs/D-06-air-trace-spec.md").unwrap();
    let trace = sample_trace(4);
    let air_inputs = AirPublicInputs::from_trace(&trace);

    for marker in [
        "merkle_root",
        "epoch_id",
        "action_tag",
        "challenge_nonce",
        "statement_version",
        "nullifier",
        "freshness",
    ] {
        assert!(d06.contains(marker), "D-06 missing {marker}");
    }
    assert_eq!(
        air_inputs.statement.merkle_root,
        trace.public_inputs().merkle_root
    );
    assert_eq!(air_inputs.nullifier, trace.nullifier_output());
    assert_eq!(air_inputs.freshness_binding, trace.freshness_output());
}
