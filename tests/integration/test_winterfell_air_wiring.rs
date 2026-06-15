use std::fs;

use toml::Value;
use zk_membership_stark::air::{AirPublicInputs, CompactMembershipAir, TraceColumn};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::poseidon_baseline::leaf_hash;
use zk_membership_stark::merkle::{compute_merkle_root, MerklePathElement, PathDirection};
use zk_membership_stark::trace::{PublicInputs, TraceBuilder, WitnessInputs};

fn read_toml(path: &str) -> Value {
    fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("failed to read {path}: {err}"))
        .parse::<Value>()
        .unwrap_or_else(|err| panic!("failed to parse {path}: {err}"))
}

fn read_doc(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_else(|err| panic!("failed to read {path}: {err}"))
}

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

fn sample_inputs(depth: usize) -> (PublicInputs, WitnessInputs) {
    let witness = WitnessInputs {
        membership_secret: vec![fe(5), fe(8)],
        leaf_preimage: vec![fe(13), fe(21)],
        merkle_authentication_path: (0..depth)
            .map(|idx| MerklePathElement {
                sibling: fe(700 + idx as u64),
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
        nullifier_secret_material: vec![fe(34)],
        freshness_binding_material: vec![fe(55)],
    };
    let leaf = leaf_hash(&witness.leaf_preimage);
    let siblings: Vec<GoldilocksElement> = witness
        .merkle_authentication_path
        .iter()
        .map(|element| element.sibling)
        .collect();
    let merkle_root = compute_merkle_root(leaf, &siblings, &witness.path_direction_bits).unwrap();

    let public_inputs = PublicInputs {
        merkle_root,
        epoch_id: fe(22),
        action_tag: fe(33),
        challenge_nonce: fe(44),
        statement_version: fe(1),
    };

    (public_inputs, witness)
}

#[test]
fn test_sample_witness_trace_and_air_flow_succeeds() {
    let builder = TraceBuilder::new(4);
    let (public_inputs, witness) = sample_inputs(4);
    let trace = builder.build(public_inputs, witness).unwrap();
    let air = CompactMembershipAir::new(4, AirPublicInputs::from_trace(&trace));

    let aligned = air.validate(&trace).unwrap();
    assert_eq!(aligned.width(), TraceColumn::COUNT);
    assert_eq!(aligned.length(), trace.rows().len());
}

#[test]
fn test_air_wiring_matches_frozen_design_baseline() {
    let baseline = read_toml("docs/crypto/air_trace_baseline.toml");
    let expected_columns: Vec<&str> = baseline
        .get("trace_columns")
        .and_then(Value::as_array)
        .expect("trace_columns missing")
        .iter()
        .map(|column| column.get("name").and_then(Value::as_str).unwrap())
        .collect();

    assert_eq!(TraceColumn::ordered_names(), expected_columns);
    assert_eq!(
        CompactMembershipAir::statement_relations(),
        ["membership", "nullifier", "freshness"]
    );
}

#[test]
fn test_public_input_semantics_are_consistent_across_docs_and_code() {
    let d05 = read_doc("docs/D-05-crypto-architecture.md").to_lowercase();
    let d06 = read_doc("docs/D-06-air-trace-spec.md").to_lowercase();

    for marker in [
        "merkle_root",
        "epoch_id",
        "action_tag",
        "challenge_nonce",
        "statement_version",
        "nullifier",
        "freshness",
    ] {
        assert!(d05.contains(marker), "D-05 missing {marker}");
        assert!(d06.contains(marker), "D-06 missing {marker}");
    }

    let trace = {
        let builder = TraceBuilder::new(4);
        let (public_inputs, witness) = sample_inputs(4);
        builder.build(public_inputs, witness).unwrap()
    };
    let air_inputs = AirPublicInputs::from_trace(&trace);

    assert_eq!(
        air_inputs.statement.merkle_root,
        trace.public_inputs().merkle_root
    );
    assert_eq!(air_inputs.nullifier, trace.nullifier_output());
    assert_eq!(air_inputs.freshness_binding, trace.freshness_output());
}
