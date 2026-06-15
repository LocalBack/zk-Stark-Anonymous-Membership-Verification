use std::fs;

use toml::Value;
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::poseidon_baseline::leaf_hash;
use zk_membership_stark::merkle::{compute_merkle_root, MerklePathElement, PathDirection};
use zk_membership_stark::trace::{PublicInputs, Stage, TraceBuilder, WitnessInputs};

fn read_toml(path: &str) -> Value {
    fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("failed to read {path}: {err}"))
        .parse::<Value>()
        .unwrap_or_else(|err| panic!("failed to parse TOML {path}: {err}"))
}

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

fn sample_inputs(depth: usize) -> (PublicInputs, WitnessInputs) {
    let witness = WitnessInputs {
        membership_secret: vec![fe(3), fe(5), fe(8)],
        leaf_preimage: vec![fe(13), fe(21), fe(34)],
        merkle_authentication_path: (0..depth)
            .map(|idx| MerklePathElement {
                sibling: fe(1_000 + idx as u64),
            })
            .collect(),
        path_direction_bits: (0..depth)
            .map(|idx| {
                if idx % 3 == 0 {
                    PathDirection::Right
                } else {
                    PathDirection::Left
                }
            })
            .collect(),
        nullifier_secret_material: vec![fe(55), fe(89)],
        freshness_binding_material: vec![fe(144)],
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
        epoch_id: fe(2026),
        action_tag: fe(17),
        challenge_nonce: fe(54_321),
        statement_version: fe(1),
    };

    (public_inputs, witness)
}

#[test]
fn test_sample_witness_to_trace_flow_succeeds() {
    let builder = TraceBuilder::new(4);
    let (public_inputs, witness) = sample_inputs(4);
    let trace = builder.build(public_inputs, witness).unwrap();

    assert_eq!(trace.rows().first().unwrap().stage, Stage::Init);
    assert_eq!(trace.rows().last().unwrap().stage, Stage::Finalize);
    assert!(trace.nullifier_output().as_u64() != 0);
    assert!(trace.freshness_output().as_u64() != 0);
}

#[test]
fn test_trace_shape_matches_frozen_design_baseline() {
    let baseline = read_toml("docs/crypto/air_trace_baseline.toml");
    let expected_columns: Vec<&str> = baseline
        .get("trace_columns")
        .and_then(Value::as_array)
        .expect("trace_columns missing")
        .iter()
        .map(|column| {
            column
                .get("name")
                .and_then(Value::as_str)
                .expect("trace column name missing")
        })
        .collect();

    assert_eq!(TraceBuilder::default().column_names(), expected_columns);
}

#[test]
fn test_trace_builder_and_docs_remain_consistent() {
    let merkle_model = read_toml("docs/crypto/merkle_model.toml");
    let depth = merkle_model
        .get("depth")
        .and_then(Value::as_integer)
        .expect("depth missing") as usize;

    let builder = TraceBuilder::default();
    assert_eq!(builder.fixed_depth(), depth);

    let (public_inputs, witness) = sample_inputs(depth);
    let trace = builder.build(public_inputs, witness).unwrap();

    assert_eq!(trace.fixed_depth(), depth);
    assert_eq!(trace.rows().len(), depth + 4);
    assert_eq!(
        trace
            .rows()
            .iter()
            .filter(|row| row.stage == Stage::MembershipMerkle)
            .count(),
        depth
    );
}
