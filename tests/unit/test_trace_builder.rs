use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::{poseidon_baseline::leaf_hash, poseidon_scaffold};
use zk_membership_stark::merkle::{compute_merkle_root, MerklePathElement, PathDirection};
use zk_membership_stark::trace::{
    PublicInputs, Stage, TraceBuildError, TraceBuilder, WitnessInputs,
};

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

fn sample_inputs(depth: usize) -> (PublicInputs, WitnessInputs) {
    let witness = WitnessInputs {
        membership_secret: vec![fe(11), fe(12)],
        leaf_preimage: vec![fe(21), fe(22), fe(23)],
        merkle_authentication_path: (0..depth)
            .map(|idx| MerklePathElement {
                sibling: fe(100 + idx as u64),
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
        nullifier_secret_material: vec![fe(31), fe(32)],
        freshness_binding_material: vec![fe(41)],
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
        epoch_id: fe(42),
        action_tag: fe(7),
        challenge_nonce: fe(123_456),
        statement_version: fe(1),
    };

    (public_inputs, witness)
}

#[test]
fn test_trace_builder_produces_expected_columns() {
    let columns = TraceBuilder::default().column_names();

    assert_eq!(
        columns,
        [
            "clk",
            "stage",
            "leaf_state",
            "leaf_preimage_length",
            "leaf_preimage_c1",
            "leaf_preimage_c2",
            "leaf_bind_absorb_s1",
            "leaf_bind_absorb_s2",
            "leaf_perm_sbox_s1",
            "leaf_perm_sbox_s2",
            "merkle_left",
            "merkle_right",
            "merkle_state",
            "merkle_parent_absorb_left",
            "merkle_parent_absorb_right",
            "merkle_parent_round0_pre_sbox_s1",
            "merkle_parent_round0_pre_sbox_s2",
            "merkle_parent_round0_sbox_s1",
            "merkle_parent_round0_sbox_s2",
            "merkle_parent_round0_mds_s0",
            "merkle_parent_round0_mds_s1",
            "merkle_parent_round0_mds_s2",
            "merkle_parent_round1_pre_sbox_s0",
            "merkle_parent_round1_pre_sbox_s1",
            "merkle_parent_round1_pre_sbox_s2",
            "path_direction_bit",
            "nullifier_state",
            "freshness_state",
            "public_input_accumulator",
            "nullifier_relation_guard",
            "freshness_relation_guard",
            "nullifier_input_commitment",
            "freshness_input_commitment",
            "freshness_bind_mid_state",
            "freshness_bind_absorb_s1",
            "nullifier_bind_mid_state",
            "nullifier_bind_absorb_s1",
            "nullifier_bind_mid_h1",
            "nullifier_bind_mid_h2",
            "nullifier_bind_absorb_s2",
            "leaf_perm_mds_s0",
            "leaf_perm_mds_s1",
            "leaf_perm_mds_s2",
            "leaf_round1_pre_sbox_s0",
            "leaf_round1_pre_sbox_s1",
            "leaf_round1_pre_sbox_s2",
        ]
    );
}

#[test]
fn test_trace_builder_emits_deterministic_stage_progression() {
    let builder = TraceBuilder::new(4);
    let (public_inputs, witness) = sample_inputs(4);
    let trace = builder.build(public_inputs, witness).unwrap();

    let stages: Vec<Stage> = trace.rows().iter().map(|row| row.stage).collect();
    assert_eq!(
        stages,
        vec![
            Stage::Init,
            Stage::MembershipMerkle,
            Stage::MembershipMerkle,
            Stage::MembershipMerkle,
            Stage::MembershipMerkle,
            Stage::Nullifier,
            Stage::Freshness,
            Stage::Finalize,
        ]
    );
}

#[test]
fn test_trace_builder_rejects_invalid_merkle_path_length() {
    let builder = TraceBuilder::new(4);
    let (public_inputs, mut witness) = sample_inputs(4);
    witness.merkle_authentication_path.pop();

    let error = builder.build(public_inputs, witness).unwrap_err();
    assert_eq!(
        error,
        TraceBuildError::InvalidMerklePathLength {
            expected: 4,
            actual: 3,
        }
    );
}

#[test]
fn test_trace_builder_rejects_invalid_direction_bits_length() {
    let builder = TraceBuilder::new(4);
    let (public_inputs, mut witness) = sample_inputs(4);
    witness.path_direction_bits.pop();

    let error = builder.build(public_inputs, witness).unwrap_err();
    assert_eq!(
        error,
        TraceBuildError::InvalidDirectionBitsLength {
            expected: 4,
            actual: 3,
        }
    );
}

#[test]
fn test_trace_builder_accepts_valid_sample_inputs() {
    let builder = TraceBuilder::new(4);
    let (public_inputs, witness) = sample_inputs(4);
    let trace = builder.build(public_inputs, witness).unwrap();

    assert_eq!(trace.fixed_depth(), 4);
    assert_eq!(trace.rows().first().unwrap().stage, Stage::Init);
    assert_eq!(trace.rows().last().unwrap().stage, Stage::Finalize);
}

#[test]
fn test_trace_row_count_matches_fixed_depth_progression_model() {
    let depth = 4;
    let builder = TraceBuilder::new(depth);
    let (public_inputs, witness) = sample_inputs(depth);
    let trace = builder.build(public_inputs, witness).unwrap();

    assert_eq!(trace.rows().len(), depth + 4);
}

#[test]
fn test_public_inputs_are_reflected_in_trace_context() {
    let builder = TraceBuilder::new(4);
    let (public_inputs, witness) = sample_inputs(4);
    let trace = builder.build(public_inputs.clone(), witness).unwrap();

    assert_eq!(trace.public_inputs(), &public_inputs);
    assert_eq!(
        trace.rows().first().unwrap().public_input_accumulator,
        public_inputs.statement_version
    );
    assert_eq!(
        trace.rows().last().unwrap().merkle_state,
        public_inputs.merkle_root
    );
}

#[test]
fn test_nullifier_state_progression_is_deterministic() {
    let builder = TraceBuilder::new(4);
    let (public_inputs, witness) = sample_inputs(4);

    let first = builder
        .build(public_inputs.clone(), witness.clone())
        .unwrap()
        .nullifier_output();
    let second = builder
        .build(public_inputs, witness)
        .unwrap()
        .nullifier_output();

    assert_eq!(first, second);
}

#[test]
fn test_freshness_state_progression_is_deterministic() {
    let builder = TraceBuilder::new(4);
    let (public_inputs, witness) = sample_inputs(4);

    let first = builder
        .build(public_inputs.clone(), witness.clone())
        .unwrap()
        .freshness_output();
    let second = builder
        .build(public_inputs, witness)
        .unwrap()
        .freshness_output();

    assert_eq!(first, second);
}

#[test]
fn test_scaffold_hash_logic_is_clearly_non_final() {
    assert!(!poseidon_scaffold::SCAFFOLD_HASH_IS_FINAL);
    assert!(poseidon_scaffold::SCAFFOLD_NOTICE
        .to_lowercase()
        .contains("non-final"));
    assert!(poseidon_scaffold::SCAFFOLD_NOTICE
        .to_lowercase()
        .contains("not cryptographic"));
}
