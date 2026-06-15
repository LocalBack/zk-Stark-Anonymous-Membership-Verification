use winterfell::{math::ToElements, Air, TraceInfo};
use zk_membership_stark::air::{
    AirPublicInputs, CompactMembershipAir, COMPACT_AIR_NUM_ASSERTIONS,
    COMPACT_AIR_NUM_TRANSITION_CONSTRAINTS,
};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::poseidon_baseline::leaf_hash;
use zk_membership_stark::merkle::{compute_merkle_root, MerklePathElement, PathDirection};
use zk_membership_stark::trace::{PublicInputs, TraceBuilder, WitnessInputs};

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

fn sample_trace(depth: usize) -> zk_membership_stark::trace::TraceTable {
    let witness = WitnessInputs {
        membership_secret: vec![fe(11), fe(12)],
        leaf_preimage: vec![fe(21), fe(22)],
        merkle_authentication_path: (0..depth)
            .map(|idx| MerklePathElement {
                sibling: fe(500 + idx as u64),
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
        nullifier_secret_material: vec![fe(31)],
        freshness_binding_material: vec![fe(41)],
    };
    let leaf = leaf_hash(&witness.leaf_preimage);
    let siblings = witness
        .merkle_authentication_path
        .iter()
        .map(|element| element.sibling)
        .collect::<Vec<_>>();
    let public_inputs = PublicInputs {
        merkle_root: compute_merkle_root(leaf, &siblings, &witness.path_direction_bits).unwrap(),
        epoch_id: fe(6),
        action_tag: fe(9),
        challenge_nonce: fe(12_345),
        statement_version: fe(1),
    };

    TraceBuilder::new(depth)
        .build(public_inputs, witness)
        .unwrap()
}

#[test]
fn test_compact_membership_air_type_is_instantiable() {
    let trace = sample_trace(4);
    let air_inputs = AirPublicInputs::from_trace(&trace);
    let trace_info = TraceInfo::new(CompactMembershipAir::trace_width(), trace.rows().len());
    let air = <CompactMembershipAir as Air>::new(
        trace_info,
        air_inputs,
        CompactMembershipAir::default_proof_options(),
    );

    assert_eq!(
        air.context().num_transition_constraints(),
        COMPACT_AIR_NUM_TRANSITION_CONSTRAINTS
    );
    assert_eq!(air.context().num_assertions(), COMPACT_AIR_NUM_ASSERTIONS);
}

#[test]
fn test_air_public_inputs_are_bound_explicitly() {
    let trace = sample_trace(4);
    let air_inputs = AirPublicInputs::from_trace(&trace);
    let elements = air_inputs.to_elements();

    assert_eq!(elements.len(), 24);
    assert_eq!(
        air_inputs.statement.merkle_root,
        trace.public_inputs().merkle_root
    );
    assert_eq!(
        air_inputs.statement.epoch_id,
        trace.public_inputs().epoch_id
    );
    assert_eq!(
        air_inputs.statement.action_tag,
        trace.public_inputs().action_tag
    );
    assert_eq!(
        air_inputs.statement.challenge_nonce,
        trace.public_inputs().challenge_nonce
    );
    assert_eq!(
        air_inputs.statement.statement_version,
        trace.public_inputs().statement_version
    );
    assert_eq!(air_inputs.nullifier, trace.nullifier_output());
    assert_eq!(air_inputs.freshness_binding, trace.freshness_output());
    assert_eq!(
        air_inputs.nullifier_input_commitment,
        trace.rows()[0].nullifier_input_commitment
    );
    assert_eq!(
        air_inputs.freshness_input_commitment,
        trace.rows()[0].freshness_input_commitment
    );
    assert_eq!(
        air_inputs.freshness_bind_mid_state,
        trace.rows()[0].freshness_bind_mid_state
    );
    assert_eq!(
        air_inputs.freshness_bind_absorb_s1,
        trace.rows()[0].freshness_bind_absorb_s1
    );
    assert_eq!(
        air_inputs.nullifier_bind_mid_state,
        trace.rows()[0].nullifier_bind_mid_state
    );
    assert_eq!(
        air_inputs.nullifier_bind_absorb_s1,
        trace.rows()[0].nullifier_bind_absorb_s1
    );
    assert_eq!(
        air_inputs.nullifier_bind_mid_h1,
        trace.rows()[0].nullifier_bind_mid_h1
    );
    assert_eq!(
        air_inputs.nullifier_bind_mid_h2,
        trace.rows()[0].nullifier_bind_mid_h2
    );
    assert_eq!(
        air_inputs.nullifier_bind_absorb_s2,
        trace.rows()[0].nullifier_bind_absorb_s2
    );
}

#[test]
fn test_statement_scope_remains_compact_and_unchanged() {
    assert_eq!(
        CompactMembershipAir::statement_relations(),
        ["membership", "nullifier", "freshness"]
    );
}
