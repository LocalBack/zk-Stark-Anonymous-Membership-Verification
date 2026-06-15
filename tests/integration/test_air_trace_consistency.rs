use winterfell::Trace;
use zk_membership_stark::air::{AirPublicInputs, CompactMembershipAir, TraceColumn};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::poseidon_baseline::leaf_hash;
use zk_membership_stark::merkle::{compute_merkle_root, MerklePathElement, PathDirection};
use zk_membership_stark::trace::{PublicInputs, TraceBuilder, WitnessInputs};

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

fn sample_trace(depth: usize) -> zk_membership_stark::trace::TraceTable {
    let witness = WitnessInputs {
        membership_secret: vec![fe(5), fe(8)],
        leaf_preimage: vec![fe(13), fe(21)],
        merkle_authentication_path: (0..depth)
            .map(|idx| MerklePathElement {
                sibling: fe(1_300 + idx as u64),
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
    let siblings = witness
        .merkle_authentication_path
        .iter()
        .map(|element| element.sibling)
        .collect::<Vec<_>>();
    let public_inputs = PublicInputs {
        merkle_root: compute_merkle_root(leaf, &siblings, &witness.path_direction_bits).unwrap(),
        epoch_id: fe(89),
        action_tag: fe(144),
        challenge_nonce: fe(233),
        statement_version: fe(1),
    };

    TraceBuilder::new(depth)
        .build(public_inputs, witness)
        .unwrap()
}

#[test]
fn test_trace_builder_output_is_compatible_with_air_expectations() {
    let trace = sample_trace(4);
    let air = CompactMembershipAir::new(4, AirPublicInputs::from_trace(&trace));

    let aligned = air.validate(&trace).unwrap();
    let winterfell_trace = CompactMembershipAir::to_winterfell_trace(&trace).unwrap();

    assert_eq!(aligned.width(), TraceColumn::COUNT);
    assert_eq!(winterfell_trace.length(), trace.rows().len());
    assert_eq!(winterfell_trace.width(), TraceColumn::COUNT);
}

#[test]
fn test_valid_sample_trace_and_public_inputs_fit_air() {
    let trace = sample_trace(4);
    let air = CompactMembershipAir::new(4, AirPublicInputs::from_trace(&trace));

    air.validate(&trace).unwrap();
}
