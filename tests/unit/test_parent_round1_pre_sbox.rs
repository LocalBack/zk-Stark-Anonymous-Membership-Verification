use zk_membership_stark::air::{
    AirPublicInputs, AirValidationError, CompactMembershipAir, TraceColumn,
    COMPACT_AIR_NUM_TRANSITION_CONSTRAINTS,
};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::poseidon_baseline::{
    leaf_hash, merkle_parent_round1_pre_sbox_s0, merkle_parent_round1_pre_sbox_s1,
    merkle_parent_round1_pre_sbox_s2,
};
use zk_membership_stark::merkle::{compute_merkle_root, MerklePathElement, PathDirection};
use zk_membership_stark::trace::{PublicInputs, TraceBuilder, TraceTable, WitnessInputs};

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

fn read_doc(path: &str) -> String {
    std::fs::read_to_string(path)
        .or_else(|_| std::fs::read_to_string(format!("../../{path}")))
        .unwrap_or_default()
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
fn test_parent_round1_pre_sbox_state_is_air_visible() {
    let names = TraceColumn::ordered_names();
    assert!(names.contains(&"merkle_parent_round1_pre_sbox_s0"));
    assert!(names.contains(&"merkle_parent_round1_pre_sbox_s1"));
    assert!(names.contains(&"merkle_parent_round1_pre_sbox_s2"));

    let trace = sample_trace();
    let row = &trace.rows()[1];
    assert_ne!(
        row.merkle_parent_round1_pre_sbox_s0,
        GoldilocksElement::ZERO
    );
    assert_ne!(
        row.merkle_parent_round1_pre_sbox_s1,
        GoldilocksElement::ZERO
    );
    assert_ne!(
        row.merkle_parent_round1_pre_sbox_s2,
        GoldilocksElement::ZERO
    );
}

#[test]
fn test_parent_round1_pre_sbox_relation_is_polynomially_enforced() {
    assert_eq!(
        COMPACT_AIR_NUM_TRANSITION_CONSTRAINTS, 49,
        "SPRINT-28 adds three parent round-1 pre-S-box lane-formation constraints"
    );
}

#[test]
fn test_parent_round1_pre_sbox_matches_round0_mds_plus_round1_constants() {
    let trace = sample_trace();
    let row = &trace.rows()[1];

    assert_eq!(
        row.merkle_parent_round1_pre_sbox_s0,
        merkle_parent_round1_pre_sbox_s0(row.merkle_parent_round0_mds_s0)
    );
    assert_eq!(
        row.merkle_parent_round1_pre_sbox_s1,
        merkle_parent_round1_pre_sbox_s1(row.merkle_parent_round0_mds_s1)
    );
    assert_eq!(
        row.merkle_parent_round1_pre_sbox_s2,
        merkle_parent_round1_pre_sbox_s2(row.merkle_parent_round0_mds_s2)
    );
}

#[test]
fn test_forged_parent_round1_state_is_rejected() {
    let trace = sample_trace();
    let mut rows = trace.rows().to_vec();
    rows[1].merkle_parent_round1_pre_sbox_s0 =
        rows[1].merkle_parent_round1_pre_sbox_s0.add_mod(fe(1));
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert_eq!(
        air(&trace)
            .validate_transition_constraints(&tampered)
            .unwrap_err(),
        AirValidationError::MerkleParentRound1PreSboxS0Mismatch { row: 1 }
    );
}

#[test]
fn test_terminal_root_match_alone_is_not_sufficient_if_parent_round1_state_is_wrong() {
    let trace = sample_trace();
    let mut rows = trace.rows().to_vec();
    rows[2].merkle_parent_round1_pre_sbox_s2 =
        rows[2].merkle_parent_round1_pre_sbox_s2.add_mod(fe(42));
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert_eq!(
        tampered.rows().last().unwrap().merkle_state,
        trace.public_inputs().merkle_root
    );
    assert!(air(&trace).validate_boundary_constraints(&tampered).is_ok());
    assert_eq!(
        air(&trace)
            .validate_transition_constraints(&tampered)
            .unwrap_err(),
        AirValidationError::MerkleParentRound1PreSboxS2Mismatch { row: 2 }
    );
}

#[test]
fn test_compact_statement_scope_remains_unchanged() {
    assert_eq!(
        CompactMembershipAir::statement_relations(),
        ["membership", "nullifier", "freshness"]
    );
}

#[test]
fn test_docs_explicitly_state_which_parent_round1_substep_is_now_proof_covered() {
    let docs = read_doc("docs/D-06-air-trace-spec.md");
    assert!(
        docs.contains("merkle_parent_round1_pre_sbox_s0")
            && docs.contains("parent round-1 pre-S-box"),
        "D-06 must name the exact SPRINT-28 parent round-1 substep"
    );
}

#[test]
fn test_later_parent_rounds_are_honestly_marked_as_not_yet_covered() {
    let docs = read_doc("docs/security/claim_coverage_matrix.md");
    assert!(
        docs.contains("later parent") && docs.contains("native-only"),
        "coverage docs must state later parent rounds remain native-only"
    );
}

#[test]
fn test_leaf_parent_paths_are_marked_as_reaching_same_round1_milestone() {
    let docs = read_doc("docs/security/claim_coverage_matrix.md");
    assert!(
        docs.contains("Leaf and parent paths now both reach round-1 pre-S-box formation"),
        "coverage docs must state that parent has caught up to the leaf round-1 pre-S-box milestone"
    );
}

#[test]
fn test_merkle_checkpoint_is_marked_as_next_priority_if_this_succeeds() {
    let backlog = read_doc("docs/security/remediation_backlog.md");
    assert!(
        backlog.contains("Merkle semantic-core checkpoint"),
        "backlog must identify a Merkle semantic-core checkpoint as the next likely priority"
    );
}

#[test]
fn test_sprint28_does_not_claim_full_parent_poseidon_completion() {
    let docs = read_doc("docs/D-05-crypto-architecture.md");
    assert!(
        docs.contains("SPRINT-28 does not claim full parent Poseidon completion"),
        "SPRINT-28 docs must not claim full parent Poseidon completion"
    );
}
