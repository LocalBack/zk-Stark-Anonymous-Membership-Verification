use zk_membership_stark::air::{
    AirPublicInputs, AirValidationError, CompactMembershipAir, TraceColumn,
};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::{poseidon_baseline::leaf_hash, poseidon_scaffold};
use zk_membership_stark::merkle::{compute_merkle_root, MerklePathElement, PathDirection};
use zk_membership_stark::trace::{PublicInputs, Stage, TraceBuilder, TraceTable, WitnessInputs};

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

fn sample_inputs(depth: usize) -> (PublicInputs, WitnessInputs) {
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
    let siblings: Vec<GoldilocksElement> = witness
        .merkle_authentication_path
        .iter()
        .map(|element| element.sibling)
        .collect();
    let merkle_root = compute_merkle_root(leaf, &siblings, &witness.path_direction_bits).unwrap();

    let public_inputs = PublicInputs {
        merkle_root,
        epoch_id: fe(6),
        action_tag: fe(9),
        challenge_nonce: fe(12_345),
        statement_version: fe(1),
    };

    (public_inputs, witness)
}

fn sample_trace(depth: usize) -> TraceTable {
    let (public_inputs, witness) = sample_inputs(depth);
    TraceBuilder::new(depth)
        .build(public_inputs, witness)
        .unwrap()
}

#[test]
fn test_trace_can_be_mapped_into_winterfell_aligned_columns() {
    let trace = sample_trace(4);
    let aligned = CompactMembershipAir::map_trace_columns(&trace).unwrap();

    assert_eq!(aligned.width(), TraceColumn::COUNT);
    assert_eq!(aligned.length(), trace.rows().len());
    assert_eq!(aligned.column_names(), TraceColumn::ordered_names());
    assert_eq!(
        aligned
            .column(TraceColumn::MerkleState)
            .unwrap()
            .last()
            .copied(),
        Some(trace.public_inputs().merkle_root)
    );
}

#[test]
fn test_air_public_inputs_are_wired_explicitly() {
    let trace = sample_trace(4);
    let air_inputs = AirPublicInputs::from_trace(&trace);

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
}

#[test]
fn test_boundary_constraints_bind_initial_and_terminal_states() {
    let trace = sample_trace(4);
    let air = CompactMembershipAir::new(4, AirPublicInputs::from_trace(&trace));

    air.validate_boundary_constraints(&trace).unwrap();
}

#[test]
fn test_stage_progression_constraints_reject_invalid_ordering() {
    let trace = sample_trace(4);
    let mut rows = trace.rows().to_vec();
    rows[2].stage = Stage::Freshness;
    let invalid = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);
    let air = CompactMembershipAir::new(4, AirPublicInputs::from_trace(&trace));

    assert_eq!(
        air.validate_transition_constraints(&invalid).unwrap_err(),
        AirValidationError::InvalidStageProgression { row: 2 }
    );
}

#[test]
fn test_merkle_terminal_state_binds_to_public_root() {
    let trace = sample_trace(4);
    let mut air_inputs = AirPublicInputs::from_trace(&trace);
    air_inputs.statement.merkle_root = fe(1);
    let air = CompactMembershipAir::new(4, air_inputs);

    assert_eq!(
        air.validate_boundary_constraints(&trace).unwrap_err(),
        AirValidationError::TerminalMerkleRootMismatch
    );
}

#[test]
fn test_nullifier_terminal_state_is_publicly_bound() {
    let trace = sample_trace(4);
    let mut air_inputs = AirPublicInputs::from_trace(&trace);
    air_inputs.nullifier = fe(1);
    let air = CompactMembershipAir::new(4, air_inputs);

    assert_eq!(
        air.validate_boundary_constraints(&trace).unwrap_err(),
        AirValidationError::TerminalNullifierMismatch
    );
}

#[test]
fn test_freshness_terminal_state_is_publicly_bound() {
    let trace = sample_trace(4);
    let mut air_inputs = AirPublicInputs::from_trace(&trace);
    air_inputs.freshness_binding = fe(1);
    let air = CompactMembershipAir::new(4, air_inputs);

    assert_eq!(
        air.validate_boundary_constraints(&trace).unwrap_err(),
        AirValidationError::TerminalFreshnessMismatch
    );
}

#[test]
fn test_structurally_invalid_trace_is_rejected_by_air_validation_layer() {
    let trace = sample_trace(4);
    let mut rows = trace.rows().to_vec();
    rows.pop();
    let invalid = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);
    let air = CompactMembershipAir::new(4, AirPublicInputs::from_trace(&trace));

    assert_eq!(
        air.validate(&invalid).unwrap_err(),
        AirValidationError::InvalidTraceLength {
            expected: 8,
            actual: 7,
        }
    );
}

#[test]
fn test_scaffold_internal_hash_steps_are_not_claimed_as_final_crypto() {
    assert!(!poseidon_scaffold::SCAFFOLD_HASH_IS_FINAL);
    assert!(poseidon_scaffold::SCAFFOLD_NOTICE.contains("not cryptographic"));
}

#[test]
fn test_statement_scope_remains_compact_and_unchanged() {
    assert_eq!(
        CompactMembershipAir::statement_relations(),
        ["membership", "nullifier", "freshness"]
    );
}
