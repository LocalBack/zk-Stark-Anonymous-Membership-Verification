use std::fs;

use zk_membership_stark::air::{AirPublicInputs, CompactMembershipAir, TraceColumn};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::prover::{CompactMembershipFixture, CompactMembershipProver};
use zk_membership_stark::trace::TraceTable;
use zk_membership_stark::verifier::CompactMembershipVerifier;

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

fn canonical_trace() -> TraceTable {
    CompactMembershipFixture::canonical().build_trace().unwrap()
}

#[test]
fn test_end_to_end_valid_flow_still_succeeds_after_merkle_parent_repair() {
    let fixture = CompactMembershipFixture::canonical();
    let artifact = CompactMembershipProver::prove_fixture(&fixture).unwrap();

    CompactMembershipVerifier::verify(artifact.proof, artifact.public_inputs).unwrap();
}

#[test]
fn test_merkle_internal_parent_tamper_fails() {
    let trace = canonical_trace();
    let mut rows = trace.rows().to_vec();
    rows[1].merkle_parent_absorb_left = rows[1].merkle_parent_absorb_left.add_mod(fe(1));
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);
    let air = CompactMembershipAir::new(trace.fixed_depth(), AirPublicInputs::from_trace(&trace));

    assert!(air.validate_transition_constraints(&tampered).is_err());
}

#[test]
fn test_docs_trace_and_code_remain_consistent_after_merkle_parent_repair() {
    let baseline = fs::read_to_string("docs/crypto/air_trace_baseline.toml").unwrap();
    let d06 = fs::read_to_string("docs/D-06-air-trace-spec.md").unwrap();
    let coverage = fs::read_to_string("docs/security/claim_coverage_matrix.md").unwrap();

    for name in TraceColumn::ordered_names() {
        assert!(baseline.contains(name), "baseline missing {name}");
    }
    assert!(d06.contains("merkle_parent_absorb_left = merkle_left + MERKLE_PARENT_INPUT_COUNT"));
    assert!(coverage.contains("ParentHashCorrect"));
    assert!(coverage.contains("partially proof-covered"));
}

#[test]
fn test_docs_explicitly_state_what_part_of_parent_hash_is_now_proof_covered() {
    let d06 = fs::read_to_string("docs/D-06-air-trace-spec.md").unwrap();
    assert!(d06.contains("SPRINT-20"));
    assert!(d06.contains("linear parent-hash absorption"));
    assert!(d06.contains("Poseidon parent permutation remains native-only"));
}

#[test]
fn test_leaf_hash_is_honestly_marked_as_next_priority_if_not_fixed_here() {
    let backlog = fs::read_to_string("docs/security/remediation_backlog.md").unwrap();
    let coverage = fs::read_to_string("docs/security/claim_coverage_matrix.toml").unwrap();

    assert!(backlog.contains("Leaf hash arithmetization"));
    assert!(coverage.contains("id = \"LeafHashCorrect\""));
    assert!(coverage.contains("status = \"native-only\""));
}

#[test]
fn test_sprint20_does_not_claim_full_membership_semantic_completion() {
    let posture = fs::read_to_string("docs/security/current_security_posture.md")
        .unwrap()
        .to_lowercase();
    assert!(posture.contains("does not claim full system soundness"));
    assert!(posture.contains("merkle parent hashing is now partially proof-covered"));
    assert!(posture.contains("leaf hashing is not fully arithmetized"));
}
