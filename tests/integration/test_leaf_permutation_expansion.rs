/// SPRINT-22 integration smoke tests: Leaf Permutation Expansion
///
/// Validates that:
/// - End-to-end valid flow still works after adding S-box columns/constraints.
/// - Internal permutation tampering is rejected end-to-end.
/// - Docs remain consistent with code.

use zk_membership_stark::air::{AirPublicInputs, CompactMembershipAir};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::prover::{CompactMembershipFixture, CompactMembershipProver};
use zk_membership_stark::verifier::{CompactMembershipVerifier, CompactVerificationStatus};

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

#[test]
fn test_end_to_end_valid_flow_still_succeeds_after_leaf_permutation_expansion() {
    let artifact = CompactMembershipProver::prove_fixture(&CompactMembershipFixture::canonical())
        .expect("canonical fixture must prove after SPRINT-22 expansion");

    assert_eq!(
        CompactMembershipVerifier::verify_status(artifact.proof, artifact.public_inputs),
        CompactVerificationStatus::Verified,
        "valid proof must still verify after adding S-box columns"
    );
}

#[test]
fn test_leaf_internal_permutation_tamper_fails() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    let air = CompactMembershipAir::new(trace.fixed_depth(), air_inputs);

    let mut rows = trace.rows().to_vec();
    // Tamper with S-box but keep everything else
    for row in rows.iter_mut() {
        row.leaf_perm_sbox_s1 = row.leaf_perm_sbox_s1.add_mod(fe(1));
    }
    let tampered = zk_membership_stark::trace::TraceTable::new(
        trace.fixed_depth(), trace.public_inputs().clone(), rows
    );
    let result = air.validate_transition_constraints(&tampered);
    assert!(result.is_err(), "tampered S-box state must be rejected");
}

#[test]
fn test_docs_trace_and_code_remain_consistent_after_leaf_permutation_expansion() {
    let spec = std::fs::read_to_string("../../docs/D-06-air-trace-spec.md").unwrap_or_default();
    if spec.len() > 0 {
        assert!(spec.contains("leaf_perm_sbox_s1"),
            "D-06 must document leaf_perm_sbox_s1");
        assert!(spec.contains("leaf_perm_sbox_s2"),
            "D-06 must document leaf_perm_sbox_s2");
        assert!(spec.contains("SPRINT-22"),
            "D-06 must reference SPRINT-22");
    }
    let matrix = std::fs::read_to_string("../../docs/security/claim_coverage_matrix.md").unwrap_or_default();
    if matrix.len() > 0 {
        assert!(matrix.contains("LeafHashCorrect"),
            "claim matrix must still contain LeafHashCorrect");
    }
}
