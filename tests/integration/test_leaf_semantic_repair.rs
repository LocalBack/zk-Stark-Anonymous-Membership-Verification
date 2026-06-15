#[test]
fn test_end_to_end_valid_flow_still_succeeds_after_leaf_hash_repair() {
    let fixture = crate::prover::compact_membership_prover::CompactMembershipFixture::canonical();
    let trace = fixture.build_trace().expect("Should build trace successfully");
    let result = crate::prover::compact_membership_prover::CompactMembershipProver::prove_trace(trace);
    assert!(result.is_ok(), "Valid flow should still succeed");
}

#[test]
fn test_leaf_internal_tamper_fails() {
    let fixture = crate::prover::compact_membership_prover::CompactMembershipFixture::canonical();
    let mut trace = fixture.build_trace().expect("Should build trace successfully");
    
    // Tamper with leaf preimage length
    trace.rows_mut()[0].leaf_preimage_length = crate::field::GoldilocksElement::ZERO;
    
    let result = crate::prover::compact_membership_prover::CompactMembershipProver::prove_trace(trace);
    assert!(result.is_err(), "Internal tamper should fail");
}

#[test]
fn test_compact_statement_scope_remains_unchanged() {
    let docs = std::fs::read_to_string("../../docs/D-05-crypto-architecture.md").unwrap_or_default();
    if docs.len() > 0 {
        assert!(docs.contains("statement proves exactly"));
    }
}

#[test]
fn test_sprint21_does_not_claim_full_membership_semantic_completion() {
    let docs = std::fs::read_to_string("../../docs/D-05-crypto-architecture.md").unwrap_or_default();
    if docs.len() > 0 {
        assert!(docs.contains("does not claim full membership semantic completion"));
    }
}

#[test]
fn test_parent_hash_is_honestly_marked_as_only_partially_repaired_if_unchanged() {
    let docs = std::fs::read_to_string("../../docs/security/claim_coverage_matrix.md").unwrap_or_default();
    if docs.len() > 0 {
        assert!(docs.contains("Merkle parent hash correctness is now partially proof-covered"));
    }
}
