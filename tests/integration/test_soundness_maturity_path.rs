use zk_membership_stark::air::{AirPublicInputs, AirValidationError, CompactMembershipAir};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::prover::{CompactMembershipFixture, CompactMembershipProver};
use zk_membership_stark::trace::TraceTable;
use zk_membership_stark::verifier::CompactMembershipVerifier;

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

#[test]
fn test_end_to_end_valid_flow_still_succeeds_after_relation_hardening() {
    let artifact =
        CompactMembershipProver::prove_fixture(&CompactMembershipFixture::canonical()).unwrap();

    CompactMembershipVerifier::verify(artifact.proof, artifact.public_inputs).unwrap();
}

#[test]
fn test_wrong_internal_relation_flow_fails_even_if_terminal_binding_is_targeted() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let mut rows = trace.rows().to_vec();
    let row = trace.fixed_depth() + 2;
    rows[row].freshness_relation_guard = rows[row].freshness_relation_guard.add_mod(fe(1));
    let invalid = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);
    let air = CompactMembershipAir::new(trace.fixed_depth(), AirPublicInputs::from_trace(&trace));

    assert_eq!(
        air.validate(&invalid).unwrap_err(),
        AirValidationError::FreshnessRelationGuardMismatch { row }
    );
    assert_eq!(trace.freshness_output(), invalid.freshness_output());
}

#[test]
fn test_air_trace_docs_and_code_remain_consistent_after_hardening() {
    let docs = std::fs::read_to_string("docs/D-06-air-trace-spec.md").unwrap();

    for marker in [
        "nullifier_relation_guard",
        "freshness_relation_guard",
        "hardened relation coverage",
        "still compact",
    ] {
        assert!(docs.contains(marker), "D-06 missing {marker}");
    }
}
