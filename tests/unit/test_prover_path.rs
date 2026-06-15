use winterfell::Air;
use zk_membership_stark::air::CompactMembershipAir;
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::prover::{
    CompactMembershipFixture, CompactMembershipProver, CompactProverError, PROVING_PATH_NOTICE,
};

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

#[test]
fn test_canonical_fixture_can_generate_trace() {
    let fixture = CompactMembershipFixture::canonical();
    let trace = fixture.build_trace().unwrap();

    assert_eq!(trace.fixed_depth(), 4);
    assert_eq!(trace.rows().len(), 8);
    assert_eq!(
        trace.public_inputs().merkle_root,
        fixture.public_inputs.merkle_root
    );
}

#[test]
fn test_canonical_fixture_can_instantiate_air() {
    let fixture = CompactMembershipFixture::canonical();
    let trace = fixture.build_trace().unwrap();
    let air_inputs = fixture.air_public_inputs(&trace);
    let air = CompactMembershipAir::new(fixture.fixed_depth, air_inputs);

    assert_eq!(
        air.trace_info().width(),
        CompactMembershipAir::trace_width()
    );
}

#[test]
fn test_canonical_fixture_can_generate_proof() {
    let artifact = CompactMembershipProver::prove_fixture(&CompactMembershipFixture::canonical())
        .expect("canonical fixture should prove");

    assert_eq!(
        artifact.public_inputs.statement.merkle_root,
        artifact.trace_root
    );
    assert!(artifact.proof.get_trace_info().length() >= 8);
}

#[test]
fn test_prover_returns_explicit_error_on_invalid_trace_inputs() {
    let mut fixture = CompactMembershipFixture::canonical();
    fixture.witness.merkle_authentication_path.pop();

    assert!(matches!(
        CompactMembershipProver::prove_fixture(&fixture).unwrap_err(),
        CompactProverError::TraceConstruction(_)
    ));
}

#[test]
fn test_statement_scope_remains_compact_and_unchanged() {
    assert_eq!(
        CompactMembershipAir::statement_relations(),
        ["membership", "nullifier", "freshness"]
    );
}

#[test]
fn test_proving_path_does_not_claim_benchmark_or_production_readiness() {
    assert!(PROVING_PATH_NOTICE.contains("first end-to-end proving path"));
    assert!(PROVING_PATH_NOTICE.contains("not production"));
    assert!(!PROVING_PATH_NOTICE.contains("benchmark"));
    assert_ne!(
        fe(0),
        CompactMembershipFixture::canonical()
            .public_inputs
            .statement_version
    );
}
