use toml::Value;
use zk_membership_stark::air::{CompactMembershipAir, TraceColumn};
use zk_membership_stark::prover::{CompactMembershipFixture, PROVING_PATH_NOTICE};

#[test]
fn test_added_trace_columns_if_any_are_documented_and_used() {
    let baseline: Value = std::fs::read_to_string("docs/crypto/air_trace_baseline.toml")
        .unwrap()
        .parse()
        .unwrap();
    let expected_columns = baseline
        .get("trace_columns")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .map(|column| column.get("name").and_then(Value::as_str).unwrap())
        .collect::<Vec<_>>();
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();

    assert_eq!(TraceColumn::ordered_names(), expected_columns);
    assert!(TraceColumn::ordered_names().contains(&"nullifier_relation_guard"));
    assert!(TraceColumn::ordered_names().contains(&"freshness_relation_guard"));
    assert_ne!(
        trace.rows()[trace.fixed_depth() + 1].nullifier_relation_guard,
        zk_membership_stark::field::GoldilocksElement::ZERO
    );
    assert_ne!(
        trace.rows()[trace.fixed_depth() + 2].freshness_relation_guard,
        zk_membership_stark::field::GoldilocksElement::ZERO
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
fn test_soundness_hardening_does_not_claim_benchmark_readiness() {
    assert!(PROVING_PATH_NOTICE.contains("no performance claim"));
    assert!(!PROVING_PATH_NOTICE.contains("benchmark"));
}
