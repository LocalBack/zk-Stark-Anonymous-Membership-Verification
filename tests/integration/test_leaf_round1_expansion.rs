use zk_membership_stark::air::{AirPublicInputs, CompactMembershipAir, TraceColumn};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::prover::{CompactMembershipFixture, CompactMembershipProver};
use zk_membership_stark::trace::TraceTable;
use zk_membership_stark::verifier::{CompactMembershipVerifier, CompactVerificationStatus};

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

fn read_doc(path: &str) -> String {
    std::fs::read_to_string(path)
        .or_else(|_| std::fs::read_to_string(format!("../../{path}")))
        .unwrap_or_default()
}

#[test]
fn test_end_to_end_valid_flow_still_succeeds_after_leaf_round1_expansion() {
    let artifact = CompactMembershipProver::prove_fixture(&CompactMembershipFixture::canonical())
        .expect("canonical fixture must prove after SPRINT-24 leaf round1 expansion");

    assert_eq!(
        CompactMembershipVerifier::verify_status(artifact.proof, artifact.public_inputs),
        CompactVerificationStatus::Verified
    );
}

#[test]
fn test_leaf_round1_internal_tamper_fails() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);
    let air = CompactMembershipAir::new(trace.fixed_depth(), air_inputs);

    let mut rows = trace.rows().to_vec();
    for row in rows.iter_mut() {
        row.leaf_round1_pre_sbox_s1 = row.leaf_round1_pre_sbox_s1.add_mod(fe(1));
    }
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert!(air.validate_transition_constraints(&tampered).is_err());
}

#[test]
fn test_docs_trace_and_code_remain_consistent_after_leaf_round1_expansion() {
    let names = TraceColumn::ordered_names();
    assert!(names.contains(&"leaf_round1_pre_sbox_s0"));
    assert!(names.contains(&"leaf_round1_pre_sbox_s1"));
    assert!(names.contains(&"leaf_round1_pre_sbox_s2"));

    let spec = read_doc("docs/D-06-air-trace-spec.md");
    assert!(spec.contains("leaf_round1_pre_sbox_s0"));
    assert!(spec.contains("SPRINT-24"));

    let baseline = read_doc("docs/crypto/air_trace_baseline.toml");
    assert!(baseline.contains("leaf_round1_pre_sbox_s0"));
    assert!(baseline.contains("leaf_round1_pre_sbox_lane_formation"));
}
