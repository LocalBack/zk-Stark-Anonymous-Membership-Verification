use std::fs;

use zk_membership_stark::air::{AirPublicInputs, AirValidationError, CompactMembershipAir};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::prover::{CompactMembershipFixture, CompactMembershipProver};
use zk_membership_stark::trace::TraceTable;
use zk_membership_stark::verifier::{CompactMembershipVerifier, CompactVerificationStatus};

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

#[test]
fn test_end_to_end_valid_flow_still_succeeds_after_nullifier_second_stage_deepening() {
    let artifact = CompactMembershipProver::prove_fixture(&CompactMembershipFixture::canonical())
        .expect("canonical fixture must still prove");

    assert_eq!(
        CompactMembershipVerifier::verify_status(artifact.proof, artifact.public_inputs),
        CompactVerificationStatus::Verified
    );
}

#[test]
fn test_nullifier_mid_lane_tamper_fails() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air = CompactMembershipAir::new(trace.fixed_depth(), AirPublicInputs::from_trace(&trace));
    let mut rows = trace.rows().to_vec();
    rows[trace.fixed_depth() + 1].nullifier_bind_mid_h2 = rows[trace.fixed_depth() + 1]
        .nullifier_bind_mid_h2
        .add_mod(fe(1));
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert_eq!(
        air.validate_transition_constraints(&tampered).unwrap_err(),
        AirValidationError::NullifierBindMidH2Mismatch {
            row: trace.fixed_depth() + 1
        }
    );
}

#[test]
fn test_nullifier_second_absorption_tamper_fails() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air = CompactMembershipAir::new(trace.fixed_depth(), AirPublicInputs::from_trace(&trace));
    let mut rows = trace.rows().to_vec();
    rows[1].nullifier_bind_absorb_s2 = rows[1].nullifier_bind_absorb_s2.add_mod(fe(1));
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert_eq!(
        air.validate_transition_constraints(&tampered).unwrap_err(),
        AirValidationError::NullifierBindAbsorbS2Mismatch { row: 1 }
    );
}

#[test]
fn test_docs_trace_and_code_remain_consistent_after_nullifier_second_stage_deepening() {
    let baseline = fs::read_to_string("docs/crypto/air_trace_baseline.toml").unwrap();
    let names = zk_membership_stark::air::TraceColumn::ordered_names();

    for name in names {
        assert!(
            baseline.contains(&format!("name = \"{name}\"")),
            "baseline TOML missing trace column {name}"
        );
    }
    assert!(baseline.contains("nullifier_bind_absorb_s2 = nullifier_bind_mid_h1 + action_tag"));
}
