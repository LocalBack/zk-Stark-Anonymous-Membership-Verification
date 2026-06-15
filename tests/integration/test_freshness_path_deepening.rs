use std::fs;
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;
use zk_membership_stark::air::{AirPublicInputs, AirValidationError, CompactMembershipAir};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::prover::{CompactMembershipFixture, CompactMembershipProver};
use zk_membership_stark::trace::TraceTable;
use zk_membership_stark::verifier::{CompactMembershipVerifier, CompactVerificationStatus};

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

fn cli_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_zk-membership-stark"))
}

#[test]
fn test_end_to_end_valid_flow_still_succeeds_after_freshness_path_deepening() {
    let artifact = CompactMembershipProver::prove_fixture(&CompactMembershipFixture::canonical())
        .expect("canonical fixture must still prove");

    assert_eq!(
        CompactMembershipVerifier::verify_status(artifact.proof, artifact.public_inputs),
        CompactVerificationStatus::Verified
    );
}

#[test]
fn test_freshness_internal_tamper_fails() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air = CompactMembershipAir::new(trace.fixed_depth(), AirPublicInputs::from_trace(&trace));
    let mut rows = trace.rows().to_vec();
    rows[trace.fixed_depth() + 2].freshness_bind_mid_state = rows[trace.fixed_depth() + 2]
        .freshness_bind_mid_state
        .add_mod(fe(1));
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    assert_eq!(
        air.validate_transition_constraints(&tampered).unwrap_err(),
        AirValidationError::FreshnessBindMidStateMismatch {
            row: trace.fixed_depth() + 2
        }
    );
}

#[test]
fn test_cli_prove_and_verify_still_succeeds_after_freshness_deepening() {
    let temp = TempDir::new().unwrap();
    let status = Command::new(cli_bin())
        .args(["prove-and-verify", "--output-dir"])
        .arg(temp.path())
        .status()
        .expect("CLI should start");

    assert!(status.success());
    let verification: Value =
        serde_json::from_str(&fs::read_to_string(temp.path().join("verification.json")).unwrap())
            .unwrap();
    assert_eq!(verification["success"], true);
}

#[test]
fn test_cli_public_inputs_artifact_remains_consistent_if_new_fields_are_added() {
    let temp = TempDir::new().unwrap();
    let status = Command::new(cli_bin())
        .args(["prove-and-verify", "--output-dir"])
        .arg(temp.path())
        .status()
        .expect("CLI should start");
    assert!(status.success());

    let public_inputs: Value =
        serde_json::from_str(&fs::read_to_string(temp.path().join("public_inputs.json")).unwrap())
            .unwrap();
    assert!(public_inputs["freshness_bind_absorb_s1"].as_u64().is_some());
    assert!(public_inputs["freshness_bind_mid_state"].as_u64().is_some());
    assert_eq!(public_inputs["fixture"], "canonical");
}

#[test]
fn test_docs_trace_and_code_remain_consistent_after_freshness_deepening() {
    let baseline = fs::read_to_string("docs/crypto/air_trace_baseline.toml").unwrap();

    for name in zk_membership_stark::air::TraceColumn::ordered_names() {
        assert!(
            baseline.contains(&format!("name = \"{name}\"")),
            "baseline TOML missing trace column {name}"
        );
    }
    assert!(
        baseline.contains("freshness_bind_absorb_s1 = merkle_root + FRESHNESS_BIND_INPUT_COUNT")
    );
}
