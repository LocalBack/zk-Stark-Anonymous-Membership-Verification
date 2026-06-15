use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;
use zk_membership_stark::air::CompactMembershipAir;
use zk_membership_stark::prover::PROVING_PATH_NOTICE;

fn cli_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_zk-membership-stark"))
}

fn run_cli_success(args: &[&str]) {
    let status = Command::new(cli_bin())
        .args(args)
        .status()
        .expect("CLI command should start");
    assert!(status.success(), "CLI command failed: {args:?}");
}

fn read_json(path: &Path) -> Value {
    fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()))
        .parse()
        .unwrap_or_else(|err| panic!("failed to parse {}: {err}", path.display()))
}

#[test]
fn test_cli_real_member_prove_and_verify_succeeds() {
    let temp = TempDir::new().unwrap();
    run_cli_success(&[
        "prove-and-verify",
        "--fixture",
        "canonical",
        "--output-dir",
        temp.path().to_str().unwrap(),
    ]);

    let verification = read_json(&temp.path().join("verification.json"));
    let summary = read_json(&temp.path().join("run_summary.json"));

    assert_eq!(verification["success"], true);
    assert_eq!(verification["status"], "verified");
    assert_eq!(summary["overall_status"], "success");
    assert_eq!(summary["proof_generation_success"], true);
    assert_eq!(summary["verification_success"], true);
}

#[test]
fn test_successful_run_writes_proof_and_json_artifacts() {
    let temp = TempDir::new().unwrap();
    run_cli_success(&[
        "prove-and-verify",
        "--fixture",
        "canonical",
        "--output-dir",
        temp.path().to_str().unwrap(),
    ]);

    for file in [
        "proof.bin",
        "public_inputs.json",
        "verification.json",
        "timings.json",
        "run_summary.json",
    ] {
        assert!(temp.path().join(file).is_file(), "missing artifact {file}");
    }
}

#[test]
fn test_timings_json_contains_required_fields() {
    let temp = TempDir::new().unwrap();
    run_cli_success(&[
        "prove-and-verify",
        "--fixture",
        "canonical",
        "--output-dir",
        temp.path().to_str().unwrap(),
    ]);

    let timings = read_json(&temp.path().join("timings.json"));
    assert!(timings["proof_generation_ms"].as_u64().is_some());
    assert!(timings["verification_ms"].as_u64().is_some());
    assert!(timings["total_ms"].as_u64().is_some());
    assert_eq!(timings["includes_compile_time"], false);
    assert_eq!(timings["failure_stage"], Value::Null);
}

#[test]
fn test_proof_size_is_recorded_for_successful_runs() {
    let temp = TempDir::new().unwrap();
    run_cli_success(&[
        "prove-and-verify",
        "--fixture",
        "canonical",
        "--output-dir",
        temp.path().to_str().unwrap(),
    ]);

    let proof_bytes = fs::metadata(temp.path().join("proof.bin")).unwrap().len();
    let summary = read_json(&temp.path().join("run_summary.json"));
    assert!(proof_bytes > 0);
    assert_eq!(summary["proof_bytes"].as_u64().unwrap(), proof_bytes);
}

#[test]
fn test_compact_statement_scope_remains_unchanged() {
    assert_eq!(
        CompactMembershipAir::statement_relations(),
        ["membership", "nullifier", "freshness"]
    );
}

#[test]
fn test_sprint16_does_not_claim_full_benchmark_readiness() {
    let temp = TempDir::new().unwrap();
    run_cli_success(&[
        "prove-and-verify",
        "--fixture",
        "canonical",
        "--output-dir",
        temp.path().to_str().unwrap(),
    ]);

    let summary = read_json(&temp.path().join("run_summary.json"));
    assert_eq!(summary["benchmark_ready"], false);
    assert_eq!(summary["notice"], PROVING_PATH_NOTICE);
    assert!(summary["notice"]
        .as_str()
        .unwrap()
        .contains("no performance claim"));
}

#[test]
fn test_real_member_flow_end_to_end_succeeds() {
    let temp = TempDir::new().unwrap();
    run_cli_success(&[
        "prove-and-verify",
        "--fixture",
        "canonical",
        "--output-dir",
        temp.path().to_str().unwrap(),
    ]);

    let summary = read_json(&temp.path().join("run_summary.json"));
    assert_eq!(summary["fixture"], "canonical");
    assert_eq!(summary["failure_stage"], Value::Null);
    assert_eq!(summary["overall_status"], "success");
}
