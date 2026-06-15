use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

fn cli_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_zk-membership-stark"))
}

fn run_cli_failure(args: &[&str]) {
    let status = Command::new(cli_bin())
        .args(args)
        .status()
        .expect("CLI command should start");
    assert!(
        !status.success(),
        "CLI command unexpectedly succeeded: {args:?}"
    );
}

fn read_json(path: &Path) -> Value {
    fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()))
        .parse()
        .unwrap_or_else(|err| panic!("failed to parse {}: {err}", path.display()))
}

#[test]
fn test_cli_fake_member_invalid_fixture_fails_cleanly() {
    let temp = TempDir::new().unwrap();
    run_cli_failure(&[
        "prove-and-verify",
        "--fixture",
        "fake-member-invalid",
        "--output-dir",
        temp.path().to_str().unwrap(),
    ]);

    let error = read_json(&temp.path().join("error.json"));
    let timings = read_json(&temp.path().join("timings.json"));
    let summary = read_json(&temp.path().join("run_summary.json"));

    assert_eq!(error["fixture"], "fake-member-invalid");
    assert_eq!(error["stage"], "proof_generation");
    assert_eq!(summary["overall_status"], "failed");
    assert_eq!(summary["proof_generation_success"], false);
    assert_eq!(summary["verification_success"], Value::Null);
    assert_eq!(summary["failure_stage"], "proof_generation");
    assert_eq!(timings["failure_stage"], "proof_generation");
    assert!(timings["total_ms"].as_u64().is_some());
}

#[test]
fn test_cli_fake_member_wrong_root_fixture_fails_verification() {
    let temp = TempDir::new().unwrap();
    run_cli_failure(&[
        "prove-and-verify",
        "--fixture",
        "fake-member-wrong-root",
        "--output-dir",
        temp.path().to_str().unwrap(),
    ]);

    let verification = read_json(&temp.path().join("verification.json"));
    let error = read_json(&temp.path().join("error.json"));
    let summary = read_json(&temp.path().join("run_summary.json"));

    assert!(temp.path().join("proof.bin").is_file());
    assert_eq!(verification["fixture"], "fake-member-wrong-root");
    assert_eq!(verification["success"], false);
    assert_eq!(verification["status"], "rejected");
    assert_eq!(error["stage"], "verification");
    assert_eq!(summary["proof_generation_success"], true);
    assert_eq!(summary["verification_success"], false);
    assert_eq!(summary["failure_stage"], "verification");
}

#[test]
fn test_failed_run_writes_summary_and_error_artifacts() {
    let temp = TempDir::new().unwrap();
    run_cli_failure(&[
        "prove",
        "--fixture",
        "fake-member-invalid",
        "--output-dir",
        temp.path().to_str().unwrap(),
    ]);

    assert!(temp.path().join("error.json").is_file());
    assert!(temp.path().join("timings.json").is_file());
    assert!(temp.path().join("run_summary.json").is_file());
    assert!(!temp.path().join("proof.bin").exists());
}

#[test]
fn test_run_summary_distinguishes_generation_and_verification_status() {
    let generation_fail = TempDir::new().unwrap();
    run_cli_failure(&[
        "prove-and-verify",
        "--fixture",
        "fake-member-invalid",
        "--output-dir",
        generation_fail.path().to_str().unwrap(),
    ]);

    let verify_fail = TempDir::new().unwrap();
    run_cli_failure(&[
        "prove-and-verify",
        "--fixture",
        "fake-member-wrong-root",
        "--output-dir",
        verify_fail.path().to_str().unwrap(),
    ]);

    let generation_summary = read_json(&generation_fail.path().join("run_summary.json"));
    let verification_summary = read_json(&verify_fail.path().join("run_summary.json"));

    assert_eq!(generation_summary["proof_generation_success"], false);
    assert_eq!(generation_summary["verification_success"], Value::Null);
    assert_eq!(verification_summary["proof_generation_success"], true);
    assert_eq!(verification_summary["verification_success"], false);
}

#[test]
fn test_fake_member_generation_or_verification_failure_is_observed() {
    let temp = TempDir::new().unwrap();
    run_cli_failure(&[
        "prove-and-verify",
        "--fixture",
        "fake-member-wrong-root",
        "--output-dir",
        temp.path().to_str().unwrap(),
    ]);

    let summary = read_json(&temp.path().join("run_summary.json"));
    assert_eq!(summary["overall_status"], "failed");
    assert!(summary["error_message"].as_str().unwrap().len() > 0);
}
