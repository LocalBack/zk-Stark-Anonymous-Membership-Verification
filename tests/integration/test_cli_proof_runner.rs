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

fn run_cli(args: &[&str]) {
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
fn test_cli_prove_command_generates_proof_artifacts() {
    let temp = TempDir::new().unwrap();
    run_cli(&["prove", "--output-dir", temp.path().to_str().unwrap()]);

    assert!(temp.path().join("proof.bin").is_file());
    assert!(temp.path().join("public_inputs.json").is_file());
    assert!(temp.path().join("timings.json").is_file());
    assert!(temp.path().join("run_summary.json").is_file());
    assert!(fs::metadata(temp.path().join("proof.bin")).unwrap().len() > 0);
}

#[test]
fn test_cli_prove_and_verify_command_saves_all_expected_files() {
    let temp = TempDir::new().unwrap();
    run_cli(&[
        "prove-and-verify",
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
fn test_timings_file_contains_proof_and_verify_durations() {
    let temp = TempDir::new().unwrap();
    run_cli(&[
        "prove-and-verify",
        "--output-dir",
        temp.path().to_str().unwrap(),
    ]);

    let timings = read_json(&temp.path().join("timings.json"));
    assert!(timings["proof_generation_ms"].as_u64().is_some());
    assert!(timings["verification_ms"].as_u64().is_some());
    assert!(timings["total_ms"].as_u64().is_some());
    assert_eq!(timings["includes_compile_time"], false);
}

#[test]
fn test_verification_json_reports_success_for_canonical_fixture() {
    let temp = TempDir::new().unwrap();
    run_cli(&[
        "prove-and-verify",
        "--output-dir",
        temp.path().to_str().unwrap(),
    ]);

    let verification = read_json(&temp.path().join("verification.json"));
    assert_eq!(verification["fixture"], "canonical");
    assert_eq!(verification["success"], true);
    assert_eq!(verification["status"], "verified");
}

#[test]
fn test_run_summary_json_is_created() {
    let temp = TempDir::new().unwrap();
    run_cli(&["prove", "--output-dir", temp.path().to_str().unwrap()]);

    let summary = read_json(&temp.path().join("run_summary.json"));
    assert_eq!(summary["command"], "prove");
    assert_eq!(summary["fixture"], "canonical");
    assert_eq!(summary["benchmark_ready"], false);
    assert!(summary["proof_bytes"].as_u64().unwrap() > 0);
}

#[test]
fn test_cli_output_dir_override_works() {
    let temp = TempDir::new().unwrap();
    let custom = temp.path().join("custom-artifacts");
    run_cli(&["prove", "--output-dir", custom.to_str().unwrap()]);

    assert!(custom.join("proof.bin").is_file());
    assert!(custom.join("public_inputs.json").is_file());
}

#[test]
fn test_compact_statement_scope_remains_unchanged() {
    assert_eq!(
        CompactMembershipAir::statement_relations(),
        ["membership", "nullifier", "freshness"]
    );
}

#[test]
fn test_cli_layer_does_not_claim_benchmark_readiness() {
    let temp = TempDir::new().unwrap();
    run_cli(&[
        "prove-and-verify",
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
fn test_end_to_end_cli_prove_and_verify_succeeds() {
    let temp = TempDir::new().unwrap();
    run_cli(&[
        "prove-and-verify",
        "--output-dir",
        temp.path().to_str().unwrap(),
    ]);

    let verification = read_json(&temp.path().join("verification.json"));
    assert_eq!(verification["success"], true);
}
