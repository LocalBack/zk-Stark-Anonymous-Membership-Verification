use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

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
fn test_cli_verify_command_verifies_saved_proof() {
    let temp = TempDir::new().unwrap();
    run_cli(&["prove", "--output-dir", temp.path().to_str().unwrap()]);
    run_cli(&[
        "verify",
        "--input-dir",
        temp.path().to_str().unwrap(),
        "--output-dir",
        temp.path().to_str().unwrap(),
    ]);

    let verification = read_json(&temp.path().join("verification.json"));
    assert_eq!(verification["success"], true);
    assert_eq!(verification["status"], "verified");
}

#[test]
fn test_saved_proof_can_be_verified_from_disk() {
    let temp = TempDir::new().unwrap();
    run_cli(&[
        "prove-and-verify",
        "--output-dir",
        temp.path().to_str().unwrap(),
    ]);
    run_cli(&[
        "verify",
        "--input-dir",
        temp.path().to_str().unwrap(),
        "--output-dir",
        temp.path().to_str().unwrap(),
    ]);

    assert_eq!(
        read_json(&temp.path().join("verification.json"))["success"],
        true
    );
}

#[test]
fn test_artifact_files_are_consistent_with_each_other() {
    let temp = TempDir::new().unwrap();
    run_cli(&[
        "prove-and-verify",
        "--output-dir",
        temp.path().to_str().unwrap(),
    ]);

    let proof_bytes = fs::metadata(temp.path().join("proof.bin")).unwrap().len();
    let public_inputs = read_json(&temp.path().join("public_inputs.json"));
    let timings = read_json(&temp.path().join("timings.json"));
    let summary = read_json(&temp.path().join("run_summary.json"));

    assert_eq!(summary["proof_bytes"].as_u64().unwrap(), proof_bytes);
    assert_eq!(summary["fixture"], public_inputs["fixture"]);
    assert_eq!(summary["timings_file"], "timings.json");
    assert_eq!(timings["includes_compile_time"], false);
}
