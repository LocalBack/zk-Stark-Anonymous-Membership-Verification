use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;
use tempfile::TempDir;
use zk_membership_stark::air::CompactMembershipAir;

fn cli_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_zk-membership-stark"))
}

fn run_cli(args: &[&str], expect_success: bool) -> Output {
    let output = Command::new(cli_bin())
        .args(args)
        .output()
        .expect("CLI command should start");
    assert_eq!(
        output.status.success(),
        expect_success,
        "unexpected CLI status for {args:?}; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn read_json(path: &Path) -> Value {
    fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()))
        .parse()
        .unwrap_or_else(|err| panic!("failed to parse {}: {err}", path.display()))
}

#[test]
fn test_repeat_command_creates_multiple_run_directories() {
    let temp = TempDir::new().unwrap();
    run_cli(
        &[
            "repeat",
            "--fixture",
            "canonical",
            "--runs",
            "3",
            "--output-dir",
            temp.path().to_str().unwrap(),
        ],
        true,
    );

    for run in ["run_001", "run_002", "run_003"] {
        assert!(temp.path().join(run).is_dir(), "missing {run}");
    }
}

#[test]
fn test_repeat_runs_preserve_existing_artifact_structure() {
    let temp = TempDir::new().unwrap();
    run_cli(
        &[
            "repeat",
            "--fixture",
            "canonical",
            "--runs",
            "2",
            "--output-dir",
            temp.path().to_str().unwrap(),
        ],
        true,
    );

    for run in ["run_001", "run_002"] {
        for file in [
            "proof.bin",
            "public_inputs.json",
            "verification.json",
            "timings.json",
            "run_summary.json",
        ] {
            assert!(
                temp.path().join(run).join(file).is_file(),
                "missing {run}/{file}"
            );
        }
    }
}

#[test]
fn test_repeat_command_handles_successful_runs_correctly() {
    let temp = TempDir::new().unwrap();
    run_cli(
        &[
            "repeat",
            "--fixture",
            "canonical",
            "--runs",
            "2",
            "--output-dir",
            temp.path().to_str().unwrap(),
        ],
        true,
    );

    let aggregate = read_json(&temp.path().join("aggregate.json"));
    assert_eq!(aggregate["fixture"], "canonical");
    assert_eq!(aggregate["runs_requested"], 2);
    assert_eq!(aggregate["runs_completed"], 2);
    assert_eq!(aggregate["success_count"], 2);
    assert_eq!(aggregate["failure_count"], 0);
}

#[test]
fn test_repeat_command_records_failures_if_they_occur() {
    let temp = TempDir::new().unwrap();
    run_cli(
        &[
            "repeat",
            "--fixture",
            "fake-member-invalid",
            "--runs",
            "2",
            "--output-dir",
            temp.path().to_str().unwrap(),
        ],
        true,
    );

    let aggregate = read_json(&temp.path().join("aggregate.json"));
    assert_eq!(aggregate["fixture"], "fake-member-invalid");
    assert_eq!(aggregate["runs_requested"], 2);
    assert_eq!(aggregate["runs_completed"], 2);
    assert_eq!(aggregate["success_count"], 0);
    assert_eq!(aggregate["failure_count"], 2);
    assert_eq!(
        aggregate["run_results"][0]["failure_stage"],
        "proof_generation"
    );
}

#[test]
fn test_existing_cli_commands_still_work() {
    let temp = TempDir::new().unwrap();
    run_cli(
        &[
            "prove-and-verify",
            "--output-dir",
            temp.path().to_str().unwrap(),
        ],
        true,
    );
    run_cli(
        &["report", "--input-dir", temp.path().to_str().unwrap()],
        true,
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
fn test_repeat_canonical_runs_succeed() {
    let temp = TempDir::new().unwrap();
    let output = run_cli(
        &[
            "repeat",
            "--fixture",
            "canonical",
            "--runs",
            "2",
            "--output-dir",
            temp.path().to_str().unwrap(),
        ],
        true,
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("repeat complete"));
    assert!(stdout.contains("success_count: 2"));
}
