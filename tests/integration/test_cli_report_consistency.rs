use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;
use tempfile::TempDir;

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

fn write_json(path: &Path, value: &Value) {
    fs::write(
        path,
        format!("{}\n", serde_json::to_string_pretty(value).unwrap()),
    )
    .unwrap();
}

#[test]
fn test_report_detects_missing_expected_artifact_in_success_run() {
    let temp = TempDir::new().unwrap();
    run_cli(
        &[
            "prove-and-verify",
            "--fixture",
            "canonical",
            "--output-dir",
            temp.path().to_str().unwrap(),
        ],
        true,
    );
    fs::remove_file(temp.path().join("proof.bin")).unwrap();

    let output = run_cli(
        &["report", "--input-dir", temp.path().to_str().unwrap()],
        false,
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("proof.bin"));
    assert!(stderr.contains("missing"));
}

#[test]
fn test_report_detects_inconsistent_status_fields() {
    let temp = TempDir::new().unwrap();
    run_cli(
        &[
            "prove-and-verify",
            "--fixture",
            "canonical",
            "--output-dir",
            temp.path().to_str().unwrap(),
        ],
        true,
    );

    let mut summary = read_json(&temp.path().join("run_summary.json"));
    summary["overall_status"] = Value::String("success".to_owned());
    summary["verification_success"] = Value::Bool(false);
    write_json(&temp.path().join("run_summary.json"), &summary);

    let output = run_cli(
        &["report", "--input-dir", temp.path().to_str().unwrap()],
        false,
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("inconsistent"));
    assert!(stderr.contains("verification_success"));
}

#[test]
fn test_report_handles_failure_runs_without_proof_bin() {
    let temp = TempDir::new().unwrap();
    run_cli(
        &[
            "prove-and-verify",
            "--fixture",
            "fake-member-invalid",
            "--output-dir",
            temp.path().to_str().unwrap(),
        ],
        false,
    );
    assert!(!temp.path().join("proof.bin").exists());

    let output = run_cli(
        &["report", "--input-dir", temp.path().to_str().unwrap()],
        true,
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("fixture: fake-member-invalid"));
    assert!(stdout.contains("proof_bytes: 0"));
}

#[test]
fn test_report_rejects_malformed_json() {
    let temp = TempDir::new().unwrap();
    fs::write(temp.path().join("run_summary.json"), "{not-json").unwrap();

    let output = run_cli(
        &["report", "--input-dir", temp.path().to_str().unwrap()],
        false,
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("run_summary.json"));
    assert!(stderr.contains("JSON"));
}
