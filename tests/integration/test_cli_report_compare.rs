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

fn make_runs() -> (TempDir, TempDir, TempDir) {
    let real = TempDir::new().unwrap();
    let generation_fail = TempDir::new().unwrap();
    let verify_fail = TempDir::new().unwrap();

    run_cli(
        &[
            "prove-and-verify",
            "--fixture",
            "canonical",
            "--output-dir",
            real.path().to_str().unwrap(),
        ],
        true,
    );
    run_cli(
        &[
            "prove-and-verify",
            "--fixture",
            "fake-member-invalid",
            "--output-dir",
            generation_fail.path().to_str().unwrap(),
        ],
        false,
    );
    run_cli(
        &[
            "prove-and-verify",
            "--fixture",
            "fake-member-wrong-root",
            "--output-dir",
            verify_fail.path().to_str().unwrap(),
        ],
        false,
    );

    (real, generation_fail, verify_fail)
}

#[test]
fn test_report_compare_multiple_runs_prints_comparison_table() {
    let (real, generation_fail, verify_fail) = make_runs();
    let output = run_cli(
        &[
            "report",
            "--compare",
            real.path().to_str().unwrap(),
            generation_fail.path().to_str().unwrap(),
            verify_fail.path().to_str().unwrap(),
        ],
        true,
    );
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(stdout.contains("fixture"));
    assert!(stdout.contains("overall_status"));
    assert!(stdout.contains("canonical"));
    assert!(stdout.contains("fake-member-invalid"));
    assert!(stdout.contains("fake-member-wrong-root"));
}

#[test]
fn test_report_can_export_consolidated_json() {
    let (real, generation_fail, verify_fail) = make_runs();
    let output = TempDir::new().unwrap();
    let report_path = output.path().join("report.json");

    run_cli(
        &[
            "report",
            "--compare",
            real.path().to_str().unwrap(),
            generation_fail.path().to_str().unwrap(),
            verify_fail.path().to_str().unwrap(),
            "--output-file",
            report_path.to_str().unwrap(),
        ],
        true,
    );

    let report = read_json(&report_path);
    let runs = report["runs"].as_array().unwrap();
    assert_eq!(report["schema_version"], "compact-membership-cli-v1");
    assert_eq!(report["benchmark_ready"], false);
    assert_eq!(runs.len(), 3);
    assert_eq!(runs[0]["fixture"], "canonical");
    assert_eq!(runs[1]["fixture"], "fake-member-invalid");
    assert_eq!(runs[2]["fixture"], "fake-member-wrong-root");
}

#[test]
fn test_report_compare_real_and_fake_runs_succeeds() {
    let (real, generation_fail, _) = make_runs();
    let output = run_cli(
        &[
            "report",
            "--compare",
            real.path().to_str().unwrap(),
            generation_fail.path().to_str().unwrap(),
        ],
        true,
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("canonical"));
    assert!(stdout.contains("fake-member-invalid"));
}

#[test]
fn test_report_json_matches_artifact_contents() {
    let (real, generation_fail, _) = make_runs();
    let output = TempDir::new().unwrap();
    let report_path = output.path().join("report.json");

    run_cli(
        &[
            "report",
            "--compare",
            real.path().to_str().unwrap(),
            generation_fail.path().to_str().unwrap(),
            "--output-file",
            report_path.to_str().unwrap(),
        ],
        true,
    );

    let report = read_json(&report_path);
    let real_summary = read_json(&real.path().join("run_summary.json"));
    let fake_summary = read_json(&generation_fail.path().join("run_summary.json"));

    assert_eq!(report["runs"][0]["fixture"], real_summary["fixture"]);
    assert_eq!(
        report["runs"][0]["proof_bytes"],
        real_summary["proof_bytes"]
    );
    assert_eq!(report["runs"][1]["fixture"], fake_summary["fixture"]);
    assert_eq!(
        report["runs"][1]["failure_stage"],
        fake_summary["failure_stage"]
    );
}
