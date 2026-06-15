use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;
use tempfile::TempDir;
use zk_membership_stark::prover::PROVING_PATH_NOTICE;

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
fn test_report_single_success_run_prints_expected_summary() {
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

    let output = run_cli(
        &["report", "--input-dir", temp.path().to_str().unwrap()],
        true,
    );
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(stdout.contains("fixture: canonical"));
    assert!(stdout.contains("overall_status: success"));
    assert!(stdout.contains("proof_generation_success: true"));
    assert!(stdout.contains("verification_success: true"));
    assert!(stdout.contains("benchmark_ready: false"));
}

#[test]
fn test_report_single_generation_fail_run_prints_expected_summary() {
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

    let output = run_cli(
        &["report", "--input-dir", temp.path().to_str().unwrap()],
        true,
    );
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(stdout.contains("fixture: fake-member-invalid"));
    assert!(stdout.contains("overall_status: failed"));
    assert!(stdout.contains("proof_generation_success: false"));
    assert!(stdout.contains("verification_success: n/a"));
    assert!(stdout.contains("failure_stage: proof_generation"));
}

#[test]
fn test_report_single_verify_fail_run_prints_expected_summary() {
    let temp = TempDir::new().unwrap();
    run_cli(
        &[
            "prove-and-verify",
            "--fixture",
            "fake-member-wrong-root",
            "--output-dir",
            temp.path().to_str().unwrap(),
        ],
        false,
    );

    let output = run_cli(
        &["report", "--input-dir", temp.path().to_str().unwrap()],
        true,
    );
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(stdout.contains("fixture: fake-member-wrong-root"));
    assert!(stdout.contains("overall_status: failed"));
    assert!(stdout.contains("proof_generation_success: true"));
    assert!(stdout.contains("verification_success: false"));
    assert!(stdout.contains("failure_stage: verification"));
}

#[test]
fn test_existing_prove_verify_commands_still_work() {
    let temp = TempDir::new().unwrap();
    run_cli(
        &["prove", "--output-dir", temp.path().to_str().unwrap()],
        true,
    );
    run_cli(
        &[
            "verify",
            "--input-dir",
            temp.path().to_str().unwrap(),
            "--output-dir",
            temp.path().to_str().unwrap(),
        ],
        true,
    );

    let verification = read_json(&temp.path().join("verification.json"));
    assert_eq!(verification["success"], true);
}

#[test]
fn test_sprint17_does_not_claim_benchmark_readiness() {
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

    let output = run_cli(
        &["report", "--input-dir", temp.path().to_str().unwrap()],
        true,
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("benchmark_ready: false"));
    assert!(stdout.contains(PROVING_PATH_NOTICE));
}

#[test]
fn test_report_over_real_fake_runs_succeeds() {
    let real = TempDir::new().unwrap();
    let fake = TempDir::new().unwrap();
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
            fake.path().to_str().unwrap(),
        ],
        false,
    );

    run_cli(
        &[
            "report",
            "--compare",
            real.path().to_str().unwrap(),
            fake.path().to_str().unwrap(),
        ],
        true,
    );
}

#[test]
fn test_existing_report_command_still_handles_old_and_new_timing_schema() {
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

    run_cli(
        &["report", "--input-dir", temp.path().to_str().unwrap()],
        true,
    );

    let timings_path = temp.path().join("timings.json");
    let mut timings = read_json(&timings_path);
    for field in [
        "proof_generation_us",
        "proof_generation_ns",
        "verification_us",
        "verification_ns",
        "total_us",
        "total_ns",
        "timer_resolution_note",
    ] {
        timings.as_object_mut().unwrap().remove(field);
    }
    let mut summary = read_json(&temp.path().join("run_summary.json"));
    summary.as_object_mut().unwrap().remove("environment_file");
    fs::write(
        &timings_path,
        serde_json::to_string_pretty(&timings).unwrap(),
    )
    .unwrap();
    fs::write(
        temp.path().join("run_summary.json"),
        serde_json::to_string_pretty(&summary).unwrap(),
    )
    .unwrap();

    let output = run_cli(
        &["report", "--input-dir", temp.path().to_str().unwrap()],
        true,
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("total_ns: n/a"));
}
