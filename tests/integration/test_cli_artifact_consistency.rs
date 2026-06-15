use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

fn cli_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_zk-membership-stark"))
}

fn run_cli(args: &[&str], expect_success: bool) {
    let status = Command::new(cli_bin())
        .args(args)
        .status()
        .expect("CLI command should start");
    assert_eq!(
        status.success(),
        expect_success,
        "unexpected CLI status for {args:?}"
    );
}

fn read_json(path: &Path) -> Value {
    fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()))
        .parse()
        .unwrap_or_else(|err| panic!("failed to parse {}: {err}", path.display()))
}

#[test]
fn test_artifacts_are_self_consistent_for_real_and_fake_runs() {
    let real = TempDir::new().unwrap();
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

    let fake = TempDir::new().unwrap();
    run_cli(
        &[
            "prove-and-verify",
            "--fixture",
            "fake-member-wrong-root",
            "--output-dir",
            fake.path().to_str().unwrap(),
        ],
        false,
    );

    for dir in [real.path(), fake.path()] {
        let public_inputs = read_json(&dir.join("public_inputs.json"));
        let timings = read_json(&dir.join("timings.json"));
        let summary = read_json(&dir.join("run_summary.json"));
        let proof_bytes = fs::metadata(dir.join("proof.bin")).unwrap().len();

        assert_eq!(summary["fixture"], public_inputs["fixture"]);
        assert_eq!(summary["proof_bytes"].as_u64().unwrap(), proof_bytes);
        assert_eq!(summary["timings_file"], "timings.json");
        assert_eq!(timings["includes_compile_time"], false);
    }
}

#[test]
fn test_public_input_artifact_tracks_selected_fixture() {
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

    let public_inputs = read_json(&temp.path().join("public_inputs.json"));
    let verification = read_json(&temp.path().join("verification.json"));
    let summary = read_json(&temp.path().join("run_summary.json"));

    assert_eq!(public_inputs["fixture"], "fake-member-wrong-root");
    assert_eq!(verification["fixture"], "fake-member-wrong-root");
    assert_eq!(summary["fixture"], "fake-member-wrong-root");
}

#[test]
fn test_error_artifact_is_consistent_with_failed_summary() {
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

    let error = read_json(&temp.path().join("error.json"));
    let summary = read_json(&temp.path().join("run_summary.json"));

    assert_eq!(summary["error_file"], "error.json");
    assert_eq!(summary["error_kind"], error["kind"]);
    assert_eq!(summary["error_message"], error["message"]);
}

#[test]
fn test_environment_json_is_written_for_prove_and_verify() {
    let temp = TempDir::new().unwrap();
    run_cli(
        &["prove", "--output-dir", temp.path().to_str().unwrap()],
        true,
    );
    assert!(temp.path().join("environment.json").is_file());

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
    let environment = read_json(&temp.path().join("environment.json"));
    assert!(environment["rustc_version"].as_str().is_some());
    assert!(environment["cargo_version"].as_str().is_some());
    assert_eq!(environment["compile_time_included"], false);
    assert_eq!(environment["winterfell_version"], "0.8.3");
}

#[test]
fn test_timings_json_contains_microsecond_and_nanosecond_fields() {
    let temp = TempDir::new().unwrap();
    run_cli(
        &[
            "prove-and-verify",
            "--output-dir",
            temp.path().to_str().unwrap(),
        ],
        true,
    );

    let timings = read_json(&temp.path().join("timings.json"));
    for field in [
        "proof_generation_us",
        "proof_generation_ns",
        "verification_us",
        "verification_ns",
        "total_us",
        "total_ns",
        "timer_resolution_note",
    ] {
        assert!(timings.get(field).is_some(), "missing {field}");
    }
    assert!(timings["verification_us"].as_u64().unwrap() > 0);
    assert!(timings["verification_ns"].as_u64().unwrap() > 0);
}

#[test]
fn test_timing_ms_fields_are_preserved_for_backward_compatibility() {
    let temp = TempDir::new().unwrap();
    run_cli(
        &[
            "prove-and-verify",
            "--output-dir",
            temp.path().to_str().unwrap(),
        ],
        true,
    );

    let timings = read_json(&temp.path().join("timings.json"));
    for field in [
        "proof_generation_ms",
        "verification_ms",
        "total_ms",
        "includes_compile_time",
    ] {
        assert!(timings.get(field).is_some(), "missing {field}");
    }
}
