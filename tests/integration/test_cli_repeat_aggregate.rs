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

#[test]
fn test_repeat_command_writes_aggregate_json() {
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

    assert!(temp.path().join("aggregate.json").is_file());
}

#[test]
fn test_aggregate_json_contains_required_summary_fields() {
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

    let aggregate = read_json(&temp.path().join("aggregate.json"));
    for field in [
        "schema_version",
        "fixture",
        "mode",
        "runs_requested",
        "runs_completed",
        "success_count",
        "failure_count",
        "includes_compile_time",
        "proof_generation_ms_min",
        "proof_generation_ms_max",
        "proof_generation_ms_avg",
        "proof_generation_ms_median",
        "verification_ms_min",
        "verification_ms_max",
        "verification_ms_avg",
        "verification_ms_median",
        "total_ms_min",
        "total_ms_max",
        "total_ms_avg",
        "total_ms_median",
        "proof_bytes_min",
        "proof_bytes_max",
        "proof_bytes_avg",
        "notice",
        "run_results",
    ] {
        assert!(aggregate.get(field).is_some(), "missing {field}");
    }
}

#[test]
fn test_no_benchmark_ready_claim_is_introduced() {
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
    assert_eq!(aggregate["benchmark_ready"], false);
    assert_eq!(
        aggregate["notice"],
        "baseline repeated operational measurement, not formal benchmarking"
    );
}

#[test]
fn test_repeat_aggregate_matches_per_run_artifacts() {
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
    let run_001 = read_json(&temp.path().join("run_001").join("run_summary.json"));
    let run_002 = read_json(&temp.path().join("run_002").join("run_summary.json"));

    let expected_min = run_001["proof_bytes"]
        .as_u64()
        .unwrap()
        .min(run_002["proof_bytes"].as_u64().unwrap());
    let expected_max = run_001["proof_bytes"]
        .as_u64()
        .unwrap()
        .max(run_002["proof_bytes"].as_u64().unwrap());

    assert_eq!(aggregate["proof_bytes_min"], expected_min);
    assert_eq!(aggregate["proof_bytes_max"], expected_max);
    assert_eq!(
        aggregate["run_results"][0]["artifact_dir"],
        temp.path().join("run_001").display().to_string()
    );
}

#[test]
fn test_report_can_read_repeat_run_outputs_if_applicable() {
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

    run_cli(
        &[
            "report",
            "--compare",
            temp.path().join("run_001").to_str().unwrap(),
            temp.path().join("run_002").to_str().unwrap(),
        ],
        true,
    );
}

#[test]
fn test_repeat_aggregate_contains_high_resolution_timing_fields() {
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
    for unit in ["us", "ns"] {
        for stage in ["proof_generation", "verification", "total"] {
            for statistic in ["min", "max", "avg", "median"] {
                let field = format!("{stage}_{unit}_{statistic}");
                assert!(aggregate.get(&field).is_some(), "missing {field}");
            }
        }
    }
    assert_eq!(aggregate["benchmark_ready"], false);
    assert!(temp.path().join("environment.json").is_file());
}
