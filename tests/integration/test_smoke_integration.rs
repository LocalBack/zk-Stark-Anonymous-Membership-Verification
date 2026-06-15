use std::process::Command;
use zk_membership_stark::config::load_profile;

#[test]
fn test_smoke_config_loader_integration() {
    let profile = load_profile("configs/baseline-96bit.toml").unwrap();
    assert!(profile.query_count > 0);
    assert!(profile.blowup_factor > 0);
    assert!(profile.fri_folding_factor > 0);
}

#[test]
fn test_smoke_test_scripts_can_run() {
    let status = Command::new("bash")
        .arg("scripts/check_docs.sh")
        .status()
        .expect("failed to run docs script");
    assert!(status.success());

    let benchmark_status = Command::new("bash")
        .arg("scripts/run_benchmarks.sh")
        .arg("--smoke")
        .status()
        .expect("failed to run benchmark smoke script");
    assert!(benchmark_status.success());
}

#[test]
fn test_smoke_cargo_test_command_succeeds() {
    let status = Command::new("cargo")
        .arg("test")
        .arg("--lib")
        .status()
        .expect("failed to run cargo test --lib");

    assert!(status.success());
}
