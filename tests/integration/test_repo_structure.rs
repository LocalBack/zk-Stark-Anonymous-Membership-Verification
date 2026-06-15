use std::fs;
use std::path::Path;
use std::process::Command;

use zk_membership_stark::config::load_profile;

#[test]
fn test_repo_structure_exists() {
    let required = [
        "README.md",
        "Cargo.toml",
        "rust-toolchain.toml",
        ".gitignore",
        "WSL_SETUP.md",
        "docs",
        "adr",
        "configs",
        "src",
        "src/config",
        "src/field",
        "src/hash",
        "src/merkle",
        "src/trace",
        "src/air",
        "src/prover",
        "src/verifier",
        "src/protocol",
        "src/api",
        "src/simulator",
        "tests",
        "tests/unit",
        "tests/integration",
        "tests/security",
        "tests/performance",
        "tests/property",
        "scripts",
        ".github/workflows",
    ];

    for item in required {
        assert!(Path::new(item).exists(), "missing required path: {}", item);
    }
}

#[test]
fn test_docs_template_set_exists() {
    let docs = [
        "docs/D-01-project-charter.md",
        "docs/D-02-conops.md",
        "docs/D-03-system-requirements.md",
        "docs/D-04-threat-model.md",
        "docs/D-05-crypto-architecture.md",
        "docs/D-06-air-trace-spec.md",
        "docs/D-07-fri-trade-study.md",
        "docs/D-08-interface-control.md",
        "docs/D-09-verification-validation-plan.md",
        "docs/D-10-risk-register.md",
        "docs/D-11-config-baseline.md",
        "docs/D-12-benchmark-demo-plan.md",
    ];

    for path in docs {
        assert!(Path::new(path).exists(), "missing document: {}", path);
    }
}

#[test]
fn test_ci_pipeline_definition_exists() {
    assert!(Path::new(".github/workflows/rust-tests.yml").exists());
    assert!(Path::new(".github/workflows/smoke.yml").exists());
}

#[test]
fn test_scripts_exist_and_are_invokable() {
    let scripts = [
        "scripts/run_unit_tests.sh",
        "scripts/run_integration_tests.sh",
        "scripts/run_benchmarks.sh",
        "scripts/check_docs.sh",
    ];

    for path in scripts {
        assert!(Path::new(path).exists(), "missing script: {}", path);
    }

    let docs_status = Command::new("bash")
        .arg("scripts/check_docs.sh")
        .status()
        .expect("failed to invoke docs script with bash");
    assert!(docs_status.success(), "docs script failed");

    let benchmark_status = Command::new("bash")
        .arg("scripts/run_benchmarks.sh")
        .arg("--smoke")
        .status()
        .expect("failed to invoke benchmark smoke script with bash");
    assert!(benchmark_status.success(), "benchmark smoke script failed");
}

#[test]
fn test_baseline_config_files_load() {
    let baseline_files = [
        "configs/baseline-96bit.toml",
        "configs/baseline-100bit.toml",
        "configs/experiment-template.toml",
    ];

    for path in baseline_files {
        let profile = load_profile(path).unwrap_or_else(|err| {
            panic!("failed to load baseline config {path}: {err}");
        });

        assert!(profile.security_level_bits >= 96);
        assert!(profile.query_count > 0);
        assert!(profile.blowup_factor > 0);
        assert!(profile.fri_folding_factor > 0);
    }
}

#[test]
fn test_cargo_project_compiles() {
    let status = Command::new("cargo")
        .arg("check")
        .arg("--lib")
        .status()
        .expect("failed to run cargo check --lib");

    assert!(status.success(), "cargo check --lib failed");
}

#[test]
fn test_winterfell_dependency_is_present() {
    let manifest = fs::read_to_string("Cargo.toml").expect("Cargo.toml should be readable");
    assert!(
        manifest
            .lines()
            .any(|line| line.trim_start().starts_with("winterfell")),
        "Cargo.toml must declare the winterfell dependency"
    );
}

#[test]
fn test_wsl_setup_doc_exists() {
    let doc = fs::read_to_string("WSL_SETUP.md").expect("WSL_SETUP.md should be readable");

    assert!(doc.contains("WSL2"));
    assert!(doc.contains("/home/<user>/projects/zk-membership-stark"));
    assert!(doc.contains("rustup"));
    assert!(doc.contains("cargo test"));
}
