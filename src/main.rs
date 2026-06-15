use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use winterfell::StarkProof;
use zk_membership_stark::protocol::environment::write_environment;
use zk_membership_stark::protocol::repeat::{write_aggregate, RepeatAggregate};
use zk_membership_stark::protocol::report::{
    load_reports, load_run_report, render_comparison, render_single_run, write_consolidated_json,
};
use zk_membership_stark::protocol::types::{
    ErrorArtifact, PublicInputsArtifact, RunSummaryArtifact, TimingsArtifact, VerificationArtifact,
    CANONICAL_FIXTURE, FAKE_MEMBER_INVALID_FIXTURE, FAKE_MEMBER_WRONG_ROOT_FIXTURE,
};
use zk_membership_stark::prover::{
    CompactMembershipFixture, CompactMembershipProver, PROVING_PATH_NOTICE,
};
use zk_membership_stark::verifier::CompactMembershipVerifier;

const DEFAULT_ARTIFACT_DIR: &str = "artifacts/latest";

fn main() {
    if let Err(error) = run() {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), CliError> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    if args.first().map(String::as_str) == Some("report") {
        return report(&ReportCliConfig::parse(args)?);
    }
    if args.first().map(String::as_str) == Some("repeat") {
        return repeat(&RepeatCliConfig::parse(args)?);
    }

    let config = CliConfig::parse(args)?;
    match config.command.as_str() {
        "prove" => prove(&config),
        "verify" => verify(&config).map(|_| ()),
        "prove-and-verify" => prove_and_verify(&config),
        _ => Err(CliError::Usage(format!(
            "unsupported command '{}'; expected prove, verify, prove-and-verify, report, or repeat",
            config.command
        ))),
    }
}

fn repeat(config: &RepeatCliConfig) -> Result<(), CliError> {
    ensure_supported_fixture(&config.fixture)?;
    if config.runs == 0 {
        return Err(CliError::Usage(
            "--runs must be greater than zero".to_owned(),
        ));
    }
    fs::create_dir_all(&config.output_dir)?;
    write_environment_best_effort(&config.output_dir);

    let mut records = Vec::with_capacity(config.runs);
    for idx in 1..=config.runs {
        let run_dir = config.output_dir.join(format!("run_{idx:03}"));
        let run_config = CliConfig {
            command: config.mode.clone(),
            output_dir: run_dir.clone(),
            input_dir: run_dir.clone(),
            fixture: config.fixture.clone(),
        };

        let _run_result = match config.mode.as_str() {
            "prove" => prove(&run_config),
            "prove-and-verify" => prove_and_verify(&run_config),
            other => {
                return Err(CliError::Usage(format!(
                    "unsupported repeat mode '{other}'; expected prove or prove-and-verify"
                )))
            }
        };
        records.push(load_run_report(&run_dir)?);
    }

    let aggregate = RepeatAggregate::from_runs(&config.fixture, &config.mode, config.runs, records);
    write_aggregate(&config.output_dir.join("aggregate.json"), &aggregate)?;
    println!("repeat complete");
    println!("fixture: {}", aggregate.fixture);
    println!("mode: {}", aggregate.mode);
    println!("runs_completed: {}", aggregate.runs_completed);
    println!("success_count: {}", aggregate.success_count);
    println!("failure_count: {}", aggregate.failure_count);
    println!("benchmark_ready: false");
    println!("notice: {}", aggregate.notice);
    Ok(())
}

fn report(config: &ReportCliConfig) -> Result<(), CliError> {
    let records = if config.compare_dirs.is_empty() {
        vec![load_run_report(&config.input_dir)?]
    } else {
        load_reports(&config.compare_dirs)?
    };

    if let Some(output_file) = &config.output_file {
        write_consolidated_json(output_file, records.clone())?;
    }

    if records.len() == 1 && config.compare_dirs.is_empty() {
        print!("{}", render_single_run(&records[0]));
    } else {
        print!("{}", render_comparison(&records));
    }
    Ok(())
}

fn prove(config: &CliConfig) -> Result<(), CliError> {
    ensure_supported_fixture(&config.fixture)?;
    fs::create_dir_all(&config.output_dir)?;
    write_environment_best_effort(&config.output_dir);

    let total_start = Instant::now();
    let prove_start = Instant::now();
    let artifact =
        match CompactMembershipProver::prove_fixture(&generation_fixture(&config.fixture)) {
            Ok(artifact) => artifact,
            Err(error) => {
                let proof_duration = prove_start.elapsed();
                write_generation_failure(
                    &config.output_dir,
                    "prove",
                    &config.fixture,
                    proof_duration,
                    total_start.elapsed(),
                    error,
                )?;
                return Err(CliError::GeneratedFailureArtifact);
            }
        };
    let proof_duration = prove_start.elapsed();

    let proof_bytes = artifact.proof.to_bytes();
    let public_inputs = artifact_public_inputs(&config.fixture, &artifact.public_inputs);
    write_proof(&config.output_dir, &proof_bytes)?;
    write_public_inputs(&config.output_dir, &public_inputs, &config.fixture)?;
    write_json(
        &config.output_dir.join("timings.json"),
        &TimingsArtifact::new(Some(proof_duration), None, total_start.elapsed()),
    )?;
    write_success_summary(
        &config.output_dir,
        "prove",
        &config.fixture,
        proof_bytes.len() as u64,
        Some(true),
        None,
        None,
    )?;

    println!(
        "proof written to {}",
        config.output_dir.join("proof.bin").display()
    );
    Ok(())
}

fn verify(config: &CliConfig) -> Result<VerificationArtifact, CliError> {
    ensure_supported_fixture(&config.fixture)?;
    fs::create_dir_all(&config.output_dir)?;
    write_environment_best_effort(&config.output_dir);

    let total_start = Instant::now();
    let proof = read_proof(&config.input_dir)?;
    let public_inputs = read_public_inputs(&config.input_dir)?;

    let verify_start = Instant::now();
    let verification = match CompactMembershipVerifier::verify(proof, public_inputs) {
        Ok(()) => VerificationArtifact::verified(&config.fixture),
        Err(error) => VerificationArtifact::rejected(&config.fixture, error.to_string()),
    };
    let verify_duration = verify_start.elapsed();

    write_json(&config.output_dir.join("verification.json"), &verification)?;

    let proof_bytes = fs::metadata(config.input_dir.join("proof.bin"))?.len();

    if verification.success {
        write_json(
            &config.output_dir.join("timings.json"),
            &TimingsArtifact::new(None, Some(verify_duration), total_start.elapsed()),
        )?;
        write_success_summary(
            &config.output_dir,
            "verify",
            &config.fixture,
            proof_bytes,
            None,
            Some(true),
            Some("verification.json"),
        )?;
        println!("verification succeeded");
        Ok(verification)
    } else {
        let error = ErrorArtifact::new(
            &config.fixture,
            "verification",
            "verification_rejected",
            verification
                .error
                .clone()
                .unwrap_or_else(|| "unknown".to_owned()),
        );
        write_error(&config.output_dir, &error)?;
        write_json(
            &config.output_dir.join("timings.json"),
            &TimingsArtifact::new(None, Some(verify_duration), total_start.elapsed())
                .with_failure_stage("verification"),
        )?;
        write_failed_summary(
            &config.output_dir,
            "verify",
            &config.fixture,
            proof_bytes,
            None,
            Some(false),
            "verification",
            &error,
            Some("verification.json"),
        )?;
        Err(CliError::VerificationRejected(
            verification
                .error
                .clone()
                .unwrap_or_else(|| "unknown".to_owned()),
        ))
    }
}

fn prove_and_verify(config: &CliConfig) -> Result<(), CliError> {
    ensure_supported_fixture(&config.fixture)?;
    fs::create_dir_all(&config.output_dir)?;
    write_environment_best_effort(&config.output_dir);

    let total_start = Instant::now();
    let prove_start = Instant::now();
    let artifact =
        match CompactMembershipProver::prove_fixture(&generation_fixture(&config.fixture)) {
            Ok(artifact) => artifact,
            Err(error) => {
                let proof_duration = prove_start.elapsed();
                write_generation_failure(
                    &config.output_dir,
                    "prove-and-verify",
                    &config.fixture,
                    proof_duration,
                    total_start.elapsed(),
                    error,
                )?;
                return Err(CliError::GeneratedFailureArtifact);
            }
        };
    let proof_duration = prove_start.elapsed();

    let proof_bytes = artifact.proof.to_bytes();
    let public_inputs = artifact_public_inputs(&config.fixture, &artifact.public_inputs);
    write_proof(&config.output_dir, &proof_bytes)?;
    write_public_inputs(&config.output_dir, &public_inputs, &config.fixture)?;

    let verify_start = Instant::now();
    let verification = match CompactMembershipVerifier::verify(
        StarkProof::from_bytes(&proof_bytes)
            .map_err(|error| CliError::ProofDeserialization(format!("{error:?}")))?,
        public_inputs,
    ) {
        Ok(()) => VerificationArtifact::verified(&config.fixture),
        Err(error) => VerificationArtifact::rejected(&config.fixture, error.to_string()),
    };
    let verify_duration = verify_start.elapsed();

    write_json(&config.output_dir.join("verification.json"), &verification)?;

    if verification.success {
        write_json(
            &config.output_dir.join("timings.json"),
            &TimingsArtifact::new(
                Some(proof_duration),
                Some(verify_duration),
                total_start.elapsed(),
            ),
        )?;
        write_success_summary(
            &config.output_dir,
            "prove-and-verify",
            &config.fixture,
            proof_bytes.len() as u64,
            Some(true),
            Some(true),
            Some("verification.json"),
        )?;
        println!("proof generated and verified");
        Ok(())
    } else {
        let error = ErrorArtifact::new(
            &config.fixture,
            "verification",
            "verification_rejected",
            verification
                .error
                .clone()
                .unwrap_or_else(|| "unknown".to_owned()),
        );
        write_error(&config.output_dir, &error)?;
        write_json(
            &config.output_dir.join("timings.json"),
            &TimingsArtifact::new(
                Some(proof_duration),
                Some(verify_duration),
                total_start.elapsed(),
            )
            .with_failure_stage("verification"),
        )?;
        write_failed_summary(
            &config.output_dir,
            "prove-and-verify",
            &config.fixture,
            proof_bytes.len() as u64,
            Some(true),
            Some(false),
            "verification",
            &error,
            Some("verification.json"),
        )?;
        Err(CliError::VerificationRejected(
            verification
                .error
                .clone()
                .unwrap_or_else(|| "unknown".to_owned()),
        ))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CliConfig {
    command: String,
    output_dir: PathBuf,
    input_dir: PathBuf,
    fixture: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ReportCliConfig {
    input_dir: PathBuf,
    compare_dirs: Vec<PathBuf>,
    output_file: Option<PathBuf>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RepeatCliConfig {
    fixture: String,
    runs: usize,
    output_dir: PathBuf,
    mode: String,
}

impl RepeatCliConfig {
    fn parse(args: Vec<String>) -> Result<Self, CliError> {
        let mut fixture = CANONICAL_FIXTURE.to_owned();
        let mut runs: Option<usize> = None;
        let mut output_dir = PathBuf::from("artifacts/repeat_canonical");
        let mut mode = "prove-and-verify".to_owned();
        let mut idx = 1;

        while idx < args.len() {
            match args[idx].as_str() {
                "--fixture" => {
                    idx += 1;
                    fixture = args
                        .get(idx)
                        .ok_or_else(|| CliError::Usage("--fixture requires a name".to_owned()))?
                        .clone();
                    idx += 1;
                }
                "--runs" => {
                    idx += 1;
                    let raw = args
                        .get(idx)
                        .ok_or_else(|| CliError::Usage("--runs requires a count".to_owned()))?;
                    runs =
                        Some(raw.parse().map_err(|_| {
                            CliError::Usage("--runs must be an integer".to_owned())
                        })?);
                    idx += 1;
                }
                "--output-dir" => {
                    idx += 1;
                    output_dir = PathBuf::from(args.get(idx).ok_or_else(|| {
                        CliError::Usage("--output-dir requires a path".to_owned())
                    })?);
                    idx += 1;
                }
                "--mode" => {
                    idx += 1;
                    mode = args
                        .get(idx)
                        .ok_or_else(|| CliError::Usage("--mode requires a value".to_owned()))?
                        .clone();
                    idx += 1;
                }
                "--help" | "-h" => return Err(CliError::Usage(usage())),
                unknown => {
                    return Err(CliError::Usage(format!(
                        "unknown repeat argument: {unknown}"
                    )))
                }
            }
        }

        Ok(Self {
            fixture,
            runs: runs.unwrap_or(1),
            output_dir,
            mode,
        })
    }
}

impl ReportCliConfig {
    fn parse(args: Vec<String>) -> Result<Self, CliError> {
        let mut input_dir = PathBuf::from(DEFAULT_ARTIFACT_DIR);
        let mut compare_dirs = Vec::new();
        let mut output_file = None;
        let mut idx = 1;

        while idx < args.len() {
            match args[idx].as_str() {
                "--input-dir" => {
                    idx += 1;
                    input_dir = PathBuf::from(args.get(idx).ok_or_else(|| {
                        CliError::Usage("--input-dir requires a path".to_owned())
                    })?);
                    idx += 1;
                }
                "--compare" => {
                    idx += 1;
                    while idx < args.len() && !args[idx].starts_with("--") {
                        compare_dirs.push(PathBuf::from(&args[idx]));
                        idx += 1;
                    }
                    if compare_dirs.is_empty() {
                        return Err(CliError::Usage(
                            "--compare requires at least one artifact directory".to_owned(),
                        ));
                    }
                }
                "--output-file" => {
                    idx += 1;
                    output_file = Some(PathBuf::from(args.get(idx).ok_or_else(|| {
                        CliError::Usage("--output-file requires a path".to_owned())
                    })?));
                    idx += 1;
                }
                "--help" | "-h" => return Err(CliError::Usage(usage())),
                unknown => {
                    return Err(CliError::Usage(format!(
                        "unknown report argument: {unknown}"
                    )))
                }
            }
        }

        Ok(Self {
            input_dir,
            compare_dirs,
            output_file,
        })
    }
}

impl CliConfig {
    fn parse(args: Vec<String>) -> Result<Self, CliError> {
        if args.is_empty() {
            return Err(CliError::Usage(usage()));
        }

        let command = args[0].clone();
        let mut output_dir = PathBuf::from(DEFAULT_ARTIFACT_DIR);
        let mut input_dir: Option<PathBuf> = None;
        let mut fixture = CANONICAL_FIXTURE.to_owned();
        let mut idx = 1;

        while idx < args.len() {
            match args[idx].as_str() {
                "--output-dir" => {
                    idx += 1;
                    output_dir = PathBuf::from(args.get(idx).ok_or_else(|| {
                        CliError::Usage("--output-dir requires a path".to_owned())
                    })?);
                }
                "--input-dir" => {
                    idx += 1;
                    input_dir = Some(PathBuf::from(args.get(idx).ok_or_else(|| {
                        CliError::Usage("--input-dir requires a path".to_owned())
                    })?));
                }
                "--fixture" => {
                    idx += 1;
                    fixture = args
                        .get(idx)
                        .ok_or_else(|| CliError::Usage("--fixture requires a name".to_owned()))?
                        .clone();
                }
                "--help" | "-h" => return Err(CliError::Usage(usage())),
                unknown => return Err(CliError::Usage(format!("unknown argument: {unknown}"))),
            }
            idx += 1;
        }

        let input_dir = input_dir.unwrap_or_else(|| output_dir.clone());
        Ok(Self {
            command,
            output_dir,
            input_dir,
            fixture,
        })
    }
}

#[derive(Debug, thiserror::Error)]
enum CliError {
    #[error("{0}")]
    Usage(String),
    #[error("unsupported fixture '{0}'; expected canonical, fake-member-invalid, or fake-member-wrong-root")]
    UnsupportedFixture(String),
    #[error("I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("report failed: {0}")]
    Report(#[from] zk_membership_stark::protocol::report::ReportError),
    #[error("repeat failed: {0}")]
    Repeat(#[from] zk_membership_stark::protocol::repeat::RepeatError),
    #[error("proof serialization failed: {0}")]
    ProofDeserialization(String),
    #[error("proving failed: {0}")]
    Proving(#[from] zk_membership_stark::prover::CompactProverError),
    #[error("verification rejected: {0}")]
    VerificationRejected(String),
    #[error("run failed; failure artifacts were written")]
    GeneratedFailureArtifact,
}

fn ensure_supported_fixture(fixture: &str) -> Result<(), CliError> {
    if matches!(
        fixture,
        CANONICAL_FIXTURE | FAKE_MEMBER_INVALID_FIXTURE | FAKE_MEMBER_WRONG_ROOT_FIXTURE
    ) {
        Ok(())
    } else {
        Err(CliError::UnsupportedFixture(fixture.to_owned()))
    }
}

fn generation_fixture(fixture: &str) -> CompactMembershipFixture {
    if fixture == FAKE_MEMBER_INVALID_FIXTURE {
        CompactMembershipFixture::fake_member_invalid()
    } else {
        CompactMembershipFixture::canonical()
    }
}

fn artifact_public_inputs(
    fixture: &str,
    inputs: &zk_membership_stark::air::AirPublicInputs,
) -> zk_membership_stark::air::AirPublicInputs {
    if fixture == FAKE_MEMBER_WRONG_ROOT_FIXTURE {
        CompactMembershipFixture::wrong_root_public_inputs(inputs)
    } else {
        inputs.clone()
    }
}

fn read_proof(input_dir: &Path) -> Result<StarkProof, CliError> {
    let bytes = fs::read(input_dir.join("proof.bin"))?;
    StarkProof::from_bytes(&bytes)
        .map_err(|error| CliError::ProofDeserialization(format!("{error:?}")))
}

fn write_proof(output_dir: &Path, bytes: &[u8]) -> Result<(), CliError> {
    fs::write(output_dir.join("proof.bin"), bytes)?;
    Ok(())
}

fn read_public_inputs(
    input_dir: &Path,
) -> Result<zk_membership_stark::air::AirPublicInputs, CliError> {
    let artifact: PublicInputsArtifact =
        serde_json::from_slice(&fs::read(input_dir.join("public_inputs.json"))?)?;
    Ok(artifact.to_air_public_inputs())
}

fn write_public_inputs(
    output_dir: &Path,
    inputs: &zk_membership_stark::air::AirPublicInputs,
    fixture: &str,
) -> Result<(), CliError> {
    write_json(
        &output_dir.join("public_inputs.json"),
        &PublicInputsArtifact::from_air_public_inputs(inputs, fixture),
    )
}

fn write_success_summary(
    output_dir: &Path,
    command: &str,
    fixture: &str,
    proof_bytes: u64,
    proof_generation_success: Option<bool>,
    verification_success: Option<bool>,
    verification_file: Option<&str>,
) -> Result<(), CliError> {
    write_json(
        &output_dir.join("run_summary.json"),
        &RunSummaryArtifact::success(
            command,
            fixture,
            output_dir.display().to_string(),
            proof_bytes,
            proof_generation_success,
            verification_success,
            verification_file,
            PROVING_PATH_NOTICE,
        ),
    )
}

#[allow(clippy::too_many_arguments)]
fn write_failed_summary(
    output_dir: &Path,
    command: &str,
    fixture: &str,
    proof_bytes: u64,
    proof_generation_success: Option<bool>,
    verification_success: Option<bool>,
    failure_stage: &str,
    error: &ErrorArtifact,
    verification_file: Option<&str>,
) -> Result<(), CliError> {
    write_json(
        &output_dir.join("run_summary.json"),
        &RunSummaryArtifact::failed(
            command,
            fixture,
            output_dir.display().to_string(),
            proof_bytes,
            proof_generation_success,
            verification_success,
            failure_stage,
            error,
            verification_file,
            PROVING_PATH_NOTICE,
        ),
    )
}

fn write_generation_failure(
    output_dir: &Path,
    command: &str,
    fixture: &str,
    proof_duration: std::time::Duration,
    total_duration: std::time::Duration,
    error: zk_membership_stark::prover::CompactProverError,
) -> Result<(), CliError> {
    let error = ErrorArtifact::new(
        fixture,
        "proof_generation",
        "proving_failed",
        error.to_string(),
    );
    write_error(output_dir, &error)?;
    write_json(
        &output_dir.join("timings.json"),
        &TimingsArtifact::new(Some(proof_duration), None, total_duration)
            .with_failure_stage("proof_generation"),
    )?;
    write_failed_summary(
        output_dir,
        command,
        fixture,
        0,
        Some(false),
        None,
        "proof_generation",
        &error,
        None,
    )
}

fn write_error(output_dir: &Path, error: &ErrorArtifact) -> Result<(), CliError> {
    write_json(&output_dir.join("error.json"), error)
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), CliError> {
    let json = serde_json::to_string_pretty(value)?;
    fs::write(path, format!("{json}\n"))?;
    Ok(())
}

fn write_environment_best_effort(output_dir: &Path) {
    if let Err(error) = write_environment(&output_dir.join("environment.json")) {
        eprintln!("warning: failed to write environment metadata: {error}");
    }
}

fn usage() -> String {
    "usage: zk-membership-stark <prove|verify|prove-and-verify> [--output-dir <path>] [--input-dir <path>] [--fixture canonical|fake-member-invalid|fake-member-wrong-root]\n       zk-membership-stark report [--input-dir <path>] [--compare <dir>...] [--output-file <path>]\n       zk-membership-stark repeat [--fixture canonical|fake-member-invalid|fake-member-wrong-root] [--runs <count>] [--output-dir <path>] [--mode prove-and-verify|prove]".to_owned()
}
