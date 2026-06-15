use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::types::{
    ErrorArtifact, RunSummaryArtifact, TimingsArtifact, VerificationArtifact,
    ARTIFACT_SCHEMA_VERSION,
};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ReportRunRecord {
    pub schema_version: String,
    pub fixture: String,
    pub command: String,
    pub artifact_dir: String,
    pub overall_status: String,
    pub proof_generation_success: Option<bool>,
    pub verification_success: Option<bool>,
    pub proof_bytes: u64,
    pub proof_generation_ms: Option<u64>,
    pub verification_ms: Option<u64>,
    pub total_ms: u64,
    #[serde(default)]
    pub proof_generation_us: Option<u128>,
    #[serde(default)]
    pub proof_generation_ns: Option<u128>,
    #[serde(default)]
    pub verification_us: Option<u128>,
    #[serde(default)]
    pub verification_ns: Option<u128>,
    #[serde(default)]
    pub total_us: Option<u128>,
    #[serde(default)]
    pub total_ns: Option<u128>,
    pub includes_compile_time: bool,
    pub failure_stage: Option<String>,
    pub error_kind: Option<String>,
    pub notice: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ConsolidatedReport {
    pub schema_version: String,
    pub benchmark_ready: bool,
    pub notice: String,
    pub runs: Vec<ReportRunRecord>,
}

impl ConsolidatedReport {
    pub fn new(runs: Vec<ReportRunRecord>) -> Self {
        Self {
            schema_version: ARTIFACT_SCHEMA_VERSION.to_owned(),
            benchmark_ready: false,
            notice: "baseline operational measurement report; not a benchmark claim".to_owned(),
            runs,
        }
    }
}

pub fn load_run_report(artifact_dir: &Path) -> Result<ReportRunRecord, ReportError> {
    let summary_path = artifact_dir.join("run_summary.json");
    let timings_path = artifact_dir.join("timings.json");
    let summary: RunSummaryArtifact = read_json(&summary_path)?;
    let timings: TimingsArtifact = read_json(&timings_path)?;

    validate_status_fields(artifact_dir, &summary, &timings)?;
    validate_expected_files(artifact_dir, &summary)?;
    validate_optional_artifacts(artifact_dir, &summary)?;

    Ok(ReportRunRecord {
        schema_version: summary.schema_version,
        fixture: summary.fixture,
        command: summary.command,
        artifact_dir: artifact_dir.display().to_string(),
        overall_status: summary.overall_status,
        proof_generation_success: summary.proof_generation_success,
        verification_success: summary.verification_success,
        proof_bytes: summary.proof_bytes,
        proof_generation_ms: timings.proof_generation_ms,
        verification_ms: timings.verification_ms,
        total_ms: timings.total_ms,
        proof_generation_us: timings.proof_generation_us,
        proof_generation_ns: timings.proof_generation_ns,
        verification_us: timings.verification_us,
        verification_ns: timings.verification_ns,
        total_us: timings.total_us,
        total_ns: timings.total_ns,
        includes_compile_time: timings.includes_compile_time,
        failure_stage: summary.failure_stage,
        error_kind: summary.error_kind,
        notice: summary.notice,
    })
}

pub fn load_reports(artifact_dirs: &[PathBuf]) -> Result<Vec<ReportRunRecord>, ReportError> {
    artifact_dirs
        .iter()
        .map(|path| load_run_report(path))
        .collect()
}

pub fn render_single_run(record: &ReportRunRecord) -> String {
    format!(
        concat!(
            "Compact membership run report\n",
            "artifact_dir: {}\n",
            "fixture: {}\n",
            "command: {}\n",
            "overall_status: {}\n",
            "proof_generation_success: {}\n",
            "verification_success: {}\n",
            "proof_bytes: {}\n",
            "proof_generation_ms: {}\n",
            "verification_ms: {}\n",
            "total_ms: {}\n",
            "proof_generation_us: {}\n",
            "proof_generation_ns: {}\n",
            "verification_us: {}\n",
            "verification_ns: {}\n",
            "total_us: {}\n",
            "total_ns: {}\n",
            "includes_compile_time: {}\n",
            "failure_stage: {}\n",
            "error_kind: {}\n",
            "benchmark_ready: false\n",
            "notice: {}\n",
            "report_notice: baseline operational measurement report; not a benchmark claim\n"
        ),
        record.artifact_dir,
        record.fixture,
        record.command,
        record.overall_status,
        fmt_bool(record.proof_generation_success),
        fmt_bool(record.verification_success),
        record.proof_bytes,
        fmt_u64(record.proof_generation_ms),
        fmt_u64(record.verification_ms),
        record.total_ms,
        fmt_u128(record.proof_generation_us),
        fmt_u128(record.proof_generation_ns),
        fmt_u128(record.verification_us),
        fmt_u128(record.verification_ns),
        fmt_u128(record.total_us),
        fmt_u128(record.total_ns),
        record.includes_compile_time,
        fmt_str(record.failure_stage.as_deref()),
        fmt_str(record.error_kind.as_deref()),
        record.notice,
    )
}

pub fn render_comparison(records: &[ReportRunRecord]) -> String {
    let mut output = String::from(
        "fixture | overall_status | proof_generation_success | verification_success | proof_bytes | proof_generation_ms | verification_ms | total_ms | proof_generation_us | verification_us | total_us | proof_generation_ns | verification_ns | total_ns | failure_stage | artifact_dir\n",
    );
    for record in records {
        output.push_str(&format!(
            "{} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {}\n",
            record.fixture,
            record.overall_status,
            fmt_bool(record.proof_generation_success),
            fmt_bool(record.verification_success),
            record.proof_bytes,
            fmt_u64(record.proof_generation_ms),
            fmt_u64(record.verification_ms),
            record.total_ms,
            fmt_u128(record.proof_generation_us),
            fmt_u128(record.verification_us),
            fmt_u128(record.total_us),
            fmt_u128(record.proof_generation_ns),
            fmt_u128(record.verification_ns),
            fmt_u128(record.total_ns),
            fmt_str(record.failure_stage.as_deref()),
            record.artifact_dir,
        ));
    }
    output.push_str("benchmark_ready: false\n");
    output.push_str("notice: baseline operational measurement report; not a benchmark claim\n");
    output
}

pub fn write_consolidated_json(
    output_file: &Path,
    records: Vec<ReportRunRecord>,
) -> Result<(), ReportError> {
    let report = ConsolidatedReport::new(records);
    let json = serde_json::to_string_pretty(&report).map_err(ReportError::Json)?;
    fs::write(output_file, format!("{json}\n")).map_err(|source| ReportError::Io {
        path: output_file.to_path_buf(),
        source,
    })
}

fn validate_status_fields(
    artifact_dir: &Path,
    summary: &RunSummaryArtifact,
    timings: &TimingsArtifact,
) -> Result<(), ReportError> {
    match summary.overall_status.as_str() {
        "success" => {
            if summary.proof_generation_success == Some(false) {
                return Err(ReportError::Inconsistent {
                    path: artifact_dir.to_path_buf(),
                    message:
                        "overall_status success is inconsistent with proof_generation_success false"
                            .to_owned(),
                });
            }
            if summary.verification_success == Some(false) {
                return Err(ReportError::Inconsistent {
                    path: artifact_dir.to_path_buf(),
                    message:
                        "overall_status success is inconsistent with verification_success false"
                            .to_owned(),
                });
            }
            if summary.failure_stage.is_some() {
                return Err(ReportError::Inconsistent {
                    path: artifact_dir.to_path_buf(),
                    message: "overall_status success cannot include failure_stage".to_owned(),
                });
            }
        }
        "failed" => {
            if summary.failure_stage.is_none() {
                return Err(ReportError::Inconsistent {
                    path: artifact_dir.to_path_buf(),
                    message: "failed run is missing failure_stage".to_owned(),
                });
            }
            if summary.error_file.is_none()
                || summary.error_kind.is_none()
                || summary.error_message.is_none()
            {
                return Err(ReportError::Inconsistent {
                    path: artifact_dir.to_path_buf(),
                    message: "failed run is missing error artifact fields".to_owned(),
                });
            }
        }
        other => {
            return Err(ReportError::Inconsistent {
                path: artifact_dir.to_path_buf(),
                message: format!("unsupported overall_status '{other}'"),
            });
        }
    }

    if timings.failure_stage != summary.failure_stage {
        return Err(ReportError::Inconsistent {
            path: artifact_dir.to_path_buf(),
            message: "timings failure_stage does not match run_summary failure_stage".to_owned(),
        });
    }
    Ok(())
}

fn validate_expected_files(
    artifact_dir: &Path,
    summary: &RunSummaryArtifact,
) -> Result<(), ReportError> {
    require_file(artifact_dir, &summary.run_summary_file)?;
    require_file(artifact_dir, &summary.timings_file)?;
    if let Some(file) = &summary.environment_file {
        require_file(artifact_dir, file)?;
    }

    if summary.proof_generation_success == Some(true) {
        let proof_path = artifact_dir.join(&summary.proof_file);
        if !proof_path.is_file() {
            return Err(ReportError::MissingArtifact {
                path: proof_path,
                message: "proof.bin missing for run with successful proof generation".to_owned(),
            });
        }
        let proof_len = fs::metadata(&proof_path)
            .map_err(|source| ReportError::Io {
                path: proof_path.clone(),
                source,
            })?
            .len();
        if proof_len != summary.proof_bytes {
            return Err(ReportError::Inconsistent {
                path: artifact_dir.to_path_buf(),
                message: format!(
                    "proof_bytes {} does not match proof.bin size {}",
                    summary.proof_bytes, proof_len
                ),
            });
        }
        require_file(artifact_dir, &summary.public_inputs_file)?;
    }

    if summary.verification_success.is_some() {
        if let Some(file) = &summary.verification_file {
            require_file(artifact_dir, file)?;
        } else {
            return Err(ReportError::Inconsistent {
                path: artifact_dir.to_path_buf(),
                message: "verification status exists but verification_file is missing".to_owned(),
            });
        }
    }

    if summary.error_file.is_some() {
        require_file(artifact_dir, summary.error_file.as_deref().unwrap())?;
    }
    Ok(())
}

fn validate_optional_artifacts(
    artifact_dir: &Path,
    summary: &RunSummaryArtifact,
) -> Result<(), ReportError> {
    if let Some(file) = &summary.verification_file {
        let artifact: VerificationArtifact = read_json(&artifact_dir.join(file))?;
        if artifact.fixture != summary.fixture {
            return Err(ReportError::Inconsistent {
                path: artifact_dir.join(file),
                message: "verification fixture does not match run_summary fixture".to_owned(),
            });
        }
        if Some(artifact.success) != summary.verification_success {
            return Err(ReportError::Inconsistent {
                path: artifact_dir.join(file),
                message: "verification success does not match run_summary verification_success"
                    .to_owned(),
            });
        }
    }

    if let Some(file) = &summary.error_file {
        let artifact: ErrorArtifact = read_json(&artifact_dir.join(file))?;
        if Some(artifact.kind.as_str()) != summary.error_kind.as_deref() {
            return Err(ReportError::Inconsistent {
                path: artifact_dir.join(file),
                message: "error kind does not match run_summary error_kind".to_owned(),
            });
        }
    }

    Ok(())
}

fn require_file(artifact_dir: &Path, file: &str) -> Result<(), ReportError> {
    let path = artifact_dir.join(file);
    if path.is_file() {
        Ok(())
    } else {
        Err(ReportError::MissingArtifact {
            path,
            message: format!("{file} is missing"),
        })
    }
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, ReportError> {
    let bytes = fs::read(path).map_err(|source| ReportError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    serde_json::from_slice(&bytes).map_err(|source| ReportError::JsonAt {
        path: path.to_path_buf(),
        source,
    })
}

fn fmt_bool(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "true",
        Some(false) => "false",
        None => "n/a",
    }
}

fn fmt_u64(value: Option<u64>) -> String {
    value.map_or_else(|| "n/a".to_owned(), |value| value.to_string())
}

fn fmt_u128(value: Option<u128>) -> String {
    value
        .map(|value| value.to_string())
        .unwrap_or_else(|| "n/a".to_owned())
}

fn fmt_str(value: Option<&str>) -> &str {
    value.unwrap_or("n/a")
}

#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    #[error("I/O failed for {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("JSON serialization failed: {0}")]
    Json(serde_json::Error),
    #[error("JSON parsing failed for {path}: {source}")]
    JsonAt {
        path: PathBuf,
        source: serde_json::Error,
    },
    #[error("missing artifact {path}: {message}")]
    MissingArtifact { path: PathBuf, message: String },
    #[error("inconsistent artifacts in {path}: {message}")]
    Inconsistent { path: PathBuf, message: String },
}
