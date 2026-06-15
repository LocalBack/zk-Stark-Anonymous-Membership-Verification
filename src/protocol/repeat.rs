use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::report::ReportRunRecord;
use super::types::ARTIFACT_SCHEMA_VERSION;

pub const REPEAT_NOTICE: &str =
    "baseline repeated operational measurement, not formal benchmarking";

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct RepeatAggregate {
    pub schema_version: String,
    pub fixture: String,
    pub mode: String,
    pub runs_requested: usize,
    pub runs_completed: usize,
    pub success_count: usize,
    pub failure_count: usize,
    pub includes_compile_time: bool,
    pub proof_generation_ms_min: Option<u64>,
    pub proof_generation_ms_max: Option<u64>,
    pub proof_generation_ms_avg: Option<f64>,
    pub proof_generation_ms_median: Option<f64>,
    pub verification_ms_min: Option<u64>,
    pub verification_ms_max: Option<u64>,
    pub verification_ms_avg: Option<f64>,
    pub verification_ms_median: Option<f64>,
    pub total_ms_min: Option<u64>,
    pub total_ms_max: Option<u64>,
    pub total_ms_avg: Option<f64>,
    pub total_ms_median: Option<f64>,
    pub proof_generation_us_min: Option<u128>,
    pub proof_generation_us_max: Option<u128>,
    pub proof_generation_us_avg: Option<f64>,
    pub proof_generation_us_median: Option<f64>,
    pub verification_us_min: Option<u128>,
    pub verification_us_max: Option<u128>,
    pub verification_us_avg: Option<f64>,
    pub verification_us_median: Option<f64>,
    pub total_us_min: Option<u128>,
    pub total_us_max: Option<u128>,
    pub total_us_avg: Option<f64>,
    pub total_us_median: Option<f64>,
    pub proof_generation_ns_min: Option<u128>,
    pub proof_generation_ns_max: Option<u128>,
    pub proof_generation_ns_avg: Option<f64>,
    pub proof_generation_ns_median: Option<f64>,
    pub verification_ns_min: Option<u128>,
    pub verification_ns_max: Option<u128>,
    pub verification_ns_avg: Option<f64>,
    pub verification_ns_median: Option<f64>,
    pub total_ns_min: Option<u128>,
    pub total_ns_max: Option<u128>,
    pub total_ns_avg: Option<f64>,
    pub total_ns_median: Option<f64>,
    pub proof_bytes_min: Option<u64>,
    pub proof_bytes_max: Option<u64>,
    pub proof_bytes_avg: Option<f64>,
    pub benchmark_ready: bool,
    pub notice: String,
    pub run_results: Vec<ReportRunRecord>,
}

impl RepeatAggregate {
    pub fn from_runs(
        fixture: &str,
        mode: &str,
        runs_requested: usize,
        run_results: Vec<ReportRunRecord>,
    ) -> Self {
        let success_count = run_results
            .iter()
            .filter(|run| run.overall_status == "success")
            .count();
        let failure_count = run_results.len().saturating_sub(success_count);
        let proof_generation = run_results
            .iter()
            .filter_map(|run| run.proof_generation_ms)
            .collect::<Vec<_>>();
        let verification = run_results
            .iter()
            .filter_map(|run| run.verification_ms)
            .collect::<Vec<_>>();
        let total = run_results
            .iter()
            .map(|run| run.total_ms)
            .collect::<Vec<_>>();
        let proof_generation_us = run_results
            .iter()
            .filter_map(|run| run.proof_generation_us)
            .collect::<Vec<_>>();
        let verification_us = run_results
            .iter()
            .filter_map(|run| run.verification_us)
            .collect::<Vec<_>>();
        let total_us = run_results
            .iter()
            .filter_map(|run| run.total_us)
            .collect::<Vec<_>>();
        let proof_generation_ns = run_results
            .iter()
            .filter_map(|run| run.proof_generation_ns)
            .collect::<Vec<_>>();
        let verification_ns = run_results
            .iter()
            .filter_map(|run| run.verification_ns)
            .collect::<Vec<_>>();
        let total_ns = run_results
            .iter()
            .filter_map(|run| run.total_ns)
            .collect::<Vec<_>>();
        let proof_bytes = run_results
            .iter()
            .map(|run| run.proof_bytes)
            .collect::<Vec<_>>();

        Self {
            schema_version: ARTIFACT_SCHEMA_VERSION.to_owned(),
            fixture: fixture.to_owned(),
            mode: mode.to_owned(),
            runs_requested,
            runs_completed: run_results.len(),
            success_count,
            failure_count,
            includes_compile_time: run_results.iter().any(|run| run.includes_compile_time),
            proof_generation_ms_min: min(&proof_generation),
            proof_generation_ms_max: max(&proof_generation),
            proof_generation_ms_avg: avg(&proof_generation),
            proof_generation_ms_median: median(&proof_generation),
            verification_ms_min: min(&verification),
            verification_ms_max: max(&verification),
            verification_ms_avg: avg(&verification),
            verification_ms_median: median(&verification),
            total_ms_min: min(&total),
            total_ms_max: max(&total),
            total_ms_avg: avg(&total),
            total_ms_median: median(&total),
            proof_generation_us_min: min_u128(&proof_generation_us),
            proof_generation_us_max: max_u128(&proof_generation_us),
            proof_generation_us_avg: avg_u128(&proof_generation_us),
            proof_generation_us_median: median_u128(&proof_generation_us),
            verification_us_min: min_u128(&verification_us),
            verification_us_max: max_u128(&verification_us),
            verification_us_avg: avg_u128(&verification_us),
            verification_us_median: median_u128(&verification_us),
            total_us_min: min_u128(&total_us),
            total_us_max: max_u128(&total_us),
            total_us_avg: avg_u128(&total_us),
            total_us_median: median_u128(&total_us),
            proof_generation_ns_min: min_u128(&proof_generation_ns),
            proof_generation_ns_max: max_u128(&proof_generation_ns),
            proof_generation_ns_avg: avg_u128(&proof_generation_ns),
            proof_generation_ns_median: median_u128(&proof_generation_ns),
            verification_ns_min: min_u128(&verification_ns),
            verification_ns_max: max_u128(&verification_ns),
            verification_ns_avg: avg_u128(&verification_ns),
            verification_ns_median: median_u128(&verification_ns),
            total_ns_min: min_u128(&total_ns),
            total_ns_max: max_u128(&total_ns),
            total_ns_avg: avg_u128(&total_ns),
            total_ns_median: median_u128(&total_ns),
            proof_bytes_min: min(&proof_bytes),
            proof_bytes_max: max(&proof_bytes),
            proof_bytes_avg: avg(&proof_bytes),
            benchmark_ready: false,
            notice: REPEAT_NOTICE.to_owned(),
            run_results,
        }
    }
}

pub fn write_aggregate(path: &Path, aggregate: &RepeatAggregate) -> Result<(), RepeatError> {
    let json = serde_json::to_string_pretty(aggregate).map_err(RepeatError::Json)?;
    fs::write(path, format!("{json}\n")).map_err(|source| RepeatError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn min(values: &[u64]) -> Option<u64> {
    values.iter().copied().min()
}

fn max(values: &[u64]) -> Option<u64> {
    values.iter().copied().max()
}

fn avg(values: &[u64]) -> Option<f64> {
    if values.is_empty() {
        None
    } else {
        Some(values.iter().sum::<u64>() as f64 / values.len() as f64)
    }
}

fn median(values: &[u64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }

    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 0 {
        Some((sorted[mid - 1] as f64 + sorted[mid] as f64) / 2.0)
    } else {
        Some(sorted[mid] as f64)
    }
}

fn min_u128(values: &[u128]) -> Option<u128> {
    values.iter().copied().min()
}

fn max_u128(values: &[u128]) -> Option<u128> {
    values.iter().copied().max()
}

fn avg_u128(values: &[u128]) -> Option<f64> {
    if values.is_empty() {
        None
    } else {
        Some(values.iter().sum::<u128>() as f64 / values.len() as f64)
    }
}

fn median_u128(values: &[u128]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }

    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 0 {
        Some((sorted[mid - 1] as f64 + sorted[mid] as f64) / 2.0)
    } else {
        Some(sorted[mid] as f64)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RepeatError {
    #[error("I/O failed for {path}: {source}")]
    Io {
        path: std::path::PathBuf,
        source: std::io::Error,
    },
    #[error("JSON serialization failed: {0}")]
    Json(serde_json::Error),
}
