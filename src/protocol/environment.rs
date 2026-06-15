use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::types::ARTIFACT_SCHEMA_VERSION;

const UNKNOWN: &str = "unknown";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EnvironmentArtifact {
    pub schema_version: String,
    pub os: String,
    pub architecture: String,
    pub kernel_or_system_version: String,
    pub cpu_model: String,
    pub logical_cores: String,
    pub memory_total_kb: String,
    pub rustc_version: String,
    pub cargo_version: String,
    pub winterfell_version: String,
    pub build_profile: String,
    pub compile_time_included: bool,
    pub measurement_mode: String,
    pub collected_at_unix_timestamp: u64,
}

impl EnvironmentArtifact {
    pub fn collect() -> Self {
        Self {
            schema_version: ARTIFACT_SCHEMA_VERSION.to_owned(),
            os: env::consts::OS.to_owned(),
            architecture: env::consts::ARCH.to_owned(),
            kernel_or_system_version: system_version(),
            cpu_model: cpu_model(),
            logical_cores: std::thread::available_parallelism()
                .map(|cores| cores.get().to_string())
                .unwrap_or_else(|_| UNKNOWN.to_owned()),
            memory_total_kb: memory_total_kb(),
            rustc_version: command_version("rustc", &["--version"]),
            cargo_version: command_version("cargo", &["--version"]),
            winterfell_version: dependency_version(include_str!("../../Cargo.lock"), "winterfell"),
            build_profile: if cfg!(debug_assertions) {
                "debug".to_owned()
            } else {
                "release".to_owned()
            },
            compile_time_included: false,
            measurement_mode: "std::time::Instant operational runtime measurement".to_owned(),
            collected_at_unix_timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0),
        }
    }
}

pub fn write_environment(path: &Path) -> Result<(), EnvironmentError> {
    let json = serde_json::to_string_pretty(&EnvironmentArtifact::collect())
        .map_err(EnvironmentError::Json)?;
    fs::write(path, format!("{json}\n")).map_err(|source| EnvironmentError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn command_version(program: &str, args: &[&str]) -> String {
    Command::new(program)
        .args(args)
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|output| output.trim().to_owned())
        .filter(|output| !output.is_empty())
        .unwrap_or_else(|| UNKNOWN.to_owned())
}

fn system_version() -> String {
    let uname = command_version("uname", &["-a"]);
    if uname != UNKNOWN {
        return uname;
    }

    if cfg!(windows) {
        return command_version("cmd", &["/C", "ver"]);
    }
    UNKNOWN.to_owned()
}

fn cpu_model() -> String {
    read_keyed_proc_value("/proc/cpuinfo", &["model name", "hardware"])
        .or_else(|| env::var("PROCESSOR_IDENTIFIER").ok())
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| UNKNOWN.to_owned())
}

fn memory_total_kb() -> String {
    read_keyed_proc_value("/proc/meminfo", &["MemTotal"])
        .and_then(|value| value.split_whitespace().next().map(str::to_owned))
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| UNKNOWN.to_owned())
}

fn read_keyed_proc_value(path: &str, keys: &[&str]) -> Option<String> {
    let contents = fs::read_to_string(path).ok()?;
    contents.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        keys.iter()
            .any(|candidate| key.trim().eq_ignore_ascii_case(candidate))
            .then(|| value.trim().to_owned())
    })
}

fn dependency_version(lockfile: &str, dependency: &str) -> String {
    let marker = format!("name = \"{dependency}\"");
    lockfile
        .split("[[package]]")
        .find(|package| package.lines().any(|line| line.trim() == marker))
        .and_then(|package| {
            package.lines().find_map(|line| {
                line.trim()
                    .strip_prefix("version = \"")
                    .and_then(|version| version.strip_suffix('"'))
                    .map(str::to_owned)
            })
        })
        .unwrap_or_else(|| UNKNOWN.to_owned())
}

#[derive(Debug, thiserror::Error)]
pub enum EnvironmentError {
    #[error("I/O failed for {path}: {source}")]
    Io {
        path: std::path::PathBuf,
        source: std::io::Error,
    },
    #[error("JSON serialization failed: {0}")]
    Json(serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::{command_version, dependency_version, EnvironmentArtifact, UNKNOWN};

    #[test]
    fn test_environment_json_contains_rustc_and_cargo_fields() {
        let environment = EnvironmentArtifact::collect();
        assert!(!environment.rustc_version.is_empty());
        assert!(!environment.cargo_version.is_empty());
    }

    #[test]
    fn test_environment_json_uses_unknown_for_missing_values_instead_of_panicking() {
        assert_eq!(dependency_version("", "winterfell"), UNKNOWN);
        assert_eq!(
            command_version("definitely-not-an-installed-command", &[]),
            UNKNOWN
        );
    }
}
