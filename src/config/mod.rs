use serde::Deserialize;
use std::fs;
use std::path::Path;

#[derive(Debug, Deserialize, Clone)]
pub struct SecurityProfile {
    pub profile_name: String,
    pub security_level_bits: u32,
    pub query_count: u32,
    pub blowup_factor: u32,
    pub fri_folding_factor: u32,
    pub notes: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("toml parse error: {0}")]
    Toml(#[from] toml::de::Error),
}

pub fn load_profile<P: AsRef<Path>>(path: P) -> Result<SecurityProfile, ConfigError> {
    let content = fs::read_to_string(path)?;
    let profile: SecurityProfile = toml::from_str(&content)?;
    Ok(profile)
}
