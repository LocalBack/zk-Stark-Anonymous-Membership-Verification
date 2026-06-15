use crate::air::{AirPublicInputs, CompactMembershipAir};
use crate::field::GoldilocksElement;
use crate::trace::PublicInputs;
use serde::{Deserialize, Serialize};
use std::time::Duration;

pub const ARTIFACT_SCHEMA_VERSION: &str = "compact-membership-cli-v1";
pub const CANONICAL_FIXTURE: &str = "canonical";
pub const FAKE_MEMBER_INVALID_FIXTURE: &str = "fake-member-invalid";
pub const FAKE_MEMBER_WRONG_ROOT_FIXTURE: &str = "fake-member-wrong-root";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct StatementPublicInputsRecord {
    pub merkle_root: u64,
    pub epoch_id: u64,
    pub action_tag: u64,
    pub challenge_nonce: u64,
    pub statement_version: u64,
}

impl From<&PublicInputs> for StatementPublicInputsRecord {
    fn from(value: &PublicInputs) -> Self {
        Self {
            merkle_root: value.merkle_root.as_u64(),
            epoch_id: value.epoch_id.as_u64(),
            action_tag: value.action_tag.as_u64(),
            challenge_nonce: value.challenge_nonce.as_u64(),
            statement_version: value.statement_version.as_u64(),
        }
    }
}

impl StatementPublicInputsRecord {
    fn to_public_inputs(&self) -> PublicInputs {
        PublicInputs {
            merkle_root: fe(self.merkle_root),
            epoch_id: fe(self.epoch_id),
            action_tag: fe(self.action_tag),
            challenge_nonce: fe(self.challenge_nonce),
            statement_version: fe(self.statement_version),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PublicInputsArtifact {
    pub schema_version: String,
    pub fixture: String,
    pub fixed_depth: usize,
    pub statement: StatementPublicInputsRecord,
    pub nullifier: u64,
    pub freshness_binding: u64,
    pub nullifier_input_commitment: u64,
    pub freshness_input_commitment: u64,
    pub freshness_bind_mid_state: u64,
    pub freshness_bind_absorb_s1: u64,
    pub nullifier_bind_mid_state: u64,
    pub nullifier_bind_absorb_s1: u64,
    pub nullifier_bind_mid_h1: u64,
    pub nullifier_bind_mid_h2: u64,
    pub nullifier_bind_absorb_s2: u64,
    pub leaf_perm_sbox_s1: u64,
    pub leaf_perm_sbox_s2: u64,
    pub leaf_perm_mds_s0: u64,
    pub leaf_perm_mds_s1: u64,
    pub leaf_perm_mds_s2: u64,
    pub leaf_round1_pre_sbox_s0: u64,
    pub leaf_round1_pre_sbox_s1: u64,
    pub leaf_round1_pre_sbox_s2: u64,
}

impl PublicInputsArtifact {
    pub fn from_air_public_inputs(inputs: &AirPublicInputs, fixture: &str) -> Self {
        Self {
            schema_version: ARTIFACT_SCHEMA_VERSION.to_owned(),
            fixture: fixture.to_owned(),
            fixed_depth: inputs.fixed_depth,
            statement: StatementPublicInputsRecord::from(&inputs.statement),
            nullifier: inputs.nullifier.as_u64(),
            freshness_binding: inputs.freshness_binding.as_u64(),
            nullifier_input_commitment: inputs.nullifier_input_commitment.as_u64(),
            freshness_input_commitment: inputs.freshness_input_commitment.as_u64(),
            freshness_bind_mid_state: inputs.freshness_bind_mid_state.as_u64(),
            freshness_bind_absorb_s1: inputs.freshness_bind_absorb_s1.as_u64(),
            nullifier_bind_mid_state: inputs.nullifier_bind_mid_state.as_u64(),
            nullifier_bind_absorb_s1: inputs.nullifier_bind_absorb_s1.as_u64(),
            nullifier_bind_mid_h1: inputs.nullifier_bind_mid_h1.as_u64(),
            nullifier_bind_mid_h2: inputs.nullifier_bind_mid_h2.as_u64(),
            nullifier_bind_absorb_s2: inputs.nullifier_bind_absorb_s2.as_u64(),
            leaf_perm_sbox_s1: inputs.leaf_perm_sbox_s1.as_u64(),
            leaf_perm_sbox_s2: inputs.leaf_perm_sbox_s2.as_u64(),
            leaf_perm_mds_s0: inputs.leaf_perm_mds_s0.as_u64(),
            leaf_perm_mds_s1: inputs.leaf_perm_mds_s1.as_u64(),
            leaf_perm_mds_s2: inputs.leaf_perm_mds_s2.as_u64(),
            leaf_round1_pre_sbox_s0: inputs.leaf_round1_pre_sbox_s0.as_u64(),
            leaf_round1_pre_sbox_s1: inputs.leaf_round1_pre_sbox_s1.as_u64(),
            leaf_round1_pre_sbox_s2: inputs.leaf_round1_pre_sbox_s2.as_u64(),
        }
    }

    pub fn to_air_public_inputs(&self) -> AirPublicInputs {
        AirPublicInputs {
            statement: self.statement.to_public_inputs(),
            nullifier: fe(self.nullifier),
            freshness_binding: fe(self.freshness_binding),
            fixed_depth: self.fixed_depth,
            nullifier_input_commitment: fe(self.nullifier_input_commitment),
            freshness_input_commitment: fe(self.freshness_input_commitment),
            freshness_bind_mid_state: fe(self.freshness_bind_mid_state),
            freshness_bind_absorb_s1: fe(self.freshness_bind_absorb_s1),
            nullifier_bind_mid_state: fe(self.nullifier_bind_mid_state),
            nullifier_bind_absorb_s1: fe(self.nullifier_bind_absorb_s1),
            nullifier_bind_mid_h1: fe(self.nullifier_bind_mid_h1),
            nullifier_bind_mid_h2: fe(self.nullifier_bind_mid_h2),
            nullifier_bind_absorb_s2: fe(self.nullifier_bind_absorb_s2),
            leaf_perm_sbox_s1: fe(self.leaf_perm_sbox_s1),
            leaf_perm_sbox_s2: fe(self.leaf_perm_sbox_s2),
            leaf_perm_mds_s0: fe(self.leaf_perm_mds_s0),
            leaf_perm_mds_s1: fe(self.leaf_perm_mds_s1),
            leaf_perm_mds_s2: fe(self.leaf_perm_mds_s2),
            leaf_round1_pre_sbox_s0: fe(self.leaf_round1_pre_sbox_s0),
            leaf_round1_pre_sbox_s1: fe(self.leaf_round1_pre_sbox_s1),
            leaf_round1_pre_sbox_s2: fe(self.leaf_round1_pre_sbox_s2),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct VerificationArtifact {
    pub schema_version: String,
    pub fixture: String,
    pub success: bool,
    pub status: String,
    pub error: Option<String>,
}

impl VerificationArtifact {
    pub fn verified(fixture: &str) -> Self {
        Self {
            schema_version: ARTIFACT_SCHEMA_VERSION.to_owned(),
            fixture: fixture.to_owned(),
            success: true,
            status: "verified".to_owned(),
            error: None,
        }
    }

    pub fn rejected(fixture: &str, error: String) -> Self {
        Self {
            schema_version: ARTIFACT_SCHEMA_VERSION.to_owned(),
            fixture: fixture.to_owned(),
            success: false,
            status: "rejected".to_owned(),
            error: Some(error),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ErrorArtifact {
    pub schema_version: String,
    pub fixture: String,
    pub stage: String,
    pub kind: String,
    pub message: String,
}

impl ErrorArtifact {
    pub fn new(fixture: &str, stage: &str, kind: &str, message: String) -> Self {
        Self {
            schema_version: ARTIFACT_SCHEMA_VERSION.to_owned(),
            fixture: fixture.to_owned(),
            stage: stage.to_owned(),
            kind: kind.to_owned(),
            message,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TimingsArtifact {
    pub schema_version: String,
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
    #[serde(default)]
    pub timer_resolution_note: Option<String>,
    pub includes_compile_time: bool,
    pub failure_stage: Option<String>,
}

impl TimingsArtifact {
    pub fn new(
        proof_generation: Option<Duration>,
        verification: Option<Duration>,
        total: Duration,
    ) -> Self {
        Self {
            schema_version: ARTIFACT_SCHEMA_VERSION.to_owned(),
            proof_generation_ms: proof_generation.map(duration_ms),
            verification_ms: verification.map(duration_ms),
            total_ms: duration_ms(total),
            proof_generation_us: proof_generation.map(|duration| duration.as_micros()),
            proof_generation_ns: proof_generation.map(|duration| duration.as_nanos()),
            verification_us: verification.map(|duration| duration.as_micros()),
            verification_ns: verification.map(|duration| duration.as_nanos()),
            total_us: Some(total.as_micros()),
            total_ns: Some(total.as_nanos()),
            timer_resolution_note: Some(
                "Durations use std::time::Instant; reported precision does not imply timer accuracy."
                    .to_owned(),
            ),
            includes_compile_time: false,
            failure_stage: None,
        }
    }

    pub fn with_failure_stage(mut self, failure_stage: &str) -> Self {
        self.failure_stage = Some(failure_stage.to_owned());
        self
    }
}

fn duration_ms(duration: Duration) -> u64 {
    duration.as_millis().try_into().unwrap_or(u64::MAX)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RunSummaryArtifact {
    pub schema_version: String,
    pub command: String,
    pub fixture: String,
    pub artifact_dir: String,
    pub proof_file: String,
    pub public_inputs_file: String,
    pub verification_file: Option<String>,
    pub timings_file: String,
    #[serde(default)]
    pub environment_file: Option<String>,
    pub run_summary_file: String,
    pub error_file: Option<String>,
    pub proof_bytes: u64,
    pub proof_generation_success: Option<bool>,
    pub verification_success: Option<bool>,
    pub overall_status: String,
    pub failure_stage: Option<String>,
    pub error_kind: Option<String>,
    pub error_message: Option<String>,
    pub statement_relations: Vec<String>,
    pub benchmark_ready: bool,
    pub notice: String,
}

impl RunSummaryArtifact {
    pub fn success(
        command: &str,
        fixture: &str,
        artifact_dir: String,
        proof_bytes: u64,
        proof_generation_success: Option<bool>,
        verification_success: Option<bool>,
        verification_file: Option<&str>,
        notice: &str,
    ) -> Self {
        Self::new(
            command,
            fixture,
            artifact_dir,
            proof_bytes,
            proof_generation_success,
            verification_success,
            "success",
            None,
            None,
            None,
            verification_file,
            notice,
        )
    }

    pub fn failed(
        command: &str,
        fixture: &str,
        artifact_dir: String,
        proof_bytes: u64,
        proof_generation_success: Option<bool>,
        verification_success: Option<bool>,
        failure_stage: &str,
        error: &ErrorArtifact,
        verification_file: Option<&str>,
        notice: &str,
    ) -> Self {
        Self::new(
            command,
            fixture,
            artifact_dir,
            proof_bytes,
            proof_generation_success,
            verification_success,
            "failed",
            Some(failure_stage),
            Some(error.kind.as_str()),
            Some(error.message.as_str()),
            verification_file,
            notice,
        )
    }

    fn new(
        command: &str,
        fixture: &str,
        artifact_dir: String,
        proof_bytes: u64,
        proof_generation_success: Option<bool>,
        verification_success: Option<bool>,
        overall_status: &str,
        failure_stage: Option<&str>,
        error_kind: Option<&str>,
        error_message: Option<&str>,
        verification_file: Option<&str>,
        notice: &str,
    ) -> Self {
        Self {
            schema_version: ARTIFACT_SCHEMA_VERSION.to_owned(),
            command: command.to_owned(),
            fixture: fixture.to_owned(),
            artifact_dir,
            proof_file: "proof.bin".to_owned(),
            public_inputs_file: "public_inputs.json".to_owned(),
            verification_file: verification_file.map(str::to_owned),
            timings_file: "timings.json".to_owned(),
            environment_file: Some("environment.json".to_owned()),
            run_summary_file: "run_summary.json".to_owned(),
            error_file: error_kind.map(|_| "error.json".to_owned()),
            proof_bytes,
            proof_generation_success,
            verification_success,
            overall_status: overall_status.to_owned(),
            failure_stage: failure_stage.map(str::to_owned),
            error_kind: error_kind.map(str::to_owned),
            error_message: error_message.map(str::to_owned),
            statement_relations: CompactMembershipAir::statement_relations()
                .into_iter()
                .map(str::to_owned)
                .collect(),
            benchmark_ready: false,
            notice: notice.to_owned(),
        }
    }
}

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}
