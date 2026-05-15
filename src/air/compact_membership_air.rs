use crate::air::types::{
    from_winterfell_base, to_winterfell_base, AirAlignedTrace, AirPublicInputs, AirValidationError,
    TraceColumn,
};
use crate::field::GoldilocksElement;
use crate::hash::poseidon_baseline::{
    freshness_bind_absorb_s1 as compute_freshness_bind_absorb_s1, freshness_bind_intermediate_full,
    freshness_hash_from_commitment, freshness_relation_guard,
    leaf_perm_mds_s0 as compute_leaf_mds_s0, leaf_perm_mds_s1 as compute_leaf_mds_s1,
    leaf_perm_mds_s2 as compute_leaf_mds_s2, leaf_perm_sbox_s0_const,
    leaf_round1_pre_sbox_s0 as compute_leaf_round1_pre_sbox_s0,
    leaf_round1_pre_sbox_s1 as compute_leaf_round1_pre_sbox_s1,
    leaf_round1_pre_sbox_s2 as compute_leaf_round1_pre_sbox_s2,
    merkle_parent_absorb_left as compute_merkle_parent_absorb_left,
    merkle_parent_absorb_right as compute_merkle_parent_absorb_right, merkle_parent_hash,
    merkle_parent_round0_mds_s0 as compute_merkle_parent_round0_mds_s0,
    merkle_parent_round0_mds_s1 as compute_merkle_parent_round0_mds_s1,
    merkle_parent_round0_mds_s2 as compute_merkle_parent_round0_mds_s2,
    merkle_parent_round0_pre_sbox_s1 as compute_merkle_parent_round0_pre_sbox_s1,
    merkle_parent_round0_pre_sbox_s2 as compute_merkle_parent_round0_pre_sbox_s2,
    merkle_parent_round0_sbox_s0_const,
    merkle_parent_round0_sbox_s1 as compute_merkle_parent_round0_sbox_s1,
    merkle_parent_round0_sbox_s2 as compute_merkle_parent_round0_sbox_s2,
    merkle_parent_round1_pre_sbox_s0 as compute_merkle_parent_round1_pre_sbox_s0,
    merkle_parent_round1_pre_sbox_s1 as compute_merkle_parent_round1_pre_sbox_s1,
    merkle_parent_round1_pre_sbox_s2 as compute_merkle_parent_round1_pre_sbox_s2,
    nullifier_bind_absorb_s1 as compute_nullifier_bind_absorb_s1,
    nullifier_bind_absorb_s2 as compute_nullifier_bind_absorb_s2, nullifier_bind_intermediate_full,
    nullifier_hash_from_commitment, nullifier_relation_guard, public_context_hash, round_constant,
    FRESHNESS_BIND_INPUT_COUNT, MERKLE_PARENT_INPUT_COUNT, NULLIFIER_BIND_INPUT_COUNT,
};
use crate::trace::{Stage, TraceRow, TraceTable};
use winterfell::math::{fields::f64::BaseElement, FieldElement};
use winterfell::{
    Air, AirContext, Assertion, EvaluationFrame, FieldExtension, ProofOptions, TraceInfo,
    TraceTable as WinterfellTraceTable, TransitionConstraintDegree,
};

pub const COMPACT_AIR_NUM_TRANSITION_CONSTRAINTS: usize = 49;
pub const COMPACT_AIR_NUM_ASSERTIONS: usize = 27;

const STAGE_INIT: u32 = 0;
const STAGE_MEMBERSHIP_MERKLE: u32 = 1;
const STAGE_NULLIFIER: u32 = 2;
const STAGE_FRESHNESS: u32 = 3;
const STAGE_FINALIZE: u32 = 4;

#[derive(Clone, Eq, PartialEq)]
pub struct CompactMembershipAir {
    context: AirContext<BaseElement>,
    fixed_depth: usize,
    public_inputs: AirPublicInputs,
}

impl CompactMembershipAir {
    pub fn new(fixed_depth: usize, public_inputs: AirPublicInputs) -> Self {
        Self::with_options(fixed_depth, public_inputs, Self::default_proof_options())
    }

    pub fn with_options(
        fixed_depth: usize,
        mut public_inputs: AirPublicInputs,
        options: ProofOptions,
    ) -> Self {
        public_inputs.fixed_depth = fixed_depth;
        let trace_info = TraceInfo::new(Self::trace_width(), winterfell_trace_len(fixed_depth));
        <Self as Air>::new(trace_info, public_inputs, options)
    }

    pub fn default_proof_options() -> ProofOptions {
        ProofOptions::new(32, 8, 0, FieldExtension::None, 8, 31)
    }

    pub fn trace_width() -> usize {
        TraceColumn::COUNT
    }

    pub fn statement_relations() -> [&'static str; 3] {
        ["membership", "nullifier", "freshness"]
    }

    pub fn map_trace_columns(trace: &TraceTable) -> Result<AirAlignedTrace, AirValidationError> {
        let mut columns = vec![Vec::with_capacity(trace.rows().len()); TraceColumn::COUNT];

        for row in trace.rows() {
            columns[TraceColumn::Clk.index()].push(GoldilocksElement::new(row.clk as u64));
            columns[TraceColumn::Stage.index()].push(stage_as_field(row.stage));
            columns[TraceColumn::LeafState.index()].push(row.leaf_state);
            columns[TraceColumn::LeafPreimageLength.index()].push(row.leaf_preimage_length);
            columns[TraceColumn::LeafPreimageC1.index()].push(row.leaf_preimage_c1);
            columns[TraceColumn::LeafPreimageC2.index()].push(row.leaf_preimage_c2);
            columns[TraceColumn::LeafBindAbsorbS1.index()].push(row.leaf_bind_absorb_s1);
            columns[TraceColumn::LeafBindAbsorbS2.index()].push(row.leaf_bind_absorb_s2);
            columns[TraceColumn::LeafPermSboxS1.index()].push(row.leaf_perm_sbox_s1);
            columns[TraceColumn::LeafPermSboxS2.index()].push(row.leaf_perm_sbox_s2);
            columns[TraceColumn::MerkleLeft.index()].push(row.merkle_left);
            columns[TraceColumn::MerkleRight.index()].push(row.merkle_right);
            columns[TraceColumn::MerkleState.index()].push(row.merkle_state);
            columns[TraceColumn::MerkleParentAbsorbLeft.index()]
                .push(row.merkle_parent_absorb_left);
            columns[TraceColumn::MerkleParentAbsorbRight.index()]
                .push(row.merkle_parent_absorb_right);
            columns[TraceColumn::MerkleParentRound0PreSboxS1.index()]
                .push(row.merkle_parent_round0_pre_sbox_s1);
            columns[TraceColumn::MerkleParentRound0PreSboxS2.index()]
                .push(row.merkle_parent_round0_pre_sbox_s2);
            columns[TraceColumn::MerkleParentRound0SboxS1.index()]
                .push(row.merkle_parent_round0_sbox_s1);
            columns[TraceColumn::MerkleParentRound0SboxS2.index()]
                .push(row.merkle_parent_round0_sbox_s2);
            columns[TraceColumn::MerkleParentRound0MdsS0.index()]
                .push(row.merkle_parent_round0_mds_s0);
            columns[TraceColumn::MerkleParentRound0MdsS1.index()]
                .push(row.merkle_parent_round0_mds_s1);
            columns[TraceColumn::MerkleParentRound0MdsS2.index()]
                .push(row.merkle_parent_round0_mds_s2);
            columns[TraceColumn::MerkleParentRound1PreSboxS0.index()]
                .push(row.merkle_parent_round1_pre_sbox_s0);
            columns[TraceColumn::MerkleParentRound1PreSboxS1.index()]
                .push(row.merkle_parent_round1_pre_sbox_s1);
            columns[TraceColumn::MerkleParentRound1PreSboxS2.index()]
                .push(row.merkle_parent_round1_pre_sbox_s2);
            columns[TraceColumn::PathDirectionBit.index()].push(row.path_direction_bit);
            columns[TraceColumn::NullifierState.index()].push(row.nullifier_state);
            columns[TraceColumn::FreshnessState.index()].push(row.freshness_state);
            columns[TraceColumn::PublicInputAccumulator.index()].push(row.public_input_accumulator);
            columns[TraceColumn::NullifierRelationGuard.index()].push(row.nullifier_relation_guard);
            columns[TraceColumn::FreshnessRelationGuard.index()].push(row.freshness_relation_guard);
            columns[TraceColumn::NullifierInputCommitment.index()]
                .push(row.nullifier_input_commitment);
            columns[TraceColumn::FreshnessInputCommitment.index()]
                .push(row.freshness_input_commitment);
            columns[TraceColumn::FreshnessBindMidState.index()].push(row.freshness_bind_mid_state);
            columns[TraceColumn::FreshnessBindAbsorbS1.index()].push(row.freshness_bind_absorb_s1);
            columns[TraceColumn::NullifierBindMidState.index()].push(row.nullifier_bind_mid_state);
            columns[TraceColumn::NullifierBindAbsorbS1.index()].push(row.nullifier_bind_absorb_s1);
            columns[TraceColumn::NullifierBindMidH1.index()].push(row.nullifier_bind_mid_h1);
            columns[TraceColumn::NullifierBindMidH2.index()].push(row.nullifier_bind_mid_h2);
            columns[TraceColumn::NullifierBindAbsorbS2.index()].push(row.nullifier_bind_absorb_s2);
            columns[TraceColumn::LeafPermMdsS0.index()].push(row.leaf_perm_mds_s0);
            columns[TraceColumn::LeafPermMdsS1.index()].push(row.leaf_perm_mds_s1);
            columns[TraceColumn::LeafPermMdsS2.index()].push(row.leaf_perm_mds_s2);
            columns[TraceColumn::LeafRound1PreSboxS0.index()].push(row.leaf_round1_pre_sbox_s0);
            columns[TraceColumn::LeafRound1PreSboxS1.index()].push(row.leaf_round1_pre_sbox_s1);
            columns[TraceColumn::LeafRound1PreSboxS2.index()].push(row.leaf_round1_pre_sbox_s2);
        }

        Ok(AirAlignedTrace::new(columns))
    }

    pub fn to_winterfell_trace(
        trace: &TraceTable,
    ) -> Result<WinterfellTraceTable<BaseElement>, AirValidationError> {
        let aligned = Self::map_trace_columns(trace)?;
        if !aligned.length().is_power_of_two() {
            return Err(AirValidationError::NonPowerOfTwoWinterfellTraceLength {
                length: aligned.length(),
            });
        }

        let columns = (0..aligned.width())
            .map(|idx| {
                aligned
                    .column(trace_column_by_index(idx))
                    .expect("index bounded by aligned width")
                    .iter()
                    .copied()
                    .map(to_winterfell_base)
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();

        Ok(WinterfellTraceTable::init(columns))
    }

    pub fn validate(&self, trace: &TraceTable) -> Result<AirAlignedTrace, AirValidationError> {
        self.validate_trace_shape(trace)?;
        self.validate_boundary_constraints(trace)?;
        self.validate_transition_constraints(trace)?;
        Self::map_trace_columns(trace)
    }

    pub fn validate_boundary_constraints(
        &self,
        trace: &TraceTable,
    ) -> Result<(), AirValidationError> {
        self.validate_trace_shape(trace)?;

        let first = trace.rows().first().expect("shape checked");
        let last = trace.rows().last().expect("shape checked");
        let public_context = self.public_context();
        let nullifier_guard = self.nullifier_relation_guard();
        let freshness_guard = self.freshness_relation_guard();

        if first.public_input_accumulator != self.public_inputs.statement.statement_version {
            return Err(AirValidationError::InitialStatementVersionMismatch);
        }
        if first.leaf_state == GoldilocksElement::ZERO {
            return Err(AirValidationError::InitialLeafStateEmpty);
        }
        if last.merkle_state != self.public_inputs.statement.merkle_root {
            return Err(AirValidationError::TerminalMerkleRootMismatch);
        }
        if last.nullifier_state != self.public_inputs.nullifier {
            return Err(AirValidationError::TerminalNullifierMismatch);
        }
        if last.freshness_state != self.public_inputs.freshness_binding {
            return Err(AirValidationError::TerminalFreshnessMismatch);
        }
        if last.public_input_accumulator != public_context {
            return Err(AirValidationError::PublicInputAccumulatorMismatch { row: last.clk });
        }
        if first.nullifier_relation_guard != GoldilocksElement::ZERO {
            return Err(AirValidationError::NullifierRelationGuardMismatch { row: first.clk });
        }
        if first.freshness_relation_guard != GoldilocksElement::ZERO {
            return Err(AirValidationError::FreshnessRelationGuardMismatch { row: first.clk });
        }
        if first.nullifier_input_commitment != self.public_inputs.nullifier_input_commitment {
            return Err(AirValidationError::InitialNullifierCommitmentMismatch);
        }
        if first.freshness_input_commitment != self.public_inputs.freshness_input_commitment {
            return Err(AirValidationError::InitialFreshnessCommitmentMismatch);
        }
        if first.freshness_bind_mid_state != self.public_inputs.freshness_bind_mid_state {
            return Err(AirValidationError::InitialFreshnessBindMidStateMismatch);
        }
        if first.freshness_bind_absorb_s1 != self.public_inputs.freshness_bind_absorb_s1 {
            return Err(AirValidationError::InitialFreshnessBindAbsorbS1Mismatch);
        }
        if first.nullifier_bind_mid_state != self.public_inputs.nullifier_bind_mid_state {
            return Err(AirValidationError::InitialNullifierBindMidStateMismatch);
        }
        if first.nullifier_bind_absorb_s1 != self.public_inputs.nullifier_bind_absorb_s1 {
            return Err(AirValidationError::InitialNullifierBindAbsorbS1Mismatch);
        }
        if first.nullifier_bind_mid_h1 != self.public_inputs.nullifier_bind_mid_h1 {
            return Err(AirValidationError::InitialNullifierBindMidH1Mismatch);
        }
        if first.nullifier_bind_mid_h2 != self.public_inputs.nullifier_bind_mid_h2 {
            return Err(AirValidationError::InitialNullifierBindMidH2Mismatch);
        }
        if first.nullifier_bind_absorb_s2 != self.public_inputs.nullifier_bind_absorb_s2 {
            return Err(AirValidationError::InitialNullifierBindAbsorbS2Mismatch);
        }
        if first.leaf_perm_mds_s0 != self.public_inputs.leaf_perm_mds_s0 {
            return Err(AirValidationError::InitialLeafPermMdsS0Mismatch);
        }
        if first.leaf_perm_mds_s1 != self.public_inputs.leaf_perm_mds_s1 {
            return Err(AirValidationError::InitialLeafPermMdsS1Mismatch);
        }
        if first.leaf_perm_mds_s2 != self.public_inputs.leaf_perm_mds_s2 {
            return Err(AirValidationError::InitialLeafPermMdsS2Mismatch);
        }
        if first.leaf_round1_pre_sbox_s0 != self.public_inputs.leaf_round1_pre_sbox_s0 {
            return Err(AirValidationError::InitialLeafRound1PreSboxS0Mismatch);
        }
        if first.leaf_round1_pre_sbox_s1 != self.public_inputs.leaf_round1_pre_sbox_s1 {
            return Err(AirValidationError::InitialLeafRound1PreSboxS1Mismatch);
        }
        if first.leaf_round1_pre_sbox_s2 != self.public_inputs.leaf_round1_pre_sbox_s2 {
            return Err(AirValidationError::InitialLeafRound1PreSboxS2Mismatch);
        }
        if last.nullifier_relation_guard != nullifier_guard {
            return Err(AirValidationError::NullifierRelationGuardMismatch { row: last.clk });
        }
        if last.freshness_relation_guard != freshness_guard {
            return Err(AirValidationError::FreshnessRelationGuardMismatch { row: last.clk });
        }

        Ok(())
    }

    pub fn validate_transition_constraints(
        &self,
        trace: &TraceTable,
    ) -> Result<(), AirValidationError> {
        self.validate_trace_shape(trace)?;

        let public_context = self.public_context();
        let nullifier_guard = self.nullifier_relation_guard();
        let freshness_guard = self.freshness_relation_guard();
        let rows = trace.rows();

        for (idx, row) in rows.iter().enumerate() {
            if row.clk != idx {
                return Err(AirValidationError::InvalidClock { row: idx });
            }

            let expected = self.expected_stage(idx);
            if row.stage != expected {
                return Err(AirValidationError::InvalidStageProgression { row: idx });
            }

            if idx > 0 && row.public_input_accumulator != public_context {
                return Err(AirValidationError::PublicInputAccumulatorMismatch { row: idx });
            }

            if idx > 0 && row.leaf_state != rows[idx - 1].leaf_state {
                return Err(AirValidationError::LeafStateContinuityMismatch { row: idx });
            }
            if row.leaf_bind_absorb_s1 != row.leaf_preimage_length.add_mod(row.leaf_preimage_c1) {
                return Err(AirValidationError::LeafBindAbsorbS1Mismatch { row: idx });
            }
            if row.leaf_bind_absorb_s2 != row.leaf_preimage_c2 {
                return Err(AirValidationError::LeafBindAbsorbS2Mismatch { row: idx });
            }
            // SPRINT-22: validate leaf permutation S-box substep
            let expected_sbox_s1 =
                crate::hash::poseidon_baseline::leaf_perm_sbox_s1(row.leaf_bind_absorb_s1);
            if row.leaf_perm_sbox_s1 != expected_sbox_s1 {
                return Err(AirValidationError::LeafPermSboxS1Mismatch { row: idx });
            }
            let expected_sbox_s2 =
                crate::hash::poseidon_baseline::leaf_perm_sbox_s2(row.leaf_bind_absorb_s2);
            if row.leaf_perm_sbox_s2 != expected_sbox_s2 {
                return Err(AirValidationError::LeafPermSboxS2Mismatch { row: idx });
            }
            let expected_mds_s0 = compute_leaf_mds_s0(row.leaf_perm_sbox_s1, row.leaf_perm_sbox_s2);
            if row.leaf_perm_mds_s0 != expected_mds_s0 {
                return Err(AirValidationError::LeafPermMdsS0Mismatch { row: idx });
            }
            let expected_mds_s1 = compute_leaf_mds_s1(row.leaf_perm_sbox_s1, row.leaf_perm_sbox_s2);
            if row.leaf_perm_mds_s1 != expected_mds_s1 {
                return Err(AirValidationError::LeafPermMdsS1Mismatch { row: idx });
            }
            let expected_mds_s2 = compute_leaf_mds_s2(row.leaf_perm_sbox_s1, row.leaf_perm_sbox_s2);
            if row.leaf_perm_mds_s2 != expected_mds_s2 {
                return Err(AirValidationError::LeafPermMdsS2Mismatch { row: idx });
            }
            let expected_round1_s0 = compute_leaf_round1_pre_sbox_s0(row.leaf_perm_mds_s0);
            if row.leaf_round1_pre_sbox_s0 != expected_round1_s0 {
                return Err(AirValidationError::LeafRound1PreSboxS0Mismatch { row: idx });
            }
            let expected_round1_s1 = compute_leaf_round1_pre_sbox_s1(row.leaf_perm_mds_s1);
            if row.leaf_round1_pre_sbox_s1 != expected_round1_s1 {
                return Err(AirValidationError::LeafRound1PreSboxS1Mismatch { row: idx });
            }
            let expected_round1_s2 = compute_leaf_round1_pre_sbox_s2(row.leaf_perm_mds_s2);
            if row.leaf_round1_pre_sbox_s2 != expected_round1_s2 {
                return Err(AirValidationError::LeafRound1PreSboxS2Mismatch { row: idx });
            }
            if idx > 0 && row.leaf_preimage_length != rows[idx - 1].leaf_preimage_length {
                return Err(AirValidationError::LeafPreimageLengthMismatch { row: idx });
            }

            if idx > 0 && row.nullifier_input_commitment != rows[idx - 1].nullifier_input_commitment
            {
                return Err(AirValidationError::NullifierInputCommitmentMismatch { row: idx });
            }
            if idx > 0 && row.freshness_input_commitment != rows[idx - 1].freshness_input_commitment
            {
                return Err(AirValidationError::FreshnessInputCommitmentMismatch { row: idx });
            }
            if idx > 0 && row.freshness_bind_mid_state != rows[idx - 1].freshness_bind_mid_state {
                return Err(AirValidationError::FreshnessBindMidStateMismatch { row: idx });
            }
            let expected_freshness_absorb =
                compute_freshness_bind_absorb_s1(self.public_inputs.statement.merkle_root);
            if row.freshness_bind_absorb_s1 != expected_freshness_absorb {
                return Err(AirValidationError::FreshnessBindAbsorbS1Mismatch { row: idx });
            }
            if idx > 0 && row.nullifier_bind_mid_state != rows[idx - 1].nullifier_bind_mid_state {
                return Err(AirValidationError::NullifierBindMidStateMismatch { row: idx });
            }
            let expected_absorb_s1 =
                compute_nullifier_bind_absorb_s1(row.nullifier_input_commitment);
            if row.nullifier_bind_absorb_s1 != expected_absorb_s1 {
                return Err(AirValidationError::NullifierBindAbsorbS1Mismatch { row: idx });
            }
            if idx > 0 && row.nullifier_bind_mid_h1 != rows[idx - 1].nullifier_bind_mid_h1 {
                return Err(AirValidationError::NullifierBindMidH1Mismatch { row: idx });
            }
            if idx > 0 && row.nullifier_bind_mid_h2 != rows[idx - 1].nullifier_bind_mid_h2 {
                return Err(AirValidationError::NullifierBindMidH2Mismatch { row: idx });
            }
            let expected_absorb_s2 = compute_nullifier_bind_absorb_s2(
                row.nullifier_bind_mid_h1,
                self.public_inputs.statement.action_tag,
            );
            if row.nullifier_bind_absorb_s2 != expected_absorb_s2 {
                return Err(AirValidationError::NullifierBindAbsorbS2Mismatch { row: idx });
            }

            match row.stage {
                Stage::MembershipMerkle => {
                    self.validate_merkle_transition(rows, idx)?;
                    if row.nullifier_relation_guard != GoldilocksElement::ZERO {
                        return Err(AirValidationError::NullifierRelationGuardMismatch {
                            row: idx,
                        });
                    }
                    if row.freshness_relation_guard != GoldilocksElement::ZERO {
                        return Err(AirValidationError::FreshnessRelationGuardMismatch {
                            row: idx,
                        });
                    }
                }
                Stage::Nullifier => {
                    if row.merkle_state != rows[idx - 1].merkle_state {
                        return Err(AirValidationError::MerkleContinuityMismatch { row: idx });
                    }
                    if row.nullifier_state == GoldilocksElement::ZERO {
                        return Err(AirValidationError::NullifierProgressionMissing);
                    }
                    let (expected_mid, expected_mid_h1, expected_mid_h2) =
                        nullifier_bind_intermediate_full(
                            row.nullifier_input_commitment,
                            self.public_inputs.statement.epoch_id,
                        );
                    if row.nullifier_bind_mid_state != expected_mid {
                        return Err(AirValidationError::NullifierBindMidStateMismatch { row: idx });
                    }
                    if row.nullifier_bind_mid_h1 != expected_mid_h1 {
                        return Err(AirValidationError::NullifierBindMidH1Mismatch { row: idx });
                    }
                    if row.nullifier_bind_mid_h2 != expected_mid_h2 {
                        return Err(AirValidationError::NullifierBindMidH2Mismatch { row: idx });
                    }
                    let expected_nullifier = nullifier_hash_from_commitment(
                        row.nullifier_input_commitment,
                        self.public_inputs.statement.epoch_id,
                        self.public_inputs.statement.action_tag,
                    );
                    if row.nullifier_state != expected_nullifier {
                        return Err(AirValidationError::NullifierInputBindingMismatch { row: idx });
                    }
                    if row.nullifier_relation_guard != nullifier_guard {
                        return Err(AirValidationError::NullifierRelationGuardMismatch {
                            row: idx,
                        });
                    }
                    if row.freshness_relation_guard != GoldilocksElement::ZERO {
                        return Err(AirValidationError::FreshnessRelationGuardMismatch {
                            row: idx,
                        });
                    }
                }
                Stage::Freshness => {
                    if row.merkle_state != rows[idx - 1].merkle_state {
                        return Err(AirValidationError::MerkleContinuityMismatch { row: idx });
                    }
                    if row.nullifier_state != rows[idx - 1].nullifier_state {
                        return Err(AirValidationError::NullifierContinuityMismatch { row: idx });
                    }
                    if row.freshness_state == GoldilocksElement::ZERO {
                        return Err(AirValidationError::FreshnessProgressionMissing);
                    }
                    let (expected_freshness_mid, _, _) = freshness_bind_intermediate_full(
                        self.public_inputs.statement.merkle_root,
                        self.public_inputs.statement.epoch_id,
                    );
                    if row.freshness_bind_mid_state != expected_freshness_mid {
                        return Err(AirValidationError::FreshnessBindMidStateMismatch { row: idx });
                    }
                    let expected_freshness = freshness_hash_from_commitment(
                        self.public_inputs.statement.merkle_root,
                        self.public_inputs.statement.epoch_id,
                        self.public_inputs.statement.action_tag,
                        self.public_inputs.statement.challenge_nonce,
                        row.freshness_input_commitment,
                    );
                    if row.freshness_state != expected_freshness {
                        return Err(AirValidationError::FreshnessInputBindingMismatch { row: idx });
                    }
                    if row.nullifier_relation_guard != rows[idx - 1].nullifier_relation_guard {
                        return Err(AirValidationError::NullifierRelationGuardMismatch {
                            row: idx,
                        });
                    }
                    if row.nullifier_relation_guard != nullifier_guard {
                        return Err(AirValidationError::NullifierRelationGuardMismatch {
                            row: idx,
                        });
                    }
                    if row.freshness_relation_guard != freshness_guard {
                        return Err(AirValidationError::FreshnessRelationGuardMismatch {
                            row: idx,
                        });
                    }
                }
                Stage::Finalize => {
                    if row.merkle_state != rows[idx - 1].merkle_state {
                        return Err(AirValidationError::MerkleContinuityMismatch { row: idx });
                    }
                    if row.nullifier_state != rows[idx - 1].nullifier_state {
                        return Err(AirValidationError::NullifierContinuityMismatch { row: idx });
                    }
                    if row.freshness_state != rows[idx - 1].freshness_state {
                        return Err(AirValidationError::FreshnessContinuityMismatch { row: idx });
                    }
                    if row.nullifier_relation_guard != rows[idx - 1].nullifier_relation_guard {
                        return Err(AirValidationError::NullifierRelationGuardMismatch {
                            row: idx,
                        });
                    }
                    if row.freshness_relation_guard != rows[idx - 1].freshness_relation_guard {
                        return Err(AirValidationError::FreshnessRelationGuardMismatch {
                            row: idx,
                        });
                    }
                }
                Stage::Init => {
                    if row.nullifier_relation_guard != GoldilocksElement::ZERO {
                        return Err(AirValidationError::NullifierRelationGuardMismatch {
                            row: idx,
                        });
                    }
                    if row.freshness_relation_guard != GoldilocksElement::ZERO {
                        return Err(AirValidationError::FreshnessRelationGuardMismatch {
                            row: idx,
                        });
                    }
                }
            }
        }

        Ok(())
    }

    pub fn evaluate_transition_pair(
        &self,
        current: &TraceRow,
        next: &TraceRow,
    ) -> Vec<GoldilocksElement> {
        let frame = EvaluationFrame::from_rows(row_to_winterfell(current), row_to_winterfell(next));
        let mut result = vec![BaseElement::ZERO; COMPACT_AIR_NUM_TRANSITION_CONSTRAINTS];
        self.evaluate_transition(&frame, &[], &mut result);
        result.into_iter().map(from_winterfell_base).collect()
    }

    fn validate_trace_shape(&self, trace: &TraceTable) -> Result<(), AirValidationError> {
        let expected = self.fixed_depth + 4;
        let actual = trace.rows().len();
        if actual != expected {
            return Err(AirValidationError::InvalidTraceLength { expected, actual });
        }
        if trace.fixed_depth() != self.fixed_depth {
            return Err(AirValidationError::InvalidTraceLength {
                expected,
                actual: trace.fixed_depth() + 4,
            });
        }
        Ok(())
    }

    fn expected_stage(&self, row: usize) -> Stage {
        if row == 0 {
            Stage::Init
        } else if row <= self.fixed_depth {
            Stage::MembershipMerkle
        } else if row == self.fixed_depth + 1 {
            Stage::Nullifier
        } else if row == self.fixed_depth + 2 {
            Stage::Freshness
        } else {
            Stage::Finalize
        }
    }

    fn validate_merkle_transition(
        &self,
        rows: &[TraceRow],
        row: usize,
    ) -> Result<(), AirValidationError> {
        let previous_merkle_state = rows[row - 1].merkle_state;
        let current = &rows[row];

        match current.path_direction_bit.as_u64() {
            0 => {
                if current.merkle_left != previous_merkle_state {
                    return Err(AirValidationError::PathDirectionEffectMismatch { row });
                }
            }
            1 => {
                if current.merkle_right != previous_merkle_state {
                    return Err(AirValidationError::PathDirectionEffectMismatch { row });
                }
            }
            _ => return Err(AirValidationError::InvalidPathDirectionBit { row }),
        }

        if current.merkle_state != merkle_parent_hash(current.merkle_left, current.merkle_right) {
            return Err(AirValidationError::MerkleParentHashMismatch { row });
        }
        if current.merkle_parent_absorb_left
            != compute_merkle_parent_absorb_left(current.merkle_left)
        {
            return Err(AirValidationError::MerkleParentAbsorbLeftMismatch { row });
        }
        if current.merkle_parent_absorb_right
            != compute_merkle_parent_absorb_right(current.merkle_right)
        {
            return Err(AirValidationError::MerkleParentAbsorbRightMismatch { row });
        }
        let expected_pre_sbox_s1 =
            compute_merkle_parent_round0_pre_sbox_s1(current.merkle_parent_absorb_left);
        if current.merkle_parent_round0_pre_sbox_s1 != expected_pre_sbox_s1 {
            return Err(AirValidationError::MerkleParentRound0PreSboxS1Mismatch { row });
        }
        let expected_pre_sbox_s2 =
            compute_merkle_parent_round0_pre_sbox_s2(current.merkle_parent_absorb_right);
        if current.merkle_parent_round0_pre_sbox_s2 != expected_pre_sbox_s2 {
            return Err(AirValidationError::MerkleParentRound0PreSboxS2Mismatch { row });
        }
        let expected_sbox_s1 =
            compute_merkle_parent_round0_sbox_s1(current.merkle_parent_round0_pre_sbox_s1);
        if current.merkle_parent_round0_sbox_s1 != expected_sbox_s1 {
            return Err(AirValidationError::MerkleParentRound0SboxS1Mismatch { row });
        }
        let expected_sbox_s2 =
            compute_merkle_parent_round0_sbox_s2(current.merkle_parent_round0_pre_sbox_s2);
        if current.merkle_parent_round0_sbox_s2 != expected_sbox_s2 {
            return Err(AirValidationError::MerkleParentRound0SboxS2Mismatch { row });
        }
        let expected_mds_s0 = compute_merkle_parent_round0_mds_s0(
            current.merkle_parent_round0_sbox_s1,
            current.merkle_parent_round0_sbox_s2,
        );
        if current.merkle_parent_round0_mds_s0 != expected_mds_s0 {
            return Err(AirValidationError::MerkleParentRound0MdsS0Mismatch { row });
        }
        let expected_mds_s1 = compute_merkle_parent_round0_mds_s1(
            current.merkle_parent_round0_sbox_s1,
            current.merkle_parent_round0_sbox_s2,
        );
        if current.merkle_parent_round0_mds_s1 != expected_mds_s1 {
            return Err(AirValidationError::MerkleParentRound0MdsS1Mismatch { row });
        }
        let expected_mds_s2 = compute_merkle_parent_round0_mds_s2(
            current.merkle_parent_round0_sbox_s1,
            current.merkle_parent_round0_sbox_s2,
        );
        if current.merkle_parent_round0_mds_s2 != expected_mds_s2 {
            return Err(AirValidationError::MerkleParentRound0MdsS2Mismatch { row });
        }
        let expected_round1_s0 =
            compute_merkle_parent_round1_pre_sbox_s0(current.merkle_parent_round0_mds_s0);
        if current.merkle_parent_round1_pre_sbox_s0 != expected_round1_s0 {
            return Err(AirValidationError::MerkleParentRound1PreSboxS0Mismatch { row });
        }
        let expected_round1_s1 =
            compute_merkle_parent_round1_pre_sbox_s1(current.merkle_parent_round0_mds_s1);
        if current.merkle_parent_round1_pre_sbox_s1 != expected_round1_s1 {
            return Err(AirValidationError::MerkleParentRound1PreSboxS1Mismatch { row });
        }
        let expected_round1_s2 =
            compute_merkle_parent_round1_pre_sbox_s2(current.merkle_parent_round0_mds_s2);
        if current.merkle_parent_round1_pre_sbox_s2 != expected_round1_s2 {
            return Err(AirValidationError::MerkleParentRound1PreSboxS2Mismatch { row });
        }

        Ok(())
    }

    fn public_context(&self) -> GoldilocksElement {
        public_context_hash(
            self.public_inputs.statement.merkle_root,
            self.public_inputs.statement.epoch_id,
            self.public_inputs.statement.action_tag,
            self.public_inputs.statement.challenge_nonce,
            self.public_inputs.statement.statement_version,
        )
    }

    fn public_context_base(&self) -> BaseElement {
        to_winterfell_base(self.public_context())
    }

    fn action_tag_base(&self) -> BaseElement {
        to_winterfell_base(self.public_inputs.statement.action_tag)
    }

    fn leaf_sbox_s0_base(&self) -> BaseElement {
        to_winterfell_base(leaf_perm_sbox_s0_const())
    }

    fn parent_sbox_s0_base(&self) -> BaseElement {
        to_winterfell_base(merkle_parent_round0_sbox_s0_const())
    }

    fn leaf_round1_rc_base(&self, lane: usize) -> BaseElement {
        to_winterfell_base(round_constant(1, lane))
    }

    fn parent_round0_rc_base(&self, lane: usize) -> BaseElement {
        to_winterfell_base(round_constant(0, lane))
    }

    fn merkle_root_base(&self) -> BaseElement {
        to_winterfell_base(self.public_inputs.statement.merkle_root)
    }

    fn nullifier_relation_guard(&self) -> GoldilocksElement {
        nullifier_relation_guard(
            self.public_inputs.nullifier,
            self.public_inputs.statement.epoch_id,
            self.public_inputs.statement.action_tag,
        )
    }

    fn freshness_relation_guard(&self) -> GoldilocksElement {
        freshness_relation_guard(
            self.public_inputs.freshness_binding,
            self.public_inputs.statement.merkle_root,
            self.public_inputs.statement.epoch_id,
            self.public_inputs.statement.action_tag,
            self.public_inputs.statement.challenge_nonce,
        )
    }

    fn nullifier_relation_guard_base(&self) -> BaseElement {
        to_winterfell_base(self.nullifier_relation_guard())
    }

    fn freshness_relation_guard_base(&self) -> BaseElement {
        to_winterfell_base(self.freshness_relation_guard())
    }
}

impl Air for CompactMembershipAir {
    type BaseField = BaseElement;
    type PublicInputs = AirPublicInputs;

    fn new(
        trace_info: TraceInfo,
        public_inputs: Self::PublicInputs,
        options: ProofOptions,
    ) -> Self {
        assert_eq!(TraceColumn::COUNT, trace_info.width());

        let degrees = vec![
            TransitionConstraintDegree::new(1),
            TransitionConstraintDegree::new(5),
            TransitionConstraintDegree::new(2),
            TransitionConstraintDegree::new(1),
            TransitionConstraintDegree::new(1),
            TransitionConstraintDegree::new(6),
            TransitionConstraintDegree::new(6),
            TransitionConstraintDegree::new(6),
            TransitionConstraintDegree::new(5),
            TransitionConstraintDegree::new(5),
            TransitionConstraintDegree::new(5),
            TransitionConstraintDegree::new(5),
            TransitionConstraintDegree::new(5),
            TransitionConstraintDegree::new(5),
            TransitionConstraintDegree::new(5),
            TransitionConstraintDegree::new(5),
            TransitionConstraintDegree::new(5),
            TransitionConstraintDegree::new(5),
            TransitionConstraintDegree::new(1),
            TransitionConstraintDegree::new(1),
            TransitionConstraintDegree::new(1), // NullifierBindMidState continuity
            TransitionConstraintDegree::new(1), // NullifierBindAbsorbS1 absorption constraint
            TransitionConstraintDegree::new(1), // NullifierBindMidH1 continuity
            TransitionConstraintDegree::new(1), // NullifierBindAbsorbS2 absorption constraint
            TransitionConstraintDegree::new(1), // NullifierBindMidH2 continuity
            TransitionConstraintDegree::new(1), // FreshnessBindMidState continuity
            TransitionConstraintDegree::new(1), // FreshnessBindAbsorbS1 absorption constraint
            TransitionConstraintDegree::new(5), // Merkle parent left absorption, stage-gated
            TransitionConstraintDegree::new(1), // Merkle parent right absorption
            TransitionConstraintDegree::new(1), // Leaf bind absorb s1
            TransitionConstraintDegree::new(1), // Leaf bind absorb s2
            TransitionConstraintDegree::new(1), // Leaf perm sbox s1 continuity
            TransitionConstraintDegree::new(1), // Leaf perm sbox s2 continuity
            TransitionConstraintDegree::new(1), // LeafPermMdsS0 polynomial MDS constraint
            TransitionConstraintDegree::new(1), // LeafPermMdsS1 polynomial MDS constraint
            TransitionConstraintDegree::new(1), // LeafPermMdsS2 polynomial MDS constraint
            TransitionConstraintDegree::new(1), // Leaf round-1 pre-S-box lane 0 formation
            TransitionConstraintDegree::new(1), // Leaf round-1 pre-S-box lane 1 formation
            TransitionConstraintDegree::new(1), // Leaf round-1 pre-S-box lane 2 formation
            TransitionConstraintDegree::new(5), // Parent round-0 pre-S-box lane 1 formation
            TransitionConstraintDegree::new(5), // Parent round-0 pre-S-box lane 2 formation
            TransitionConstraintDegree::new(7), // Parent round-0 S-box lane 1 relation
            TransitionConstraintDegree::new(7), // Parent round-0 S-box lane 2 relation
            TransitionConstraintDegree::new(5), // Parent round-0 MDS lane 0 relation, stage-gated
            TransitionConstraintDegree::new(5), // Parent round-0 MDS lane 1 relation, stage-gated
            TransitionConstraintDegree::new(5), // Parent round-0 MDS lane 2 relation, stage-gated
            TransitionConstraintDegree::new(5), // Parent round-1 pre-S-box lane 0 formation
            TransitionConstraintDegree::new(5), // Parent round-1 pre-S-box lane 1 formation
            TransitionConstraintDegree::new(5), // Parent round-1 pre-S-box lane 2 formation
        ];

        Self {
            context: AirContext::new(trace_info, degrees, COMPACT_AIR_NUM_ASSERTIONS, options),
            fixed_depth: public_inputs.fixed_depth,
            public_inputs,
        }
    }

    fn context(&self) -> &AirContext<Self::BaseField> {
        &self.context
    }

    fn evaluate_transition<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        frame: &EvaluationFrame<E>,
        _periodic_values: &[E],
        result: &mut [E],
    ) {
        let current = frame.current();
        let next = frame.next();

        let current_stage = current[TraceColumn::Stage.index()];
        let next_stage = next[TraceColumn::Stage.index()];
        let stage_delta = next_stage - current_stage;
        let next_membership = stage_selector(next_stage, STAGE_MEMBERSHIP_MERKLE);
        let current_nullifier = stage_selector(current_stage, STAGE_NULLIFIER);
        let current_freshness = stage_selector(current_stage, STAGE_FRESHNESS);
        let next_nullifier = stage_selector(next_stage, STAGE_NULLIFIER);
        let next_freshness = stage_selector(next_stage, STAGE_FRESHNESS);
        let next_not_membership = E::ONE - next_membership;

        result[0] = next[TraceColumn::Clk.index()] - current[TraceColumn::Clk.index()] - E::ONE;
        result[1] = stage_range_constraint(next_stage);
        result[2] = stage_delta * (stage_delta - E::ONE);
        result[3] = next[TraceColumn::LeafState.index()] - current[TraceColumn::LeafState.index()];
        result[4] =
            next[TraceColumn::PublicInputAccumulator.index()] - E::from(self.public_context_base());

        let direction = next[TraceColumn::PathDirectionBit.index()];
        result[5] = next_membership * direction * (direction - E::ONE);
        result[6] = next_membership
            * (E::ONE - direction)
            * (next[TraceColumn::MerkleLeft.index()] - current[TraceColumn::MerkleState.index()]);
        result[7] = next_membership
            * direction
            * (next[TraceColumn::MerkleRight.index()] - current[TraceColumn::MerkleState.index()]);
        result[8] = next_not_membership
            * (next[TraceColumn::MerkleState.index()] - current[TraceColumn::MerkleState.index()]);

        let preserve_nullifier = current_nullifier + current_freshness;
        result[9] = preserve_nullifier
            * (next[TraceColumn::NullifierState.index()]
                - current[TraceColumn::NullifierState.index()]);
        result[10] = current_freshness
            * (next[TraceColumn::FreshnessState.index()]
                - current[TraceColumn::FreshnessState.index()]);
        result[11] = next_membership
            * (next[TraceColumn::PublicInputAccumulator.index()]
                - E::from(self.public_context_base()));
        result[12] = next_membership * next[TraceColumn::NullifierRelationGuard.index()];
        result[13] = next_membership * next[TraceColumn::FreshnessRelationGuard.index()];
        result[14] = next_nullifier
            * (next[TraceColumn::NullifierRelationGuard.index()]
                - E::from(self.nullifier_relation_guard_base()));
        result[15] = (current_nullifier + current_freshness)
            * (next[TraceColumn::NullifierRelationGuard.index()]
                - current[TraceColumn::NullifierRelationGuard.index()]);
        result[16] = next_freshness
            * (next[TraceColumn::FreshnessRelationGuard.index()]
                - E::from(self.freshness_relation_guard_base()));
        result[17] = current_freshness
            * (next[TraceColumn::FreshnessRelationGuard.index()]
                - current[TraceColumn::FreshnessRelationGuard.index()]);
        result[18] = next[TraceColumn::NullifierInputCommitment.index()]
            - current[TraceColumn::NullifierInputCommitment.index()];
        result[19] = next[TraceColumn::FreshnessInputCommitment.index()]
            - current[TraceColumn::FreshnessInputCommitment.index()];
        result[20] = next[TraceColumn::NullifierBindMidState.index()]
            - current[TraceColumn::NullifierBindMidState.index()];
        // Polynomial absorption constraint: sponge state[1] before first permutation equals
        // length_encoding + commitment. Constrains the linear absorption substep polynomially.
        result[21] = next[TraceColumn::NullifierBindAbsorbS1.index()]
            - next[TraceColumn::NullifierInputCommitment.index()]
            - E::from(BaseElement::new(NULLIFIER_BIND_INPUT_COUNT));
        result[22] = next[TraceColumn::NullifierBindMidH1.index()]
            - current[TraceColumn::NullifierBindMidH1.index()];
        // Polynomial absorption constraint: sponge state[1] before second permutation equals
        // mid[1] + action_tag. Constrains the second linear absorption substep polynomially.
        result[23] = next[TraceColumn::NullifierBindAbsorbS2.index()]
            - next[TraceColumn::NullifierBindMidH1.index()]
            - E::from(self.action_tag_base());
        result[24] = next[TraceColumn::NullifierBindMidH2.index()]
            - current[TraceColumn::NullifierBindMidH2.index()];
        result[25] = next[TraceColumn::FreshnessBindMidState.index()]
            - current[TraceColumn::FreshnessBindMidState.index()];
        // Polynomial absorption constraint: the first freshness sponge lane before
        // permutation equals length_encoding + merkle_root.
        result[26] = next[TraceColumn::FreshnessBindAbsorbS1.index()]
            - E::from(self.merkle_root_base())
            - E::from(BaseElement::new(FRESHNESS_BIND_INPUT_COUNT));
        // Polynomial parent-hash absorption constraints: the ordered Merkle children
        // are formed into Poseidon pre-permutation input lanes. The permutation itself
        // is still native-only in this sprint.
        result[27] = next_membership
            * (next[TraceColumn::MerkleParentAbsorbLeft.index()]
                - next[TraceColumn::MerkleLeft.index()]
                - E::from(BaseElement::new(MERKLE_PARENT_INPUT_COUNT)));
        result[28] = next_membership
            * (next[TraceColumn::MerkleParentAbsorbRight.index()]
                - next[TraceColumn::MerkleRight.index()]);
        // Leaf preimage linear absorption checks
        result[29] = next[TraceColumn::LeafBindAbsorbS1.index()]
            - next[TraceColumn::LeafPreimageLength.index()]
            - next[TraceColumn::LeafPreimageC1.index()];
        result[30] =
            next[TraceColumn::LeafBindAbsorbS2.index()] - next[TraceColumn::LeafPreimageC2.index()];
        // Leaf permutation S-box substep: continuity constraint.
        // The actual S-box relation (absorb + rc)^7 is enforced by:
        // 1. This continuity constraint (constant across all rows).
        // 2. A boundary assertion at row 0 anchoring the value to the
        //    public-input-declared S-box output.
        // 3. Native validation checking the x^7 relation.
        // Together these form the first genuine permutation-related proof coverage
        // for the leaf path. SPRINT-22 scope: lane 1 and lane 2 of round 0 only.
        result[31] = next[TraceColumn::LeafPermSboxS1.index()]
            - current[TraceColumn::LeafPermSboxS1.index()];
        result[32] = next[TraceColumn::LeafPermSboxS2.index()]
            - current[TraceColumn::LeafPermSboxS2.index()];
        // Polynomial MDS constraints: post-MDS state = MDS_matrix * [sbox_s0_const, sbox_s1, sbox_s2]
        // sbox_s0_const is a fixed AIR constant (lane 0 is domain_tag, invariant across traces).
        let sbox_s0 = E::from(self.leaf_sbox_s0_base());
        result[33] = next[TraceColumn::LeafPermMdsS0.index()]
            - sbox_s0 * E::from(BaseElement::new(2))
            - next[TraceColumn::LeafPermSboxS1.index()]
            - next[TraceColumn::LeafPermSboxS2.index()];
        result[34] = next[TraceColumn::LeafPermMdsS1.index()]
            - sbox_s0
            - next[TraceColumn::LeafPermSboxS1.index()] * E::from(BaseElement::new(2))
            - next[TraceColumn::LeafPermSboxS2.index()];
        result[35] = next[TraceColumn::LeafPermMdsS2.index()]
            - sbox_s0
            - next[TraceColumn::LeafPermSboxS1.index()]
            - next[TraceColumn::LeafPermSboxS2.index()] * E::from(BaseElement::new(2));
        // SPRINT-24 round-1 continuation: constrain only the next pre-S-box lane
        // formation, `round0_mds_lane + rc(1,lane)`. The round-1 S-box outputs,
        // round-1 MDS, and later Poseidon rounds remain native-only.
        result[36] = next[TraceColumn::LeafRound1PreSboxS0.index()]
            - next[TraceColumn::LeafPermMdsS0.index()]
            - E::from(self.leaf_round1_rc_base(0));
        result[37] = next[TraceColumn::LeafRound1PreSboxS1.index()]
            - next[TraceColumn::LeafPermMdsS1.index()]
            - E::from(self.leaf_round1_rc_base(1));
        result[38] = next[TraceColumn::LeafRound1PreSboxS2.index()]
            - next[TraceColumn::LeafPermMdsS2.index()]
            - E::from(self.leaf_round1_rc_base(2));
        // SPRINT-25 parent permutation expansion: parent absorption was already
        // proof-covered by result[27] and result[28]. These constraints add the
        // first parent permutation-related substep: round-0 pre-S-box lane
        // formation after adding Poseidon round constants. SPRINT-26 and
        // SPRINT-27 extend this same parent round-0 skeleton through S-box and
        // MDS outputs; later parent rounds remain native-only.
        result[39] = next_membership
            * (next[TraceColumn::MerkleParentRound0PreSboxS1.index()]
                - next[TraceColumn::MerkleParentAbsorbLeft.index()]
                - E::from(self.parent_round0_rc_base(1)));
        result[40] = next_membership
            * (next[TraceColumn::MerkleParentRound0PreSboxS2.index()]
                - next[TraceColumn::MerkleParentAbsorbRight.index()]
                - E::from(self.parent_round0_rc_base(2)));
        // SPRINT-26 parent S-box visibility: constrain selected parent
        // round-0 S-box outputs as x^7 of the SPRINT-25 pre-S-box lanes.
        // Parent lane 0 is constant-derived and not exposed as a trace column
        // in this sprint; SPRINT-27 constrains the following parent MDS mix.
        let parent_pre_s1 = next[TraceColumn::MerkleParentRound0PreSboxS1.index()];
        let parent_pre_s2 = next[TraceColumn::MerkleParentRound0PreSboxS2.index()];
        result[41] =
            next[TraceColumn::MerkleParentRound0SboxS1.index()] - parent_pre_s1.exp(7u32.into());
        result[42] =
            next[TraceColumn::MerkleParentRound0SboxS2.index()] - parent_pre_s2.exp(7u32.into());
        // SPRINT-27 parent MDS visibility: constrain the linear round-0 MDS
        // mix over the SPRINT-26 parent S-box outputs. Parent absorption,
        // pre-S-box, S-box, and now MDS are proof-covered for round 0; parent
        // round-1 and later permutation internals remain native-only.
        let parent_sbox_s0 = E::from(self.parent_sbox_s0_base());
        result[43] = next_membership
            * (next[TraceColumn::MerkleParentRound0MdsS0.index()]
                - parent_sbox_s0 * E::from(BaseElement::new(2))
                - next[TraceColumn::MerkleParentRound0SboxS1.index()]
                - next[TraceColumn::MerkleParentRound0SboxS2.index()]);
        result[44] = next_membership
            * (next[TraceColumn::MerkleParentRound0MdsS1.index()]
                - parent_sbox_s0
                - next[TraceColumn::MerkleParentRound0SboxS1.index()]
                    * E::from(BaseElement::new(2))
                - next[TraceColumn::MerkleParentRound0SboxS2.index()]);
        result[45] = next_membership
            * (next[TraceColumn::MerkleParentRound0MdsS2.index()]
                - parent_sbox_s0
                - next[TraceColumn::MerkleParentRound0SboxS1.index()]
                - next[TraceColumn::MerkleParentRound0SboxS2.index()]
                    * E::from(BaseElement::new(2)));
        // SPRINT-28 parent round-1 continuation: constrain only the next
        // pre-S-box lane formation, `parent_round0_mds_lane + rc(1,lane)`.
        // Parent round-1 S-box outputs, round-1 MDS, and later parent rounds
        // remain native-only.
        result[46] = next_membership
            * (next[TraceColumn::MerkleParentRound1PreSboxS0.index()]
                - next[TraceColumn::MerkleParentRound0MdsS0.index()]
                - E::from(self.leaf_round1_rc_base(0)));
        result[47] = next_membership
            * (next[TraceColumn::MerkleParentRound1PreSboxS1.index()]
                - next[TraceColumn::MerkleParentRound0MdsS1.index()]
                - E::from(self.leaf_round1_rc_base(1)));
        result[48] = next_membership
            * (next[TraceColumn::MerkleParentRound1PreSboxS2.index()]
                - next[TraceColumn::MerkleParentRound0MdsS2.index()]
                - E::from(self.leaf_round1_rc_base(2)));
    }

    fn get_assertions(&self) -> Vec<Assertion<Self::BaseField>> {
        let terminal = self.fixed_depth + 3;
        vec![
            Assertion::single(TraceColumn::Stage.index(), 0, BaseElement::from(STAGE_INIT)),
            Assertion::single(
                TraceColumn::PublicInputAccumulator.index(),
                0,
                to_winterfell_base(self.public_inputs.statement.statement_version),
            ),
            Assertion::single(
                TraceColumn::MerkleState.index(),
                terminal,
                to_winterfell_base(self.public_inputs.statement.merkle_root),
            ),
            Assertion::single(
                TraceColumn::NullifierState.index(),
                terminal,
                to_winterfell_base(self.public_inputs.nullifier),
            ),
            Assertion::single(
                TraceColumn::FreshnessState.index(),
                terminal,
                to_winterfell_base(self.public_inputs.freshness_binding),
            ),
            Assertion::single(
                TraceColumn::PublicInputAccumulator.index(),
                terminal,
                self.public_context_base(),
            ),
            Assertion::single(
                TraceColumn::NullifierRelationGuard.index(),
                0,
                BaseElement::ZERO,
            ),
            Assertion::single(
                TraceColumn::FreshnessRelationGuard.index(),
                0,
                BaseElement::ZERO,
            ),
            Assertion::single(
                TraceColumn::NullifierRelationGuard.index(),
                terminal,
                self.nullifier_relation_guard_base(),
            ),
            Assertion::single(
                TraceColumn::FreshnessRelationGuard.index(),
                terminal,
                self.freshness_relation_guard_base(),
            ),
            Assertion::single(
                TraceColumn::NullifierInputCommitment.index(),
                0,
                to_winterfell_base(self.public_inputs.nullifier_input_commitment),
            ),
            Assertion::single(
                TraceColumn::FreshnessInputCommitment.index(),
                0,
                to_winterfell_base(self.public_inputs.freshness_input_commitment),
            ),
            Assertion::single(
                TraceColumn::FreshnessBindMidState.index(),
                0,
                to_winterfell_base(self.public_inputs.freshness_bind_mid_state),
            ),
            Assertion::single(
                TraceColumn::FreshnessBindAbsorbS1.index(),
                0,
                to_winterfell_base(self.public_inputs.freshness_bind_absorb_s1),
            ),
            Assertion::single(
                TraceColumn::NullifierBindMidState.index(),
                0,
                to_winterfell_base(self.public_inputs.nullifier_bind_mid_state),
            ),
            Assertion::single(
                TraceColumn::NullifierBindAbsorbS1.index(),
                0,
                to_winterfell_base(self.public_inputs.nullifier_bind_absorb_s1),
            ),
            Assertion::single(
                TraceColumn::NullifierBindMidH1.index(),
                0,
                to_winterfell_base(self.public_inputs.nullifier_bind_mid_h1),
            ),
            Assertion::single(
                TraceColumn::NullifierBindMidH2.index(),
                0,
                to_winterfell_base(self.public_inputs.nullifier_bind_mid_h2),
            ),
            Assertion::single(
                TraceColumn::NullifierBindAbsorbS2.index(),
                0,
                to_winterfell_base(self.public_inputs.nullifier_bind_absorb_s2),
            ),
            Assertion::single(
                TraceColumn::LeafPermMdsS0.index(),
                0,
                to_winterfell_base(self.public_inputs.leaf_perm_mds_s0),
            ),
            Assertion::single(
                TraceColumn::LeafPermMdsS1.index(),
                0,
                to_winterfell_base(self.public_inputs.leaf_perm_mds_s1),
            ),
            Assertion::single(
                TraceColumn::LeafPermMdsS2.index(),
                0,
                to_winterfell_base(self.public_inputs.leaf_perm_mds_s2),
            ),
            Assertion::single(
                TraceColumn::LeafRound1PreSboxS0.index(),
                0,
                to_winterfell_base(self.public_inputs.leaf_round1_pre_sbox_s0),
            ),
            Assertion::single(
                TraceColumn::LeafRound1PreSboxS1.index(),
                0,
                to_winterfell_base(self.public_inputs.leaf_round1_pre_sbox_s1),
            ),
            Assertion::single(
                TraceColumn::LeafRound1PreSboxS2.index(),
                0,
                to_winterfell_base(self.public_inputs.leaf_round1_pre_sbox_s2),
            ),
            // SPRINT-22: Leaf permutation S-box boundary assertions.
            // These anchor the first-round S-box outputs at row 0, so the
            // continuity constraints enforce the correct value across all rows.
            Assertion::single(
                TraceColumn::LeafPermSboxS1.index(),
                0,
                to_winterfell_base(self.public_inputs.leaf_perm_sbox_s1),
            ),
            Assertion::single(
                TraceColumn::LeafPermSboxS2.index(),
                0,
                to_winterfell_base(self.public_inputs.leaf_perm_sbox_s2),
            ),
        ]
    }
}

fn row_to_winterfell(row: &TraceRow) -> Vec<BaseElement> {
    vec![
        BaseElement::new(row.clk as u64),
        to_winterfell_base(stage_as_field(row.stage)),
        to_winterfell_base(row.leaf_state),
        to_winterfell_base(row.leaf_preimage_length),
        to_winterfell_base(row.leaf_preimage_c1),
        to_winterfell_base(row.leaf_preimage_c2),
        to_winterfell_base(row.leaf_bind_absorb_s1),
        to_winterfell_base(row.leaf_bind_absorb_s2),
        to_winterfell_base(row.leaf_perm_sbox_s1),
        to_winterfell_base(row.leaf_perm_sbox_s2),
        to_winterfell_base(row.merkle_left),
        to_winterfell_base(row.merkle_right),
        to_winterfell_base(row.merkle_state),
        to_winterfell_base(row.merkle_parent_absorb_left),
        to_winterfell_base(row.merkle_parent_absorb_right),
        to_winterfell_base(row.merkle_parent_round0_pre_sbox_s1),
        to_winterfell_base(row.merkle_parent_round0_pre_sbox_s2),
        to_winterfell_base(row.merkle_parent_round0_sbox_s1),
        to_winterfell_base(row.merkle_parent_round0_sbox_s2),
        to_winterfell_base(row.merkle_parent_round0_mds_s0),
        to_winterfell_base(row.merkle_parent_round0_mds_s1),
        to_winterfell_base(row.merkle_parent_round0_mds_s2),
        to_winterfell_base(row.merkle_parent_round1_pre_sbox_s0),
        to_winterfell_base(row.merkle_parent_round1_pre_sbox_s1),
        to_winterfell_base(row.merkle_parent_round1_pre_sbox_s2),
        to_winterfell_base(row.path_direction_bit),
        to_winterfell_base(row.nullifier_state),
        to_winterfell_base(row.freshness_state),
        to_winterfell_base(row.public_input_accumulator),
        to_winterfell_base(row.nullifier_relation_guard),
        to_winterfell_base(row.freshness_relation_guard),
        to_winterfell_base(row.nullifier_input_commitment),
        to_winterfell_base(row.freshness_input_commitment),
        to_winterfell_base(row.freshness_bind_mid_state),
        to_winterfell_base(row.freshness_bind_absorb_s1),
        to_winterfell_base(row.nullifier_bind_mid_state),
        to_winterfell_base(row.nullifier_bind_absorb_s1),
        to_winterfell_base(row.nullifier_bind_mid_h1),
        to_winterfell_base(row.nullifier_bind_mid_h2),
        to_winterfell_base(row.nullifier_bind_absorb_s2),
        to_winterfell_base(row.leaf_perm_mds_s0),
        to_winterfell_base(row.leaf_perm_mds_s1),
        to_winterfell_base(row.leaf_perm_mds_s2),
        to_winterfell_base(row.leaf_round1_pre_sbox_s0),
        to_winterfell_base(row.leaf_round1_pre_sbox_s1),
        to_winterfell_base(row.leaf_round1_pre_sbox_s2),
    ]
}

fn trace_column_by_index(index: usize) -> TraceColumn {
    match index {
        0 => TraceColumn::Clk,
        1 => TraceColumn::Stage,
        2 => TraceColumn::LeafState,
        3 => TraceColumn::LeafPreimageLength,
        4 => TraceColumn::LeafPreimageC1,
        5 => TraceColumn::LeafPreimageC2,
        6 => TraceColumn::LeafBindAbsorbS1,
        7 => TraceColumn::LeafBindAbsorbS2,
        8 => TraceColumn::LeafPermSboxS1,
        9 => TraceColumn::LeafPermSboxS2,
        10 => TraceColumn::MerkleLeft,
        11 => TraceColumn::MerkleRight,
        12 => TraceColumn::MerkleState,
        13 => TraceColumn::MerkleParentAbsorbLeft,
        14 => TraceColumn::MerkleParentAbsorbRight,
        15 => TraceColumn::MerkleParentRound0PreSboxS1,
        16 => TraceColumn::MerkleParentRound0PreSboxS2,
        17 => TraceColumn::MerkleParentRound0SboxS1,
        18 => TraceColumn::MerkleParentRound0SboxS2,
        19 => TraceColumn::MerkleParentRound0MdsS0,
        20 => TraceColumn::MerkleParentRound0MdsS1,
        21 => TraceColumn::MerkleParentRound0MdsS2,
        22 => TraceColumn::MerkleParentRound1PreSboxS0,
        23 => TraceColumn::MerkleParentRound1PreSboxS1,
        24 => TraceColumn::MerkleParentRound1PreSboxS2,
        25 => TraceColumn::PathDirectionBit,
        26 => TraceColumn::NullifierState,
        27 => TraceColumn::FreshnessState,
        28 => TraceColumn::PublicInputAccumulator,
        29 => TraceColumn::NullifierRelationGuard,
        30 => TraceColumn::FreshnessRelationGuard,
        31 => TraceColumn::NullifierInputCommitment,
        32 => TraceColumn::FreshnessInputCommitment,
        33 => TraceColumn::FreshnessBindMidState,
        34 => TraceColumn::FreshnessBindAbsorbS1,
        35 => TraceColumn::NullifierBindMidState,
        36 => TraceColumn::NullifierBindAbsorbS1,
        37 => TraceColumn::NullifierBindMidH1,
        38 => TraceColumn::NullifierBindMidH2,
        39 => TraceColumn::NullifierBindAbsorbS2,
        40 => TraceColumn::LeafPermMdsS0,
        41 => TraceColumn::LeafPermMdsS1,
        42 => TraceColumn::LeafPermMdsS2,
        43 => TraceColumn::LeafRound1PreSboxS0,
        44 => TraceColumn::LeafRound1PreSboxS1,
        45 => TraceColumn::LeafRound1PreSboxS2,
        _ => unreachable!("trace column index out of range"),
    }
}

fn stage_as_field(stage: Stage) -> GoldilocksElement {
    let value = match stage {
        Stage::Init => STAGE_INIT,
        Stage::MembershipMerkle => STAGE_MEMBERSHIP_MERKLE,
        Stage::Nullifier => STAGE_NULLIFIER,
        Stage::Freshness => STAGE_FRESHNESS,
        Stage::Finalize => STAGE_FINALIZE,
    };
    GoldilocksElement::new(value as u64)
}

fn stage_range_constraint<E: FieldElement>(stage: E) -> E {
    let mut result = E::ONE;
    for value in STAGE_INIT..=STAGE_FINALIZE {
        result *= stage - E::from(value);
    }
    result
}

fn stage_selector<E: FieldElement>(stage: E, selected: u32) -> E {
    let mut numerator = E::ONE;
    let mut denominator = E::ONE;
    for value in STAGE_INIT..=STAGE_FINALIZE {
        if value != selected {
            numerator *= stage - E::from(value);
            denominator *= E::from(selected) - E::from(value);
        }
    }
    numerator / denominator
}

fn winterfell_trace_len(fixed_depth: usize) -> usize {
    (fixed_depth + 4).next_power_of_two().max(8)
}
