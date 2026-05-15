use crate::field::GoldilocksElement;
use crate::trace::{PublicInputs, TraceTable};
use winterfell::math::{fields::f64::BaseElement, ToElements};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AirPublicInputs {
    pub statement: PublicInputs,
    pub nullifier: GoldilocksElement,
    pub freshness_binding: GoldilocksElement,
    pub fixed_depth: usize,
    pub nullifier_input_commitment: GoldilocksElement,
    pub freshness_input_commitment: GoldilocksElement,
    pub freshness_bind_mid_state: GoldilocksElement,
    pub freshness_bind_absorb_s1: GoldilocksElement,
    pub nullifier_bind_mid_state: GoldilocksElement,
    pub nullifier_bind_absorb_s1: GoldilocksElement,
    pub nullifier_bind_mid_h1: GoldilocksElement,
    pub nullifier_bind_mid_h2: GoldilocksElement,
    pub nullifier_bind_absorb_s2: GoldilocksElement,
    pub leaf_perm_sbox_s1: GoldilocksElement,
    pub leaf_perm_sbox_s2: GoldilocksElement,
    pub leaf_perm_mds_s0: GoldilocksElement,
    pub leaf_perm_mds_s1: GoldilocksElement,
    pub leaf_perm_mds_s2: GoldilocksElement,
    pub leaf_round1_pre_sbox_s0: GoldilocksElement,
    pub leaf_round1_pre_sbox_s1: GoldilocksElement,
    pub leaf_round1_pre_sbox_s2: GoldilocksElement,
}

impl AirPublicInputs {
    pub fn from_trace(trace: &TraceTable) -> Self {
        let first = trace.rows().first().expect("trace is non-empty");
        Self {
            statement: trace.public_inputs().clone(),
            nullifier: trace.nullifier_output(),
            freshness_binding: trace.freshness_output(),
            fixed_depth: trace.fixed_depth(),
            nullifier_input_commitment: first.nullifier_input_commitment,
            freshness_input_commitment: first.freshness_input_commitment,
            freshness_bind_mid_state: first.freshness_bind_mid_state,
            freshness_bind_absorb_s1: first.freshness_bind_absorb_s1,
            nullifier_bind_mid_state: first.nullifier_bind_mid_state,
            nullifier_bind_absorb_s1: first.nullifier_bind_absorb_s1,
            nullifier_bind_mid_h1: first.nullifier_bind_mid_h1,
            nullifier_bind_mid_h2: first.nullifier_bind_mid_h2,
            nullifier_bind_absorb_s2: first.nullifier_bind_absorb_s2,
            leaf_perm_sbox_s1: first.leaf_perm_sbox_s1,
            leaf_perm_sbox_s2: first.leaf_perm_sbox_s2,
            leaf_perm_mds_s0: first.leaf_perm_mds_s0,
            leaf_perm_mds_s1: first.leaf_perm_mds_s1,
            leaf_perm_mds_s2: first.leaf_perm_mds_s2,
            leaf_round1_pre_sbox_s0: first.leaf_round1_pre_sbox_s0,
            leaf_round1_pre_sbox_s1: first.leaf_round1_pre_sbox_s1,
            leaf_round1_pre_sbox_s2: first.leaf_round1_pre_sbox_s2,
        }
    }
}

impl ToElements<BaseElement> for AirPublicInputs {
    fn to_elements(&self) -> Vec<BaseElement> {
        vec![
            to_winterfell_base(self.statement.merkle_root),
            to_winterfell_base(self.statement.epoch_id),
            to_winterfell_base(self.statement.action_tag),
            to_winterfell_base(self.statement.challenge_nonce),
            to_winterfell_base(self.statement.statement_version),
            to_winterfell_base(self.nullifier),
            to_winterfell_base(self.freshness_binding),
            to_winterfell_base(self.nullifier_input_commitment),
            to_winterfell_base(self.freshness_input_commitment),
            to_winterfell_base(self.freshness_bind_mid_state),
            to_winterfell_base(self.freshness_bind_absorb_s1),
            to_winterfell_base(self.nullifier_bind_mid_state),
            to_winterfell_base(self.nullifier_bind_absorb_s1),
            to_winterfell_base(self.nullifier_bind_mid_h1),
            to_winterfell_base(self.nullifier_bind_mid_h2),
            to_winterfell_base(self.nullifier_bind_absorb_s2),
            to_winterfell_base(self.leaf_perm_sbox_s1),
            to_winterfell_base(self.leaf_perm_sbox_s2),
            to_winterfell_base(self.leaf_perm_mds_s0),
            to_winterfell_base(self.leaf_perm_mds_s1),
            to_winterfell_base(self.leaf_perm_mds_s2),
            to_winterfell_base(self.leaf_round1_pre_sbox_s0),
            to_winterfell_base(self.leaf_round1_pre_sbox_s1),
            to_winterfell_base(self.leaf_round1_pre_sbox_s2),
        ]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TraceColumn {
    Clk,
    Stage,
    LeafState,
    LeafPreimageLength,
    LeafPreimageC1,
    LeafPreimageC2,
    LeafBindAbsorbS1,
    LeafBindAbsorbS2,
    LeafPermSboxS1,
    LeafPermSboxS2,
    MerkleLeft,
    MerkleRight,
    MerkleState,
    MerkleParentAbsorbLeft,
    MerkleParentAbsorbRight,
    MerkleParentRound0PreSboxS1,
    MerkleParentRound0PreSboxS2,
    MerkleParentRound0SboxS1,
    MerkleParentRound0SboxS2,
    MerkleParentRound0MdsS0,
    MerkleParentRound0MdsS1,
    MerkleParentRound0MdsS2,
    MerkleParentRound1PreSboxS0,
    MerkleParentRound1PreSboxS1,
    MerkleParentRound1PreSboxS2,
    PathDirectionBit,
    NullifierState,
    FreshnessState,
    PublicInputAccumulator,
    NullifierRelationGuard,
    FreshnessRelationGuard,
    NullifierInputCommitment,
    FreshnessInputCommitment,
    FreshnessBindMidState,
    FreshnessBindAbsorbS1,
    NullifierBindMidState,
    NullifierBindAbsorbS1,
    NullifierBindMidH1,
    NullifierBindMidH2,
    NullifierBindAbsorbS2,
    LeafPermMdsS0,
    LeafPermMdsS1,
    LeafPermMdsS2,
    LeafRound1PreSboxS0,
    LeafRound1PreSboxS1,
    LeafRound1PreSboxS2,
}

impl TraceColumn {
    pub const COUNT: usize = 46;

    pub fn index(self) -> usize {
        match self {
            Self::Clk => 0,
            Self::Stage => 1,
            Self::LeafState => 2,
            Self::LeafPreimageLength => 3,
            Self::LeafPreimageC1 => 4,
            Self::LeafPreimageC2 => 5,
            Self::LeafBindAbsorbS1 => 6,
            Self::LeafBindAbsorbS2 => 7,
            Self::LeafPermSboxS1 => 8,
            Self::LeafPermSboxS2 => 9,
            Self::MerkleLeft => 10,
            Self::MerkleRight => 11,
            Self::MerkleState => 12,
            Self::MerkleParentAbsorbLeft => 13,
            Self::MerkleParentAbsorbRight => 14,
            Self::MerkleParentRound0PreSboxS1 => 15,
            Self::MerkleParentRound0PreSboxS2 => 16,
            Self::MerkleParentRound0SboxS1 => 17,
            Self::MerkleParentRound0SboxS2 => 18,
            Self::MerkleParentRound0MdsS0 => 19,
            Self::MerkleParentRound0MdsS1 => 20,
            Self::MerkleParentRound0MdsS2 => 21,
            Self::MerkleParentRound1PreSboxS0 => 22,
            Self::MerkleParentRound1PreSboxS1 => 23,
            Self::MerkleParentRound1PreSboxS2 => 24,
            Self::PathDirectionBit => 25,
            Self::NullifierState => 26,
            Self::FreshnessState => 27,
            Self::PublicInputAccumulator => 28,
            Self::NullifierRelationGuard => 29,
            Self::FreshnessRelationGuard => 30,
            Self::NullifierInputCommitment => 31,
            Self::FreshnessInputCommitment => 32,
            Self::FreshnessBindMidState => 33,
            Self::FreshnessBindAbsorbS1 => 34,
            Self::NullifierBindMidState => 35,
            Self::NullifierBindAbsorbS1 => 36,
            Self::NullifierBindMidH1 => 37,
            Self::NullifierBindMidH2 => 38,
            Self::NullifierBindAbsorbS2 => 39,
            Self::LeafPermMdsS0 => 40,
            Self::LeafPermMdsS1 => 41,
            Self::LeafPermMdsS2 => 42,
            Self::LeafRound1PreSboxS0 => 43,
            Self::LeafRound1PreSboxS1 => 44,
            Self::LeafRound1PreSboxS2 => 45,
        }
    }

    pub fn ordered_names() -> Vec<&'static str> {
        vec![
            "clk",
            "stage",
            "leaf_state",
            "leaf_preimage_length",
            "leaf_preimage_c1",
            "leaf_preimage_c2",
            "leaf_bind_absorb_s1",
            "leaf_bind_absorb_s2",
            "leaf_perm_sbox_s1",
            "leaf_perm_sbox_s2",
            "merkle_left",
            "merkle_right",
            "merkle_state",
            "merkle_parent_absorb_left",
            "merkle_parent_absorb_right",
            "merkle_parent_round0_pre_sbox_s1",
            "merkle_parent_round0_pre_sbox_s2",
            "merkle_parent_round0_sbox_s1",
            "merkle_parent_round0_sbox_s2",
            "merkle_parent_round0_mds_s0",
            "merkle_parent_round0_mds_s1",
            "merkle_parent_round0_mds_s2",
            "merkle_parent_round1_pre_sbox_s0",
            "merkle_parent_round1_pre_sbox_s1",
            "merkle_parent_round1_pre_sbox_s2",
            "path_direction_bit",
            "nullifier_state",
            "freshness_state",
            "public_input_accumulator",
            "nullifier_relation_guard",
            "freshness_relation_guard",
            "nullifier_input_commitment",
            "freshness_input_commitment",
            "freshness_bind_mid_state",
            "freshness_bind_absorb_s1",
            "nullifier_bind_mid_state",
            "nullifier_bind_absorb_s1",
            "nullifier_bind_mid_h1",
            "nullifier_bind_mid_h2",
            "nullifier_bind_absorb_s2",
            "leaf_perm_mds_s0",
            "leaf_perm_mds_s1",
            "leaf_perm_mds_s2",
            "leaf_round1_pre_sbox_s0",
            "leaf_round1_pre_sbox_s1",
            "leaf_round1_pre_sbox_s2",
        ]
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AirAlignedTrace {
    columns: Vec<Vec<GoldilocksElement>>,
}

impl AirAlignedTrace {
    pub fn new(columns: Vec<Vec<GoldilocksElement>>) -> Self {
        Self { columns }
    }

    pub fn width(&self) -> usize {
        self.columns.len()
    }

    pub fn length(&self) -> usize {
        self.columns.first().map_or(0, Vec::len)
    }

    pub fn column_names(&self) -> Vec<&'static str> {
        TraceColumn::ordered_names()
    }

    pub fn column(&self, column: TraceColumn) -> Option<&[GoldilocksElement]> {
        self.columns.get(column.index()).map(Vec::as_slice)
    }
}

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum AirValidationError {
    #[error("invalid trace length: expected {expected}, got {actual}")]
    InvalidTraceLength { expected: usize, actual: usize },
    #[error("invalid clock value at row {row}")]
    InvalidClock { row: usize },
    #[error("invalid stage progression at row {row}")]
    InvalidStageProgression { row: usize },
    #[error("initial statement version mismatch")]
    InitialStatementVersionMismatch,
    #[error("initial leaf state is empty")]
    InitialLeafStateEmpty,
    #[error("terminal Merkle root mismatch")]
    TerminalMerkleRootMismatch,
    #[error("terminal nullifier mismatch")]
    TerminalNullifierMismatch,
    #[error("terminal freshness mismatch")]
    TerminalFreshnessMismatch,
    #[error("public input accumulator mismatch at row {row}")]
    PublicInputAccumulatorMismatch { row: usize },
    #[error("invalid path direction bit at row {row}")]
    InvalidPathDirectionBit { row: usize },
    #[error("path direction effect mismatch at row {row}")]
    PathDirectionEffectMismatch { row: usize },
    #[error("Merkle parent hash mismatch at row {row}")]
    MerkleParentHashMismatch { row: usize },
    #[error("leaf preimage length mismatch at row {row}")]
    LeafPreimageLengthMismatch { row: usize },
    #[error("leaf bind absorb s1 mismatch at row {row}")]
    LeafBindAbsorbS1Mismatch { row: usize },
    #[error("leaf bind absorb s2 mismatch at row {row}")]
    LeafBindAbsorbS2Mismatch { row: usize },
    #[error("leaf perm sbox s1 mismatch at row {row}")]
    LeafPermSboxS1Mismatch { row: usize },
    #[error("leaf perm sbox s2 mismatch at row {row}")]
    LeafPermSboxS2Mismatch { row: usize },
    #[error("Merkle parent absorb left mismatch at row {row}")]
    MerkleParentAbsorbLeftMismatch { row: usize },
    #[error("Merkle parent absorb right mismatch at row {row}")]
    MerkleParentAbsorbRightMismatch { row: usize },
    #[error("Merkle parent round-0 pre-sbox s1 mismatch at row {row}")]
    MerkleParentRound0PreSboxS1Mismatch { row: usize },
    #[error("Merkle parent round-0 pre-sbox s2 mismatch at row {row}")]
    MerkleParentRound0PreSboxS2Mismatch { row: usize },
    #[error("Merkle parent round-0 sbox s1 mismatch at row {row}")]
    MerkleParentRound0SboxS1Mismatch { row: usize },
    #[error("Merkle parent round-0 sbox s2 mismatch at row {row}")]
    MerkleParentRound0SboxS2Mismatch { row: usize },
    #[error("Merkle parent round-0 MDS s0 mismatch at row {row}")]
    MerkleParentRound0MdsS0Mismatch { row: usize },
    #[error("Merkle parent round-0 MDS s1 mismatch at row {row}")]
    MerkleParentRound0MdsS1Mismatch { row: usize },
    #[error("Merkle parent round-0 MDS s2 mismatch at row {row}")]
    MerkleParentRound0MdsS2Mismatch { row: usize },
    #[error("Merkle parent round-1 pre-sbox s0 mismatch at row {row}")]
    MerkleParentRound1PreSboxS0Mismatch { row: usize },
    #[error("Merkle parent round-1 pre-sbox s1 mismatch at row {row}")]
    MerkleParentRound1PreSboxS1Mismatch { row: usize },
    #[error("Merkle parent round-1 pre-sbox s2 mismatch at row {row}")]
    MerkleParentRound1PreSboxS2Mismatch { row: usize },
    #[error("leaf state continuity mismatch at row {row}")]
    LeafStateContinuityMismatch { row: usize },
    #[error("Merkle state continuity mismatch at row {row}")]
    MerkleContinuityMismatch { row: usize },
    #[error("nullifier state continuity mismatch at row {row}")]
    NullifierContinuityMismatch { row: usize },
    #[error("freshness state continuity mismatch at row {row}")]
    FreshnessContinuityMismatch { row: usize },
    #[error("nullifier relation guard mismatch at row {row}")]
    NullifierRelationGuardMismatch { row: usize },
    #[error("freshness relation guard mismatch at row {row}")]
    FreshnessRelationGuardMismatch { row: usize },
    #[error("nullifier progression missing")]
    NullifierProgressionMissing,
    #[error("freshness progression missing")]
    FreshnessProgressionMissing,
    #[error("initial nullifier input commitment mismatch in public inputs")]
    InitialNullifierCommitmentMismatch,
    #[error("initial freshness input commitment mismatch in public inputs")]
    InitialFreshnessCommitmentMismatch,
    #[error("initial freshness bind mid-state mismatch in public inputs")]
    InitialFreshnessBindMidStateMismatch,
    #[error("freshness bind mid-state mismatch at row {row}")]
    FreshnessBindMidStateMismatch { row: usize },
    #[error("initial freshness bind absorb s1 mismatch in public inputs")]
    InitialFreshnessBindAbsorbS1Mismatch,
    #[error("freshness bind absorb s1 mismatch at row {row}")]
    FreshnessBindAbsorbS1Mismatch { row: usize },
    #[error("nullifier input commitment continuity mismatch at row {row}")]
    NullifierInputCommitmentMismatch { row: usize },
    #[error("freshness input commitment continuity mismatch at row {row}")]
    FreshnessInputCommitmentMismatch { row: usize },
    #[error("nullifier state does not match expected value from input commitment at row {row}")]
    NullifierInputBindingMismatch { row: usize },
    #[error("freshness state does not match expected value from input commitment at row {row}")]
    FreshnessInputBindingMismatch { row: usize },
    #[error("Winterfell trace length must be a power of two: {length}")]
    NonPowerOfTwoWinterfellTraceLength { length: usize },
    #[error("initial nullifier bind mid-state mismatch in public inputs")]
    InitialNullifierBindMidStateMismatch,
    #[error("nullifier bind mid-state mismatch at row {row}")]
    NullifierBindMidStateMismatch { row: usize },
    #[error("initial nullifier bind absorb s1 mismatch in public inputs")]
    InitialNullifierBindAbsorbS1Mismatch,
    #[error("nullifier bind absorb s1 mismatch at row {row}")]
    NullifierBindAbsorbS1Mismatch { row: usize },
    #[error("initial nullifier bind mid h1 mismatch in public inputs")]
    InitialNullifierBindMidH1Mismatch,
    #[error("nullifier bind mid h1 mismatch at row {row}")]
    NullifierBindMidH1Mismatch { row: usize },
    #[error("initial nullifier bind mid h2 mismatch in public inputs")]
    InitialNullifierBindMidH2Mismatch,
    #[error("nullifier bind mid h2 mismatch at row {row}")]
    NullifierBindMidH2Mismatch { row: usize },
    #[error("initial nullifier bind absorb s2 mismatch in public inputs")]
    InitialNullifierBindAbsorbS2Mismatch,
    #[error("nullifier bind absorb s2 mismatch at row {row}")]
    NullifierBindAbsorbS2Mismatch { row: usize },
    #[error("initial leaf perm mds s0 mismatch in public inputs")]
    InitialLeafPermMdsS0Mismatch,
    #[error("leaf perm mds s0 mismatch at row {row}")]
    LeafPermMdsS0Mismatch { row: usize },
    #[error("initial leaf perm mds s1 mismatch in public inputs")]
    InitialLeafPermMdsS1Mismatch,
    #[error("leaf perm mds s1 mismatch at row {row}")]
    LeafPermMdsS1Mismatch { row: usize },
    #[error("initial leaf perm mds s2 mismatch in public inputs")]
    InitialLeafPermMdsS2Mismatch,
    #[error("leaf perm mds s2 mismatch at row {row}")]
    LeafPermMdsS2Mismatch { row: usize },
    #[error("initial leaf round1 pre-sbox s0 mismatch in public inputs")]
    InitialLeafRound1PreSboxS0Mismatch,
    #[error("leaf round1 pre-sbox s0 mismatch at row {row}")]
    LeafRound1PreSboxS0Mismatch { row: usize },
    #[error("initial leaf round1 pre-sbox s1 mismatch in public inputs")]
    InitialLeafRound1PreSboxS1Mismatch,
    #[error("leaf round1 pre-sbox s1 mismatch at row {row}")]
    LeafRound1PreSboxS1Mismatch { row: usize },
    #[error("initial leaf round1 pre-sbox s2 mismatch in public inputs")]
    InitialLeafRound1PreSboxS2Mismatch,
    #[error("leaf round1 pre-sbox s2 mismatch at row {row}")]
    LeafRound1PreSboxS2Mismatch { row: usize },
}

pub(crate) fn to_winterfell_base(value: GoldilocksElement) -> BaseElement {
    BaseElement::new(value.as_u64())
}

pub(crate) fn from_winterfell_base(value: BaseElement) -> GoldilocksElement {
    GoldilocksElement::new(u64::from(value))
}
