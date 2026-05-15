use crate::field::GoldilocksElement;
use crate::merkle::{MerklePathElement, PathDirection};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicInputs {
    pub merkle_root: GoldilocksElement,
    pub epoch_id: GoldilocksElement,
    pub action_tag: GoldilocksElement,
    pub challenge_nonce: GoldilocksElement,
    pub statement_version: GoldilocksElement,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WitnessInputs {
    pub membership_secret: Vec<GoldilocksElement>,
    pub leaf_preimage: Vec<GoldilocksElement>,
    pub merkle_authentication_path: Vec<MerklePathElement>,
    pub path_direction_bits: Vec<PathDirection>,
    pub nullifier_secret_material: Vec<GoldilocksElement>,
    pub freshness_binding_material: Vec<GoldilocksElement>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage {
    Init,
    MembershipMerkle,
    Nullifier,
    Freshness,
    Finalize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TraceRow {
    pub clk: usize,
    pub stage: Stage,
    pub leaf_state: GoldilocksElement,
    pub leaf_preimage_length: GoldilocksElement,
    pub leaf_preimage_c1: GoldilocksElement,
    pub leaf_preimage_c2: GoldilocksElement,
    pub leaf_bind_absorb_s1: GoldilocksElement,
    pub leaf_bind_absorb_s2: GoldilocksElement,
    pub leaf_perm_sbox_s1: GoldilocksElement,
    pub leaf_perm_sbox_s2: GoldilocksElement,
    pub merkle_left: GoldilocksElement,
    pub merkle_right: GoldilocksElement,
    pub merkle_state: GoldilocksElement,
    pub merkle_parent_absorb_left: GoldilocksElement,
    pub merkle_parent_absorb_right: GoldilocksElement,
    pub merkle_parent_round0_pre_sbox_s1: GoldilocksElement,
    pub merkle_parent_round0_pre_sbox_s2: GoldilocksElement,
    pub merkle_parent_round0_sbox_s1: GoldilocksElement,
    pub merkle_parent_round0_sbox_s2: GoldilocksElement,
    pub merkle_parent_round0_mds_s0: GoldilocksElement,
    pub merkle_parent_round0_mds_s1: GoldilocksElement,
    pub merkle_parent_round0_mds_s2: GoldilocksElement,
    pub merkle_parent_round1_pre_sbox_s0: GoldilocksElement,
    pub merkle_parent_round1_pre_sbox_s1: GoldilocksElement,
    pub merkle_parent_round1_pre_sbox_s2: GoldilocksElement,
    pub path_direction_bit: GoldilocksElement,
    pub nullifier_state: GoldilocksElement,
    pub freshness_state: GoldilocksElement,
    pub public_input_accumulator: GoldilocksElement,
    pub nullifier_relation_guard: GoldilocksElement,
    pub freshness_relation_guard: GoldilocksElement,
    pub nullifier_input_commitment: GoldilocksElement,
    pub freshness_input_commitment: GoldilocksElement,
    pub freshness_bind_mid_state: GoldilocksElement,
    pub freshness_bind_absorb_s1: GoldilocksElement,
    pub nullifier_bind_mid_state: GoldilocksElement,
    pub nullifier_bind_absorb_s1: GoldilocksElement,
    pub nullifier_bind_mid_h1: GoldilocksElement,
    pub nullifier_bind_mid_h2: GoldilocksElement,
    pub nullifier_bind_absorb_s2: GoldilocksElement,
    pub leaf_perm_mds_s0: GoldilocksElement,
    pub leaf_perm_mds_s1: GoldilocksElement,
    pub leaf_perm_mds_s2: GoldilocksElement,
    pub leaf_round1_pre_sbox_s0: GoldilocksElement,
    pub leaf_round1_pre_sbox_s1: GoldilocksElement,
    pub leaf_round1_pre_sbox_s2: GoldilocksElement,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TraceTable {
    fixed_depth: usize,
    public_inputs: PublicInputs,
    rows: Vec<TraceRow>,
}

impl TraceTable {
    pub fn new(fixed_depth: usize, public_inputs: PublicInputs, rows: Vec<TraceRow>) -> Self {
        Self {
            fixed_depth,
            public_inputs,
            rows,
        }
    }

    pub fn fixed_depth(&self) -> usize {
        self.fixed_depth
    }

    pub fn public_inputs(&self) -> &PublicInputs {
        &self.public_inputs
    }

    pub fn rows(&self) -> &[TraceRow] {
        &self.rows
    }

    pub fn nullifier_output(&self) -> GoldilocksElement {
        self.rows
            .last()
            .map(|row| row.nullifier_state)
            .unwrap_or(GoldilocksElement::ZERO)
    }

    pub fn freshness_output(&self) -> GoldilocksElement {
        self.rows
            .last()
            .map(|row| row.freshness_state)
            .unwrap_or(GoldilocksElement::ZERO)
    }
}

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum TraceBuildError {
    #[error("invalid Merkle path length: expected {expected}, got {actual}")]
    InvalidMerklePathLength { expected: usize, actual: usize },
    #[error("invalid direction bits length: expected {expected}, got {actual}")]
    InvalidDirectionBitsLength { expected: usize, actual: usize },
    #[error("mandatory witness field is empty: {field}")]
    EmptyMandatoryWitnessField { field: &'static str },
    #[error("public merkle_root does not match the witness-derived root")]
    PublicMerkleRootMismatch,
}
