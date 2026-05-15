use crate::field::GoldilocksElement;
use crate::hash::poseidon_baseline::{
    freshness_bind_absorb_s1, freshness_bind_intermediate_full, freshness_hash,
    freshness_private_commitment, freshness_relation_guard, leaf_hash,
    leaf_perm_mds_s0 as compute_leaf_mds_s0, leaf_perm_mds_s1 as compute_leaf_mds_s1,
    leaf_perm_mds_s2 as compute_leaf_mds_s2, leaf_perm_sbox_s1, leaf_perm_sbox_s2,
    leaf_round1_pre_sbox_s0, leaf_round1_pre_sbox_s1, leaf_round1_pre_sbox_s2,
    merkle_parent_absorb_left, merkle_parent_absorb_right, merkle_parent_hash,
    merkle_parent_round0_mds_s0, merkle_parent_round0_mds_s1, merkle_parent_round0_mds_s2,
    merkle_parent_round0_pre_sbox_s1, merkle_parent_round0_pre_sbox_s2,
    merkle_parent_round0_sbox_s1, merkle_parent_round0_sbox_s2, merkle_parent_round1_pre_sbox_s0,
    merkle_parent_round1_pre_sbox_s1, merkle_parent_round1_pre_sbox_s2, nullifier_bind_absorb_s1,
    nullifier_bind_absorb_s2 as compute_null_absorb_s2, nullifier_bind_intermediate_full,
    nullifier_hash, nullifier_private_commitment, nullifier_relation_guard, public_context_hash,
};
use crate::merkle::PathDirection;
use crate::trace::types::{
    PublicInputs, Stage, TraceBuildError, TraceRow, TraceTable, WitnessInputs,
};

pub const DEFAULT_FIXED_MERKLE_DEPTH: usize = 32;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TraceBuilder {
    fixed_depth: usize,
}

impl Default for TraceBuilder {
    fn default() -> Self {
        Self::new(DEFAULT_FIXED_MERKLE_DEPTH)
    }
}

impl TraceBuilder {
    pub fn new(fixed_depth: usize) -> Self {
        Self { fixed_depth }
    }

    pub fn fixed_depth(&self) -> usize {
        self.fixed_depth
    }

    pub fn column_names(&self) -> Vec<&'static str> {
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

    pub fn build(
        &self,
        public_inputs: PublicInputs,
        witness: WitnessInputs,
    ) -> Result<TraceTable, TraceBuildError> {
        self.validate_witness(&witness)?;

        let public_context = scaffold_public_context(&public_inputs);
        let leaf_state = leaf_hash(&witness.leaf_preimage);
        let leaf_preimage_length = GoldilocksElement::new(witness.leaf_preimage.len() as u64);
        let leaf_preimage_c1 = witness
            .leaf_preimage
            .get(0)
            .copied()
            .unwrap_or(GoldilocksElement::ZERO);
        let leaf_preimage_c2 = witness
            .leaf_preimage
            .get(1)
            .copied()
            .unwrap_or(GoldilocksElement::ZERO);
        let leaf_bind_absorb_s1 = leaf_preimage_length.add_mod(leaf_preimage_c1);
        let leaf_bind_absorb_s2 = leaf_preimage_c2;
        let leaf_sbox_s1 = leaf_perm_sbox_s1(leaf_bind_absorb_s1);
        let leaf_sbox_s2 = leaf_perm_sbox_s2(leaf_bind_absorb_s2);
        let leaf_mds_s0 = compute_leaf_mds_s0(leaf_sbox_s1, leaf_sbox_s2);
        let leaf_mds_s1 = compute_leaf_mds_s1(leaf_sbox_s1, leaf_sbox_s2);
        let leaf_mds_s2 = compute_leaf_mds_s2(leaf_sbox_s1, leaf_sbox_s2);
        let leaf_round1_s0 = leaf_round1_pre_sbox_s0(leaf_mds_s0);
        let leaf_round1_s1 = leaf_round1_pre_sbox_s1(leaf_mds_s1);
        let leaf_round1_s2 = leaf_round1_pre_sbox_s2(leaf_mds_s2);

        let mut merkle_state = leaf_state;
        let mut rows = Vec::with_capacity(self.fixed_depth + 4);

        let nullifier_commitment = nullifier_private_commitment(
            &witness.membership_secret,
            &witness.nullifier_secret_material,
        );
        let freshness_commitment =
            freshness_private_commitment(&witness.freshness_binding_material);
        let (nullifier_mid, nullifier_mid_h1, nullifier_mid_h2) =
            nullifier_bind_intermediate_full(nullifier_commitment, public_inputs.epoch_id);
        let nullifier_absorb = nullifier_bind_absorb_s1(nullifier_commitment);
        let nullifier_absorb_s2 =
            compute_null_absorb_s2(nullifier_mid_h1, public_inputs.action_tag);
        let (freshness_mid, _, _) =
            freshness_bind_intermediate_full(public_inputs.merkle_root, public_inputs.epoch_id);
        let freshness_absorb = freshness_bind_absorb_s1(public_inputs.merkle_root);

        rows.push(TraceRow {
            clk: 0,
            stage: Stage::Init,
            leaf_state,
            leaf_preimage_length,
            leaf_preimage_c1,
            leaf_preimage_c2,
            leaf_bind_absorb_s1,
            leaf_bind_absorb_s2,
            leaf_perm_sbox_s1: leaf_sbox_s1,
            leaf_perm_sbox_s2: leaf_sbox_s2,
            merkle_left: GoldilocksElement::ZERO,
            merkle_right: GoldilocksElement::ZERO,
            merkle_state,
            merkle_parent_absorb_left: GoldilocksElement::ZERO,
            merkle_parent_absorb_right: GoldilocksElement::ZERO,
            merkle_parent_round0_pre_sbox_s1: GoldilocksElement::ZERO,
            merkle_parent_round0_pre_sbox_s2: GoldilocksElement::ZERO,
            merkle_parent_round0_sbox_s1: GoldilocksElement::ZERO,
            merkle_parent_round0_sbox_s2: GoldilocksElement::ZERO,
            merkle_parent_round0_mds_s0: GoldilocksElement::ZERO,
            merkle_parent_round0_mds_s1: GoldilocksElement::ZERO,
            merkle_parent_round0_mds_s2: GoldilocksElement::ZERO,
            merkle_parent_round1_pre_sbox_s0: GoldilocksElement::ZERO,
            merkle_parent_round1_pre_sbox_s1: GoldilocksElement::ZERO,
            merkle_parent_round1_pre_sbox_s2: GoldilocksElement::ZERO,
            path_direction_bit: GoldilocksElement::ZERO,
            nullifier_state: GoldilocksElement::ZERO,
            freshness_state: GoldilocksElement::ZERO,
            public_input_accumulator: public_inputs.statement_version,
            nullifier_relation_guard: GoldilocksElement::ZERO,
            freshness_relation_guard: GoldilocksElement::ZERO,
            nullifier_input_commitment: nullifier_commitment,
            freshness_input_commitment: freshness_commitment,
            freshness_bind_mid_state: freshness_mid,
            freshness_bind_absorb_s1: freshness_absorb,
            nullifier_bind_mid_state: nullifier_mid,
            nullifier_bind_absorb_s1: nullifier_absorb,
            nullifier_bind_mid_h1: nullifier_mid_h1,
            nullifier_bind_mid_h2: nullifier_mid_h2,
            nullifier_bind_absorb_s2: nullifier_absorb_s2,
            leaf_perm_mds_s0: leaf_mds_s0,
            leaf_perm_mds_s1: leaf_mds_s1,
            leaf_perm_mds_s2: leaf_mds_s2,
            leaf_round1_pre_sbox_s0: leaf_round1_s0,
            leaf_round1_pre_sbox_s1: leaf_round1_s1,
            leaf_round1_pre_sbox_s2: leaf_round1_s2,
        });

        for (idx, (path_element, direction)) in witness
            .merkle_authentication_path
            .iter()
            .zip(witness.path_direction_bits.iter())
            .enumerate()
        {
            let (left, right) = order_merkle_inputs(merkle_state, path_element.sibling, *direction);
            merkle_state = merkle_parent_hash(left, right);
            let parent_absorb_left = merkle_parent_absorb_left(left);
            let parent_absorb_right = merkle_parent_absorb_right(right);
            let parent_pre_sbox_s1 = merkle_parent_round0_pre_sbox_s1(parent_absorb_left);
            let parent_pre_sbox_s2 = merkle_parent_round0_pre_sbox_s2(parent_absorb_right);
            let parent_sbox_s1 = merkle_parent_round0_sbox_s1(parent_pre_sbox_s1);
            let parent_sbox_s2 = merkle_parent_round0_sbox_s2(parent_pre_sbox_s2);
            let parent_mds_s0 = merkle_parent_round0_mds_s0(parent_sbox_s1, parent_sbox_s2);
            let parent_mds_s1 = merkle_parent_round0_mds_s1(parent_sbox_s1, parent_sbox_s2);
            let parent_mds_s2 = merkle_parent_round0_mds_s2(parent_sbox_s1, parent_sbox_s2);
            let parent_round1_s0 = merkle_parent_round1_pre_sbox_s0(parent_mds_s0);
            let parent_round1_s1 = merkle_parent_round1_pre_sbox_s1(parent_mds_s1);
            let parent_round1_s2 = merkle_parent_round1_pre_sbox_s2(parent_mds_s2);

            rows.push(TraceRow {
                clk: idx + 1,
                stage: Stage::MembershipMerkle,
                leaf_state,
                leaf_preimage_length,
                leaf_preimage_c1,
                leaf_preimage_c2,
                leaf_bind_absorb_s1,
                leaf_bind_absorb_s2,
                leaf_perm_sbox_s1: leaf_sbox_s1,
                leaf_perm_sbox_s2: leaf_sbox_s2,
                merkle_left: left,
                merkle_right: right,
                merkle_state,
                merkle_parent_absorb_left: parent_absorb_left,
                merkle_parent_absorb_right: parent_absorb_right,
                merkle_parent_round0_pre_sbox_s1: parent_pre_sbox_s1,
                merkle_parent_round0_pre_sbox_s2: parent_pre_sbox_s2,
                merkle_parent_round0_sbox_s1: parent_sbox_s1,
                merkle_parent_round0_sbox_s2: parent_sbox_s2,
                merkle_parent_round0_mds_s0: parent_mds_s0,
                merkle_parent_round0_mds_s1: parent_mds_s1,
                merkle_parent_round0_mds_s2: parent_mds_s2,
                merkle_parent_round1_pre_sbox_s0: parent_round1_s0,
                merkle_parent_round1_pre_sbox_s1: parent_round1_s1,
                merkle_parent_round1_pre_sbox_s2: parent_round1_s2,
                path_direction_bit: direction.bit(),
                nullifier_state: GoldilocksElement::ZERO,
                freshness_state: GoldilocksElement::ZERO,
                public_input_accumulator: public_context,
                nullifier_relation_guard: GoldilocksElement::ZERO,
                freshness_relation_guard: GoldilocksElement::ZERO,
                nullifier_input_commitment: nullifier_commitment,
                freshness_input_commitment: freshness_commitment,
                freshness_bind_mid_state: freshness_mid,
                freshness_bind_absorb_s1: freshness_absorb,
                nullifier_bind_mid_state: nullifier_mid,
                nullifier_bind_absorb_s1: nullifier_absorb,
                nullifier_bind_mid_h1: nullifier_mid_h1,
                nullifier_bind_mid_h2: nullifier_mid_h2,
                nullifier_bind_absorb_s2: nullifier_absorb_s2,
                leaf_perm_mds_s0: leaf_mds_s0,
                leaf_perm_mds_s1: leaf_mds_s1,
                leaf_perm_mds_s2: leaf_mds_s2,
                leaf_round1_pre_sbox_s0: leaf_round1_s0,
                leaf_round1_pre_sbox_s1: leaf_round1_s1,
                leaf_round1_pre_sbox_s2: leaf_round1_s2,
            });
        }

        if merkle_state != public_inputs.merkle_root {
            return Err(TraceBuildError::PublicMerkleRootMismatch);
        }

        let nullifier_state = scaffold_nullifier_step(&public_inputs, &witness);
        let nullifier_guard = nullifier_relation_guard(
            nullifier_state,
            public_inputs.epoch_id,
            public_inputs.action_tag,
        );
        rows.push(TraceRow {
            clk: rows.len(),
            stage: Stage::Nullifier,
            leaf_state,
            leaf_preimage_length,
            leaf_preimage_c1,
            leaf_preimage_c2,
            leaf_bind_absorb_s1,
            leaf_bind_absorb_s2,
            leaf_perm_sbox_s1: leaf_sbox_s1,
            leaf_perm_sbox_s2: leaf_sbox_s2,
            merkle_left: GoldilocksElement::ZERO,
            merkle_right: GoldilocksElement::ZERO,
            merkle_state,
            merkle_parent_absorb_left: GoldilocksElement::ZERO,
            merkle_parent_absorb_right: GoldilocksElement::ZERO,
            merkle_parent_round0_pre_sbox_s1: GoldilocksElement::ZERO,
            merkle_parent_round0_pre_sbox_s2: GoldilocksElement::ZERO,
            merkle_parent_round0_sbox_s1: GoldilocksElement::ZERO,
            merkle_parent_round0_sbox_s2: GoldilocksElement::ZERO,
            merkle_parent_round0_mds_s0: GoldilocksElement::ZERO,
            merkle_parent_round0_mds_s1: GoldilocksElement::ZERO,
            merkle_parent_round0_mds_s2: GoldilocksElement::ZERO,
            merkle_parent_round1_pre_sbox_s0: GoldilocksElement::ZERO,
            merkle_parent_round1_pre_sbox_s1: GoldilocksElement::ZERO,
            merkle_parent_round1_pre_sbox_s2: GoldilocksElement::ZERO,
            path_direction_bit: GoldilocksElement::ZERO,
            nullifier_state,
            freshness_state: GoldilocksElement::ZERO,
            public_input_accumulator: public_context,
            nullifier_relation_guard: nullifier_guard,
            freshness_relation_guard: GoldilocksElement::ZERO,
            nullifier_input_commitment: nullifier_commitment,
            freshness_input_commitment: freshness_commitment,
            freshness_bind_mid_state: freshness_mid,
            freshness_bind_absorb_s1: freshness_absorb,
            nullifier_bind_mid_state: nullifier_mid,
            nullifier_bind_absorb_s1: nullifier_absorb,
            nullifier_bind_mid_h1: nullifier_mid_h1,
            nullifier_bind_mid_h2: nullifier_mid_h2,
            nullifier_bind_absorb_s2: nullifier_absorb_s2,
            leaf_perm_mds_s0: leaf_mds_s0,
            leaf_perm_mds_s1: leaf_mds_s1,
            leaf_perm_mds_s2: leaf_mds_s2,
            leaf_round1_pre_sbox_s0: leaf_round1_s0,
            leaf_round1_pre_sbox_s1: leaf_round1_s1,
            leaf_round1_pre_sbox_s2: leaf_round1_s2,
        });

        let freshness_state = scaffold_freshness_step(&public_inputs, &witness);
        let freshness_guard = freshness_relation_guard(
            freshness_state,
            public_inputs.merkle_root,
            public_inputs.epoch_id,
            public_inputs.action_tag,
            public_inputs.challenge_nonce,
        );
        rows.push(TraceRow {
            clk: rows.len(),
            stage: Stage::Freshness,
            leaf_state,
            leaf_preimage_length,
            leaf_preimage_c1,
            leaf_preimage_c2,
            leaf_bind_absorb_s1,
            leaf_bind_absorb_s2,
            leaf_perm_sbox_s1: leaf_sbox_s1,
            leaf_perm_sbox_s2: leaf_sbox_s2,
            merkle_left: GoldilocksElement::ZERO,
            merkle_right: GoldilocksElement::ZERO,
            merkle_state,
            merkle_parent_absorb_left: GoldilocksElement::ZERO,
            merkle_parent_absorb_right: GoldilocksElement::ZERO,
            merkle_parent_round0_pre_sbox_s1: GoldilocksElement::ZERO,
            merkle_parent_round0_pre_sbox_s2: GoldilocksElement::ZERO,
            merkle_parent_round0_sbox_s1: GoldilocksElement::ZERO,
            merkle_parent_round0_sbox_s2: GoldilocksElement::ZERO,
            merkle_parent_round0_mds_s0: GoldilocksElement::ZERO,
            merkle_parent_round0_mds_s1: GoldilocksElement::ZERO,
            merkle_parent_round0_mds_s2: GoldilocksElement::ZERO,
            merkle_parent_round1_pre_sbox_s0: GoldilocksElement::ZERO,
            merkle_parent_round1_pre_sbox_s1: GoldilocksElement::ZERO,
            merkle_parent_round1_pre_sbox_s2: GoldilocksElement::ZERO,
            path_direction_bit: GoldilocksElement::ZERO,
            nullifier_state,
            freshness_state,
            public_input_accumulator: public_context,
            nullifier_relation_guard: nullifier_guard,
            freshness_relation_guard: freshness_guard,
            nullifier_input_commitment: nullifier_commitment,
            freshness_input_commitment: freshness_commitment,
            freshness_bind_mid_state: freshness_mid,
            freshness_bind_absorb_s1: freshness_absorb,
            nullifier_bind_mid_state: nullifier_mid,
            nullifier_bind_absorb_s1: nullifier_absorb,
            nullifier_bind_mid_h1: nullifier_mid_h1,
            nullifier_bind_mid_h2: nullifier_mid_h2,
            nullifier_bind_absorb_s2: nullifier_absorb_s2,
            leaf_perm_mds_s0: leaf_mds_s0,
            leaf_perm_mds_s1: leaf_mds_s1,
            leaf_perm_mds_s2: leaf_mds_s2,
            leaf_round1_pre_sbox_s0: leaf_round1_s0,
            leaf_round1_pre_sbox_s1: leaf_round1_s1,
            leaf_round1_pre_sbox_s2: leaf_round1_s2,
        });

        rows.push(TraceRow {
            clk: rows.len(),
            stage: Stage::Finalize,
            leaf_state,
            leaf_preimage_length,
            leaf_preimage_c1,
            leaf_preimage_c2,
            leaf_bind_absorb_s1,
            leaf_bind_absorb_s2,
            leaf_perm_sbox_s1: leaf_sbox_s1,
            leaf_perm_sbox_s2: leaf_sbox_s2,
            merkle_left: GoldilocksElement::ZERO,
            merkle_right: GoldilocksElement::ZERO,
            merkle_state,
            merkle_parent_absorb_left: GoldilocksElement::ZERO,
            merkle_parent_absorb_right: GoldilocksElement::ZERO,
            merkle_parent_round0_pre_sbox_s1: GoldilocksElement::ZERO,
            merkle_parent_round0_pre_sbox_s2: GoldilocksElement::ZERO,
            merkle_parent_round0_sbox_s1: GoldilocksElement::ZERO,
            merkle_parent_round0_sbox_s2: GoldilocksElement::ZERO,
            merkle_parent_round0_mds_s0: GoldilocksElement::ZERO,
            merkle_parent_round0_mds_s1: GoldilocksElement::ZERO,
            merkle_parent_round0_mds_s2: GoldilocksElement::ZERO,
            merkle_parent_round1_pre_sbox_s0: GoldilocksElement::ZERO,
            merkle_parent_round1_pre_sbox_s1: GoldilocksElement::ZERO,
            merkle_parent_round1_pre_sbox_s2: GoldilocksElement::ZERO,
            path_direction_bit: GoldilocksElement::ZERO,
            nullifier_state,
            freshness_state,
            public_input_accumulator: public_context,
            nullifier_relation_guard: nullifier_guard,
            freshness_relation_guard: freshness_guard,
            nullifier_input_commitment: nullifier_commitment,
            freshness_input_commitment: freshness_commitment,
            freshness_bind_mid_state: freshness_mid,
            freshness_bind_absorb_s1: freshness_absorb,
            nullifier_bind_mid_state: nullifier_mid,
            nullifier_bind_absorb_s1: nullifier_absorb,
            nullifier_bind_mid_h1: nullifier_mid_h1,
            nullifier_bind_mid_h2: nullifier_mid_h2,
            nullifier_bind_absorb_s2: nullifier_absorb_s2,
            leaf_perm_mds_s0: leaf_mds_s0,
            leaf_perm_mds_s1: leaf_mds_s1,
            leaf_perm_mds_s2: leaf_mds_s2,
            leaf_round1_pre_sbox_s0: leaf_round1_s0,
            leaf_round1_pre_sbox_s1: leaf_round1_s1,
            leaf_round1_pre_sbox_s2: leaf_round1_s2,
        });

        Ok(TraceTable::new(self.fixed_depth, public_inputs, rows))
    }

    fn validate_witness(&self, witness: &WitnessInputs) -> Result<(), TraceBuildError> {
        if witness.merkle_authentication_path.len() != self.fixed_depth {
            return Err(TraceBuildError::InvalidMerklePathLength {
                expected: self.fixed_depth,
                actual: witness.merkle_authentication_path.len(),
            });
        }

        if witness.path_direction_bits.len() != self.fixed_depth {
            return Err(TraceBuildError::InvalidDirectionBitsLength {
                expected: self.fixed_depth,
                actual: witness.path_direction_bits.len(),
            });
        }

        for (field, is_empty) in [
            ("membership_secret", witness.membership_secret.is_empty()),
            ("leaf_preimage", witness.leaf_preimage.is_empty()),
            (
                "nullifier_secret_material",
                witness.nullifier_secret_material.is_empty(),
            ),
            (
                "freshness_binding_material",
                witness.freshness_binding_material.is_empty(),
            ),
        ] {
            if is_empty {
                return Err(TraceBuildError::EmptyMandatoryWitnessField { field });
            }
        }

        Ok(())
    }
}

fn order_merkle_inputs(
    current: GoldilocksElement,
    sibling: GoldilocksElement,
    direction: PathDirection,
) -> (GoldilocksElement, GoldilocksElement) {
    match direction {
        PathDirection::Left => (current, sibling),
        PathDirection::Right => (sibling, current),
    }
}

fn scaffold_public_context(public_inputs: &PublicInputs) -> GoldilocksElement {
    public_context_hash(
        public_inputs.merkle_root,
        public_inputs.epoch_id,
        public_inputs.action_tag,
        public_inputs.challenge_nonce,
        public_inputs.statement_version,
    )
}

fn scaffold_nullifier_step(
    public_inputs: &PublicInputs,
    witness: &WitnessInputs,
) -> GoldilocksElement {
    nullifier_hash(
        &witness.membership_secret,
        &witness.nullifier_secret_material,
        public_inputs.epoch_id,
        public_inputs.action_tag,
    )
}

fn scaffold_freshness_step(
    public_inputs: &PublicInputs,
    witness: &WitnessInputs,
) -> GoldilocksElement {
    freshness_hash(
        public_inputs.merkle_root,
        public_inputs.epoch_id,
        public_inputs.action_tag,
        public_inputs.challenge_nonce,
        &witness.freshness_binding_material,
    )
}
