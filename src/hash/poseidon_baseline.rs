use crate::field::GoldilocksElement;

pub const POSEIDON_BASELINE_IS_PLACEHOLDER_ONLY: bool = false;
pub const POSEIDON_BASELINE_IS_PRODUCTION_GRADE: bool = false;

pub const DOMAIN_LEAF: &str = "POSEIDON_LEAF";
pub const DOMAIN_NODE: &str = "POSEIDON_NODE";
pub const DOMAIN_NULLIFIER: &str = "POSEIDON_NULLIFIER";
pub const DOMAIN_FRESHNESS: &str = "POSEIDON_FRESHNESS";
pub const DOMAIN_PUBLIC_CONTEXT: &str = "POSEIDON_PUBLIC_CONTEXT";
pub const DOMAIN_NULLIFIER_PRIVATE: &str = "POSEIDON_NULLIFIER_PRIVATE";
pub const DOMAIN_FRESHNESS_PRIVATE: &str = "POSEIDON_FRESHNESS_PRIVATE";
pub const DOMAIN_NULLIFIER_BIND: &str = "POSEIDON_NULLIFIER_BIND";
pub const DOMAIN_FRESHNESS_BIND: &str = "POSEIDON_FRESHNESS_BIND";

const WIDTH: usize = 3;
const FULL_ROUNDS: usize = 8;
const MDS: [[u64; WIDTH]; WIDTH] = [[2, 1, 1], [1, 2, 1], [1, 1, 2]];

/// First-track Poseidon-style baseline over Goldilocks.
///
/// This is real executable hash-relation logic for the compact statement path:
/// it uses domain separation, an x^7 S-box, round constants, and MDS mixing.
/// It is intentionally small and not production-parameterized or optimized.
///
/// Length-encoding decision (SPRINT-11): `state[1]` is initialised to
/// `inputs.len()` before any absorption. This encodes the input count in the
/// initial state, ensuring that two call sites with different input lengths
/// produce structurally distinct permutation trajectories even under the same
/// domain. This is intentional and sufficient for the current design baseline.
pub fn poseidon_compress(domain: &str, inputs: &[GoldilocksElement]) -> GoldilocksElement {
    let mut state = [
        domain_tag_value(domain),
        GoldilocksElement::new(inputs.len() as u64),
        GoldilocksElement::ZERO,
    ];

    for chunk in inputs.chunks(2) {
        state[1] = state[1].add_mod(chunk[0]);
        if let Some(second) = chunk.get(1) {
            state[2] = state[2].add_mod(*second);
        }
        poseidon_permute(&mut state);
    }

    state[0]
}

pub fn leaf_hash(preimage: &[GoldilocksElement]) -> GoldilocksElement {
    poseidon_compress(DOMAIN_LEAF, preimage)
}

/// Computes the S-box output for lane 1 of the first Poseidon round in leaf hashing.
/// This is the first genuine permutation-related substep exposed to the AIR.
/// Formula: (leaf_bind_absorb_s1 + round_constant(0, 1))^7
///
/// SPRINT-22: This is a single S-box substep of the first round only.
/// The full 8-round Poseidon permutation is NOT arithmetized.
pub fn leaf_perm_sbox_s1(absorb_s1: GoldilocksElement) -> GoldilocksElement {
    absorb_s1.add_mod(round_constant(0, 1)).pow_u64(7)
}

/// Computes the S-box output for lane 2 of the first Poseidon round in leaf hashing.
/// Formula: (leaf_bind_absorb_s2 + round_constant(0, 2))^7
///
/// SPRINT-22: Same scope as leaf_perm_sbox_s1 — one round, one substep.
pub fn leaf_perm_sbox_s2(absorb_s2: GoldilocksElement) -> GoldilocksElement {
    absorb_s2.add_mod(round_constant(0, 2)).pow_u64(7)
}

/// Returns the constant S-box output for sponge lane 0 of the first leaf hash permutation round.
/// Lane 0 is always initialized to domain_tag_value(DOMAIN_LEAF), so its S-box value in round 0
/// is a fixed constant: (domain_tag + rc_00)^7.
pub fn leaf_perm_sbox_s0_const() -> GoldilocksElement {
    domain_tag_value(DOMAIN_LEAF)
        .add_mod(round_constant(0, 0))
        .pow_u64(7)
}

/// Returns post-MDS state[0] after round 0 of the leaf hash permutation.
/// mds_s0 = 2*sbox_s0_const + 1*sbox_s1 + 1*sbox_s2
pub fn leaf_perm_mds_s0(
    sbox_s1: GoldilocksElement,
    sbox_s2: GoldilocksElement,
) -> GoldilocksElement {
    leaf_perm_sbox_s0_const()
        .mul_u64(2)
        .add_mod(sbox_s1)
        .add_mod(sbox_s2)
}

/// Returns post-MDS state[1] after round 0 of the leaf hash permutation.
/// mds_s1 = 1*sbox_s0_const + 2*sbox_s1 + 1*sbox_s2
pub fn leaf_perm_mds_s1(
    sbox_s1: GoldilocksElement,
    sbox_s2: GoldilocksElement,
) -> GoldilocksElement {
    leaf_perm_sbox_s0_const()
        .add_mod(sbox_s1.mul_u64(2))
        .add_mod(sbox_s2)
}

/// Returns post-MDS state[2] after round 0 of the leaf hash permutation.
/// mds_s2 = 1*sbox_s0_const + 1*sbox_s1 + 2*sbox_s2
pub fn leaf_perm_mds_s2(
    sbox_s1: GoldilocksElement,
    sbox_s2: GoldilocksElement,
) -> GoldilocksElement {
    leaf_perm_sbox_s0_const()
        .add_mod(sbox_s1)
        .add_mod(sbox_s2.mul_u64(2))
}

/// Returns lane 0 immediately before the round-1 S-box of the first leaf permutation.
/// SPRINT-24: this extends proof-visible leaf coverage one substep past round-0 MDS.
/// It is only lane formation (`round0_mds_s0 + rc(1,0)`); the round-1 S-box output and
/// later rounds remain native-only.
pub fn leaf_round1_pre_sbox_s0(round0_mds_s0: GoldilocksElement) -> GoldilocksElement {
    round0_mds_s0.add_mod(round_constant(1, 0))
}

/// Returns lane 1 immediately before the round-1 S-box of the first leaf permutation.
/// SPRINT-24: polynomially constrained as `round0_mds_s1 + rc(1,1)`.
pub fn leaf_round1_pre_sbox_s1(round0_mds_s1: GoldilocksElement) -> GoldilocksElement {
    round0_mds_s1.add_mod(round_constant(1, 1))
}

/// Returns lane 2 immediately before the round-1 S-box of the first leaf permutation.
/// SPRINT-24: polynomially constrained as `round0_mds_s2 + rc(1,2)`.
pub fn leaf_round1_pre_sbox_s2(round0_mds_s2: GoldilocksElement) -> GoldilocksElement {
    round0_mds_s2.add_mod(round_constant(1, 2))
}

pub fn merkle_parent_hash(left: GoldilocksElement, right: GoldilocksElement) -> GoldilocksElement {
    poseidon_compress(DOMAIN_NODE, &[left, right])
}

/// Number of inputs in the binary Merkle parent hash path: [left, right].
/// This is the length-encoding value placed in sponge state[1] before absorption.
pub const MERKLE_PARENT_INPUT_COUNT: u64 = 2;

/// Returns the pre-permutation parent-hash lane that absorbs the ordered left child:
/// state[1] = MERKLE_PARENT_INPUT_COUNT + left.
pub fn merkle_parent_absorb_left(left: GoldilocksElement) -> GoldilocksElement {
    GoldilocksElement::new(MERKLE_PARENT_INPUT_COUNT).add_mod(left)
}

/// Returns the pre-permutation parent-hash lane that absorbs the ordered right child:
/// state[2] = right.
pub fn merkle_parent_absorb_right(right: GoldilocksElement) -> GoldilocksElement {
    right
}

/// Returns parent-hash lane 1 immediately before the round-0 S-box.
/// SPRINT-25: this is the first parent permutation-related state after the
/// already-covered child-pair absorption. It is only constant-add lane
/// formation; the parent S-box, MDS, and later rounds remain native-only.
pub fn merkle_parent_round0_pre_sbox_s1(absorb_left: GoldilocksElement) -> GoldilocksElement {
    absorb_left.add_mod(round_constant(0, 1))
}

/// Returns parent-hash lane 2 immediately before the round-0 S-box.
/// SPRINT-25: polynomially constrained as `merkle_parent_absorb_right + rc(0,2)`.
pub fn merkle_parent_round0_pre_sbox_s2(absorb_right: GoldilocksElement) -> GoldilocksElement {
    absorb_right.add_mod(round_constant(0, 2))
}

/// Returns parent-hash lane 1 after the round-0 S-box.
/// SPRINT-26: this is the first parent S-box output exposed to AIR.
/// Formula: `merkle_parent_round0_pre_sbox_s1^7`.
pub fn merkle_parent_round0_sbox_s1(pre_sbox_s1: GoldilocksElement) -> GoldilocksElement {
    pre_sbox_s1.pow_u64(7)
}

/// Returns parent-hash lane 2 after the round-0 S-box.
/// SPRINT-26: lane 0 remains constant-derived and is not exposed in this sprint;
/// SPRINT-27 exposes the following parent MDS mix; later rounds remain native-only.
pub fn merkle_parent_round0_sbox_s2(pre_sbox_s2: GoldilocksElement) -> GoldilocksElement {
    pre_sbox_s2.pow_u64(7)
}

/// Returns the constant S-box output for parent lane 0 in round 0.
/// Lane 0 is the POSEIDON_NODE domain tag plus the round-0 lane-0 constant.
pub fn merkle_parent_round0_sbox_s0_const() -> GoldilocksElement {
    domain_tag_value(DOMAIN_NODE)
        .add_mod(round_constant(0, 0))
        .pow_u64(7)
}

/// Returns parent-hash post-MDS state[0] after round 0.
/// SPRINT-27: this completes the selected parent round-0 skeleton through the
/// linear MDS mix. Later parent rounds remain native-only.
pub fn merkle_parent_round0_mds_s0(
    sbox_s1: GoldilocksElement,
    sbox_s2: GoldilocksElement,
) -> GoldilocksElement {
    merkle_parent_round0_sbox_s0_const()
        .mul_u64(2)
        .add_mod(sbox_s1)
        .add_mod(sbox_s2)
}

/// Returns parent-hash post-MDS state[1] after round 0.
pub fn merkle_parent_round0_mds_s1(
    sbox_s1: GoldilocksElement,
    sbox_s2: GoldilocksElement,
) -> GoldilocksElement {
    merkle_parent_round0_sbox_s0_const()
        .add_mod(sbox_s1.mul_u64(2))
        .add_mod(sbox_s2)
}

/// Returns parent-hash post-MDS state[2] after round 0.
pub fn merkle_parent_round0_mds_s2(
    sbox_s1: GoldilocksElement,
    sbox_s2: GoldilocksElement,
) -> GoldilocksElement {
    merkle_parent_round0_sbox_s0_const()
        .add_mod(sbox_s1)
        .add_mod(sbox_s2.mul_u64(2))
}

/// Returns parent-hash lane 0 immediately before the round-1 S-box.
/// SPRINT-28: this extends the parent path one substep past round-0 MDS.
/// Parent round-1 S-box outputs and later rounds remain native-only.
pub fn merkle_parent_round1_pre_sbox_s0(round0_mds_s0: GoldilocksElement) -> GoldilocksElement {
    round0_mds_s0.add_mod(round_constant(1, 0))
}

/// Returns parent-hash lane 1 immediately before the round-1 S-box.
pub fn merkle_parent_round1_pre_sbox_s1(round0_mds_s1: GoldilocksElement) -> GoldilocksElement {
    round0_mds_s1.add_mod(round_constant(1, 1))
}

/// Returns parent-hash lane 2 immediately before the round-1 S-box.
pub fn merkle_parent_round1_pre_sbox_s2(round0_mds_s2: GoldilocksElement) -> GoldilocksElement {
    round0_mds_s2.add_mod(round_constant(1, 2))
}

pub fn nullifier_private_commitment(
    membership_secret: &[GoldilocksElement],
    nullifier_secret_material: &[GoldilocksElement],
) -> GoldilocksElement {
    let mut inputs = Vec::with_capacity(membership_secret.len() + nullifier_secret_material.len());
    inputs.extend_from_slice(membership_secret);
    inputs.extend_from_slice(nullifier_secret_material);
    poseidon_compress(DOMAIN_NULLIFIER_PRIVATE, &inputs)
}

pub fn freshness_private_commitment(
    freshness_binding_material: &[GoldilocksElement],
) -> GoldilocksElement {
    poseidon_compress(DOMAIN_FRESHNESS_PRIVATE, freshness_binding_material)
}

/// Number of inputs in the nullifier binding path: [commitment, epoch_id, action_tag].
/// Embedded as the length-encoding value in sponge state[1] before the first permutation.
pub const NULLIFIER_BIND_INPUT_COUNT: u64 = 3;

/// Returns sponge state[1] after the first-chunk absorption step of the nullifier binding
/// path, before any permutation is applied. This is the linear (polynomial) substep:
/// state[1] = NULLIFIER_BIND_INPUT_COUNT + commitment.
/// AIR-visible pre-permutation absorption state for SPRINT-13 polynomial constraint.
pub fn nullifier_bind_absorb_s1(commitment: GoldilocksElement) -> GoldilocksElement {
    GoldilocksElement::new(NULLIFIER_BIND_INPUT_COUNT).add_mod(commitment)
}

/// Returns all three sponge state lanes after absorbing the first chunk [commitment, epoch_id]
/// of the nullifier binding path and applying the first permutation. Exposes the full
/// intermediate state vector for AIR-visible inline arithmetization (SPRINT-14).
pub fn nullifier_bind_intermediate_full(
    commitment: GoldilocksElement,
    epoch_id: GoldilocksElement,
) -> (GoldilocksElement, GoldilocksElement, GoldilocksElement) {
    let mut state = [
        domain_tag_value(DOMAIN_NULLIFIER_BIND),
        GoldilocksElement::new(NULLIFIER_BIND_INPUT_COUNT),
        GoldilocksElement::ZERO,
    ];
    state[1] = state[1].add_mod(commitment);
    state[2] = state[2].add_mod(epoch_id);
    poseidon_permute(&mut state);
    (state[0], state[1], state[2])
}

/// Returns state[0] (lane 0) after first-chunk absorption and permutation of the nullifier
/// binding path. Convenience wrapper over `nullifier_bind_intermediate_full`.
pub fn nullifier_bind_intermediate(
    commitment: GoldilocksElement,
    epoch_id: GoldilocksElement,
) -> GoldilocksElement {
    nullifier_bind_intermediate_full(commitment, epoch_id).0
}

/// Returns state[1] (lane 1) after first-chunk absorption and permutation of the nullifier
/// binding path. Second AIR-visible exposed lane (SPRINT-14).
pub fn nullifier_bind_mid_h1(
    commitment: GoldilocksElement,
    epoch_id: GoldilocksElement,
) -> GoldilocksElement {
    nullifier_bind_intermediate_full(commitment, epoch_id).1
}

/// Returns state[2] (lane 2) after first-chunk absorption and permutation of the nullifier
/// binding path. This completes AIR-visible exposure of the first-permutation output lanes.
pub fn nullifier_bind_mid_h2(
    commitment: GoldilocksElement,
    epoch_id: GoldilocksElement,
) -> GoldilocksElement {
    nullifier_bind_intermediate_full(commitment, epoch_id).2
}

/// Returns state[1] before the second permutation of the nullifier binding path:
/// mid[1] + action_tag. Second absorption state for AIR-visible polynomial constraint (SPRINT-14).
pub fn nullifier_bind_absorb_s2(
    mid_h1: GoldilocksElement,
    action_tag: GoldilocksElement,
) -> GoldilocksElement {
    mid_h1.add_mod(action_tag)
}

pub fn nullifier_hash_from_commitment(
    commitment: GoldilocksElement,
    epoch_id: GoldilocksElement,
    action_tag: GoldilocksElement,
) -> GoldilocksElement {
    poseidon_compress(DOMAIN_NULLIFIER_BIND, &[commitment, epoch_id, action_tag])
}

/// Number of inputs in the freshness binding path:
/// [merkle_root, epoch_id, action_tag, challenge_nonce, commitment].
pub const FRESHNESS_BIND_INPUT_COUNT: u64 = 5;

/// Returns sponge state[1] after absorbing the first freshness binding input
/// before any permutation: FRESHNESS_BIND_INPUT_COUNT + merkle_root.
pub fn freshness_bind_absorb_s1(merkle_root: GoldilocksElement) -> GoldilocksElement {
    GoldilocksElement::new(FRESHNESS_BIND_INPUT_COUNT).add_mod(merkle_root)
}

/// Returns all three sponge state lanes after absorbing the first freshness
/// chunk [merkle_root, epoch_id] and applying the first permutation.
pub fn freshness_bind_intermediate_full(
    merkle_root: GoldilocksElement,
    epoch_id: GoldilocksElement,
) -> (GoldilocksElement, GoldilocksElement, GoldilocksElement) {
    let mut state = [
        domain_tag_value(DOMAIN_FRESHNESS_BIND),
        GoldilocksElement::new(FRESHNESS_BIND_INPUT_COUNT),
        GoldilocksElement::ZERO,
    ];
    state[1] = state[1].add_mod(merkle_root);
    state[2] = state[2].add_mod(epoch_id);
    poseidon_permute(&mut state);
    (state[0], state[1], state[2])
}

/// Returns state[0] after the first freshness binding absorption and permutation.
pub fn freshness_bind_intermediate(
    merkle_root: GoldilocksElement,
    epoch_id: GoldilocksElement,
) -> GoldilocksElement {
    freshness_bind_intermediate_full(merkle_root, epoch_id).0
}

pub fn freshness_hash_from_commitment(
    merkle_root: GoldilocksElement,
    epoch_id: GoldilocksElement,
    action_tag: GoldilocksElement,
    challenge_nonce: GoldilocksElement,
    commitment: GoldilocksElement,
) -> GoldilocksElement {
    poseidon_compress(
        DOMAIN_FRESHNESS_BIND,
        &[
            merkle_root,
            epoch_id,
            action_tag,
            challenge_nonce,
            commitment,
        ],
    )
}

pub fn nullifier_hash(
    membership_secret: &[GoldilocksElement],
    nullifier_secret_material: &[GoldilocksElement],
    epoch_id: GoldilocksElement,
    action_tag: GoldilocksElement,
) -> GoldilocksElement {
    let commitment = nullifier_private_commitment(membership_secret, nullifier_secret_material);
    nullifier_hash_from_commitment(commitment, epoch_id, action_tag)
}

pub fn freshness_hash(
    merkle_root: GoldilocksElement,
    epoch_id: GoldilocksElement,
    action_tag: GoldilocksElement,
    challenge_nonce: GoldilocksElement,
    freshness_binding_material: &[GoldilocksElement],
) -> GoldilocksElement {
    let commitment = freshness_private_commitment(freshness_binding_material);
    freshness_hash_from_commitment(
        merkle_root,
        epoch_id,
        action_tag,
        challenge_nonce,
        commitment,
    )
}

pub fn public_context_hash(
    merkle_root: GoldilocksElement,
    epoch_id: GoldilocksElement,
    action_tag: GoldilocksElement,
    challenge_nonce: GoldilocksElement,
    statement_version: GoldilocksElement,
) -> GoldilocksElement {
    poseidon_compress(
        DOMAIN_PUBLIC_CONTEXT,
        &[
            merkle_root,
            epoch_id,
            action_tag,
            challenge_nonce,
            statement_version,
        ],
    )
}

pub fn nullifier_relation_guard(
    nullifier: GoldilocksElement,
    epoch_id: GoldilocksElement,
    action_tag: GoldilocksElement,
) -> GoldilocksElement {
    relation_guard_with_domain(DOMAIN_NULLIFIER, &[nullifier, epoch_id, action_tag])
}

pub fn freshness_relation_guard(
    freshness_binding: GoldilocksElement,
    merkle_root: GoldilocksElement,
    epoch_id: GoldilocksElement,
    action_tag: GoldilocksElement,
    challenge_nonce: GoldilocksElement,
) -> GoldilocksElement {
    relation_guard_with_domain(
        DOMAIN_FRESHNESS,
        &[
            freshness_binding,
            merkle_root,
            epoch_id,
            action_tag,
            challenge_nonce,
        ],
    )
}

pub fn relation_guard_with_domain(domain: &str, inputs: &[GoldilocksElement]) -> GoldilocksElement {
    poseidon_compress(domain, inputs)
}

fn poseidon_permute(state: &mut [GoldilocksElement; WIDTH]) {
    for round in 0..FULL_ROUNDS {
        for (idx, value) in state.iter_mut().enumerate() {
            *value = value.add_mod(round_constant(round, idx)).pow_u64(7);
        }
        *state = mds_mix(*state);
    }
}

fn mds_mix(state: [GoldilocksElement; WIDTH]) -> [GoldilocksElement; WIDTH] {
    let mut next = [GoldilocksElement::ZERO; WIDTH];
    for row in 0..WIDTH {
        for col in 0..WIDTH {
            next[row] = next[row].add_mod(state[col].mul_u64(MDS[row][col]));
        }
    }
    next
}

pub fn round_constant(round: usize, lane: usize) -> GoldilocksElement {
    let value = 0x9e37_79b9_7f4a_7c15u64
        ^ ((round as u64 + 1).wrapping_mul(0xbf58_476d_1ce4_e5b9))
        ^ ((lane as u64 + 17).wrapping_mul(0x94d0_49bb_1331_11eb));
    GoldilocksElement::new(value)
}

pub fn domain_tag_value(domain: &str) -> GoldilocksElement {
    let value = domain.bytes().fold(0x243f_6a88_85a3_08d3u64, |acc, byte| {
        acc.rotate_left(7).wrapping_mul(0x1000_0000_01b3) ^ byte as u64
    });
    GoldilocksElement::new(value)
}
