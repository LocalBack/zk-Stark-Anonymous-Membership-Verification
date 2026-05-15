use crate::field::GoldilocksElement;

pub const SCAFFOLD_HASH_IS_FINAL: bool = false;
pub const SCAFFOLD_NOTICE: &str =
    "non-final scaffold hash; deterministic only and not cryptographic";

pub const DOMAIN_LEAF: &str = "POSEIDON_LEAF";
pub const DOMAIN_NODE: &str = "POSEIDON_NODE";
pub const DOMAIN_NULLIFIER: &str = "POSEIDON_NULLIFIER";
pub const DOMAIN_FRESHNESS: &str = "POSEIDON_FRESHNESS";

/// Deterministic placeholder for Poseidon-like compression.
///
/// This function preserves domain-separated data flow for trace scaffolding, but
/// it is not a cryptographic permutation and must be replaced before proving.
pub fn scaffold_poseidon_compress(domain: &str, inputs: &[GoldilocksElement]) -> GoldilocksElement {
    let mut acc = GoldilocksElement::new(domain_tag_value(domain));
    for (idx, value) in inputs.iter().enumerate() {
        acc = acc
            .mul_u64(1_315_423_911)
            .add_mod(*value)
            .add_mod(GoldilocksElement::new((idx as u64) + 17));
    }
    acc
}

fn domain_tag_value(domain: &str) -> u64 {
    domain.bytes().fold(0x9e37_79b9_7f4a_7c15, |acc, byte| {
        acc.rotate_left(5) ^ byte as u64
    })
}
