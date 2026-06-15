use std::collections::HashSet;

use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::poseidon_baseline::{
    poseidon_compress, DOMAIN_FRESHNESS, DOMAIN_LEAF, DOMAIN_NODE, DOMAIN_NULLIFIER,
    POSEIDON_BASELINE_IS_PLACEHOLDER_ONLY, POSEIDON_BASELINE_IS_PRODUCTION_GRADE,
};

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

#[test]
fn test_poseidon_domain_tags_are_explicit_and_distinct() {
    let tags = [DOMAIN_LEAF, DOMAIN_NODE, DOMAIN_NULLIFIER, DOMAIN_FRESHNESS];
    let unique: HashSet<&str> = tags.into_iter().collect();

    assert_eq!(unique.len(), 4);
    assert!(unique.contains("POSEIDON_LEAF"));
    assert!(unique.contains("POSEIDON_NODE"));
    assert!(unique.contains("POSEIDON_NULLIFIER"));
    assert!(unique.contains("POSEIDON_FRESHNESS"));
}

#[test]
fn test_leaf_hash_relation_is_deterministic() {
    let input = [fe(1), fe(2), fe(3)];

    assert_eq!(
        poseidon_compress(DOMAIN_LEAF, &input),
        poseidon_compress(DOMAIN_LEAF, &input)
    );
    assert_ne!(
        poseidon_compress(DOMAIN_LEAF, &input),
        poseidon_compress(DOMAIN_NODE, &input)
    );
}

#[test]
fn test_hash_relation_path_is_no_longer_placeholder_only() {
    assert!(!POSEIDON_BASELINE_IS_PLACEHOLDER_ONLY);
    assert!(!POSEIDON_BASELINE_IS_PRODUCTION_GRADE);
}
