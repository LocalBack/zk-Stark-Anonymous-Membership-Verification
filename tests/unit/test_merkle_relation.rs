use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::poseidon_baseline::merkle_parent_hash;
use zk_membership_stark::merkle::{compute_merkle_root, PathDirection};

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

#[test]
fn test_merkle_parent_relation_depends_on_direction_and_child_order() {
    let left = fe(10);
    let right = fe(20);

    assert_ne!(
        merkle_parent_hash(left, right),
        merkle_parent_hash(right, left)
    );
}

#[test]
fn test_same_merkle_inputs_produce_same_root() {
    let leaf = fe(3);
    let siblings = vec![fe(11), fe(12), fe(13), fe(14)];
    let directions = vec![
        PathDirection::Left,
        PathDirection::Right,
        PathDirection::Left,
        PathDirection::Right,
    ];

    let first = compute_merkle_root(leaf, &siblings, &directions).unwrap();
    let second = compute_merkle_root(leaf, &siblings, &directions).unwrap();

    assert_eq!(first, second);
}
