use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::poseidon_baseline::freshness_hash;

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

#[test]
fn test_freshness_relation_depends_on_root_epoch_action_challenge() {
    let material = [fe(99)];
    let base = freshness_hash(fe(1), fe(2), fe(3), fe(4), &material);

    assert_ne!(base, freshness_hash(fe(9), fe(2), fe(3), fe(4), &material));
    assert_ne!(base, freshness_hash(fe(1), fe(9), fe(3), fe(4), &material));
    assert_ne!(base, freshness_hash(fe(1), fe(2), fe(9), fe(4), &material));
    assert_ne!(base, freshness_hash(fe(1), fe(2), fe(3), fe(9), &material));
}
