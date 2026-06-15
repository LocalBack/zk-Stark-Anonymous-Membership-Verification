use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::poseidon_baseline::nullifier_hash;

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

#[test]
fn test_nullifier_relation_depends_on_secret_epoch_action() {
    let secret = [fe(1), fe(2)];
    let material = [fe(3)];

    let base = nullifier_hash(&secret, &material, fe(10), fe(20));
    let changed_secret = nullifier_hash(&[fe(9), fe(2)], &material, fe(10), fe(20));

    assert_ne!(base, changed_secret);
}

#[test]
fn test_nullifier_changes_when_epoch_changes() {
    let secret = [fe(1), fe(2)];
    let material = [fe(3)];

    assert_ne!(
        nullifier_hash(&secret, &material, fe(10), fe(20)),
        nullifier_hash(&secret, &material, fe(11), fe(20))
    );
}

#[test]
fn test_nullifier_changes_when_action_tag_changes() {
    let secret = [fe(1), fe(2)];
    let material = [fe(3)];

    assert_ne!(
        nullifier_hash(&secret, &material, fe(10), fe(20)),
        nullifier_hash(&secret, &material, fe(10), fe(21))
    );
}
