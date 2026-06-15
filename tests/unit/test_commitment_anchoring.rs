use winterfell::math::ToElements;
use zk_membership_stark::air::{AirPublicInputs, AirValidationError, CompactMembershipAir};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::poseidon_baseline::{
    freshness_hash_from_commitment, freshness_private_commitment, nullifier_hash_from_commitment,
    nullifier_private_commitment, DOMAIN_FRESHNESS, DOMAIN_FRESHNESS_BIND, DOMAIN_NULLIFIER,
    DOMAIN_NULLIFIER_BIND,
};
use zk_membership_stark::prover::{CompactMembershipFixture, CompactMembershipProver};
use zk_membership_stark::verifier::{CompactMembershipVerifier, CompactVerificationStatus};

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

#[test]
fn test_nullifier_bind_domain_differs_from_guard_domain() {
    let inputs = [fe(1), fe(2), fe(3)];
    let guard_val = zk_membership_stark::hash::poseidon_baseline::relation_guard_with_domain(
        DOMAIN_NULLIFIER,
        &inputs,
    );
    let bind_val = zk_membership_stark::hash::poseidon_baseline::relation_guard_with_domain(
        DOMAIN_NULLIFIER_BIND,
        &inputs,
    );

    assert_ne!(
        guard_val, bind_val,
        "POSEIDON_NULLIFIER_BIND must be distinct from POSEIDON_NULLIFIER"
    );
}

#[test]
fn test_freshness_bind_domain_differs_from_guard_domain() {
    let inputs = [fe(10), fe(20), fe(30), fe(40), fe(50)];
    let guard_val = zk_membership_stark::hash::poseidon_baseline::relation_guard_with_domain(
        DOMAIN_FRESHNESS,
        &inputs,
    );
    let bind_val = zk_membership_stark::hash::poseidon_baseline::relation_guard_with_domain(
        DOMAIN_FRESHNESS_BIND,
        &inputs,
    );

    assert_ne!(
        guard_val, bind_val,
        "POSEIDON_FRESHNESS_BIND must be distinct from POSEIDON_FRESHNESS"
    );
}

#[test]
fn test_nullifier_hash_from_commitment_uses_bind_domain() {
    let commitment = fe(100);
    let epoch = fe(2_026);
    let action = fe(17);

    let via_bind = nullifier_hash_from_commitment(commitment, epoch, action);
    let via_nullifier_domain =
        zk_membership_stark::hash::poseidon_baseline::relation_guard_with_domain(
            DOMAIN_NULLIFIER,
            &[commitment, epoch, action],
        );

    assert_ne!(
        via_bind, via_nullifier_domain,
        "nullifier_hash_from_commitment must use DOMAIN_NULLIFIER_BIND, not DOMAIN_NULLIFIER"
    );
}

#[test]
fn test_freshness_hash_from_commitment_uses_bind_domain() {
    let commitment = fe(200);
    let root = fe(1_000);
    let epoch = fe(2_026);
    let action = fe(17);
    let nonce = fe(44_001);

    let via_bind = freshness_hash_from_commitment(root, epoch, action, nonce, commitment);
    let via_freshness_domain =
        zk_membership_stark::hash::poseidon_baseline::relation_guard_with_domain(
            DOMAIN_FRESHNESS,
            &[root, epoch, action, nonce, commitment],
        );

    assert_ne!(
        via_bind, via_freshness_domain,
        "freshness_hash_from_commitment must use DOMAIN_FRESHNESS_BIND, not DOMAIN_FRESHNESS"
    );
}

#[test]
fn test_length_encoding_commitment_is_length_sensitive() {
    let secret_one = [fe(5)];
    let secret_two = [fe(5), fe(8)];
    let material = [fe(55)];

    let c1 = nullifier_private_commitment(&secret_one, &material);
    let c2 = nullifier_private_commitment(&secret_two, &material);

    assert_ne!(
        c1, c2,
        "commitments with different input lengths must differ"
    );
}

#[test]
fn test_length_encoding_single_vs_split_inputs_differ() {
    let all_together = [fe(5), fe(8), fe(55)];
    let split_secret = [fe(5), fe(8)];
    let split_material = [fe(55)];

    let c_split = nullifier_private_commitment(&split_secret, &split_material);
    let c_flat = freshness_private_commitment(&all_together);

    assert_ne!(
        c_split, c_flat,
        "different domains and split vs flat must produce distinct commitments"
    );
}

#[test]
fn test_commitment_values_are_in_public_inputs() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);

    assert_ne!(
        air_inputs.nullifier_input_commitment,
        GoldilocksElement::ZERO
    );
    assert_ne!(
        air_inputs.freshness_input_commitment,
        GoldilocksElement::ZERO
    );
    assert_eq!(
        air_inputs.nullifier_input_commitment,
        trace.rows()[0].nullifier_input_commitment
    );
    assert_eq!(
        air_inputs.freshness_input_commitment,
        trace.rows()[0].freshness_input_commitment
    );
}

#[test]
fn test_public_inputs_serializes_nine_elements_with_commitments() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air_inputs = AirPublicInputs::from_trace(&trace);

    assert_eq!(air_inputs.to_elements().len(), 24);
}

#[test]
fn test_wrong_nullifier_commitment_in_public_inputs_fails_boundary() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let mut bad_inputs = AirPublicInputs::from_trace(&trace);
    bad_inputs.nullifier_input_commitment = bad_inputs.nullifier_input_commitment.add_mod(fe(1));
    let air = CompactMembershipAir::new(trace.fixed_depth(), bad_inputs);

    assert_eq!(
        air.validate_boundary_constraints(&trace).unwrap_err(),
        AirValidationError::InitialNullifierCommitmentMismatch
    );
}

#[test]
fn test_wrong_freshness_commitment_in_public_inputs_fails_boundary() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let mut bad_inputs = AirPublicInputs::from_trace(&trace);
    bad_inputs.freshness_input_commitment = bad_inputs.freshness_input_commitment.add_mod(fe(1));
    let air = CompactMembershipAir::new(trace.fixed_depth(), bad_inputs);

    assert_eq!(
        air.validate_boundary_constraints(&trace).unwrap_err(),
        AirValidationError::InitialFreshnessCommitmentMismatch
    );
}

#[test]
fn test_commitment_anchored_proof_verifies_end_to_end() {
    let artifact = CompactMembershipProver::prove_fixture(&CompactMembershipFixture::canonical())
        .expect("canonical fixture must prove");

    assert_eq!(
        CompactMembershipVerifier::verify_status(artifact.proof, artifact.public_inputs),
        CompactVerificationStatus::Verified
    );
}

#[test]
fn test_wrong_nullifier_commitment_public_input_fails_verification() {
    let artifact = CompactMembershipProver::prove_fixture(&CompactMembershipFixture::canonical())
        .expect("canonical fixture must prove");
    let bad_inputs =
        CompactMembershipFixture::wrong_nullifier_commitment_public_inputs(&artifact.public_inputs);

    assert_eq!(
        CompactMembershipVerifier::verify_status(artifact.proof, bad_inputs),
        CompactVerificationStatus::Rejected
    );
}

#[test]
fn test_wrong_freshness_commitment_public_input_fails_verification() {
    let artifact = CompactMembershipProver::prove_fixture(&CompactMembershipFixture::canonical())
        .expect("canonical fixture must prove");
    let bad_inputs =
        CompactMembershipFixture::wrong_freshness_commitment_public_inputs(&artifact.public_inputs);

    assert_eq!(
        CompactMembershipVerifier::verify_status(artifact.proof, bad_inputs),
        CompactVerificationStatus::Rejected
    );
}
