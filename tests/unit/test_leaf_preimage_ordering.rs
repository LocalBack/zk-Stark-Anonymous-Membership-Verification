use crate::trace::types::WitnessInputs;
use crate::trace::TraceBuildError;
use crate::prover::compact_membership_prover::{CompactMembershipFixture, CompactMembershipProver};

#[test]
fn test_reordered_leaf_preimage_is_rejected() {
    let mut fixture = CompactMembershipFixture::canonical();
    let mut preimage = fixture.witness.leaf_preimage.clone();
    preimage.swap(0, 1);
    fixture.witness.leaf_preimage = preimage;
    
    // Building trace should fail natively due to leaf state mismatch or hash mismatch
    let result = fixture.build_trace();
    assert!(result.is_err());
}

#[test]
fn test_malformed_leaf_input_staging_is_rejected() {
    // We will test if AIR catches a mismatch between C1, C2 and AbsorbS1
    let fixture = CompactMembershipFixture::canonical();
    let mut trace = fixture.build_trace().unwrap();
    
    // Modify trace directly to tamper with C1 but leave AbsorbS1 unchanged
    trace.rows_mut()[0].leaf_preimage_c1 = crate::field::GoldilocksElement::ZERO;
    
    let result = CompactMembershipProver::prove_trace(trace);
    assert!(result.is_err());
}

#[test]
fn test_downstream_merkle_root_match_alone_is_not_sufficient_if_leaf_internal_state_is_wrong() {
    let fixture = CompactMembershipFixture::canonical();
    let mut trace = fixture.build_trace().unwrap();
    
    // Modify trace: forged leaf internal state
    trace.rows_mut()[0].leaf_bind_absorb_s1 = crate::field::GoldilocksElement::ZERO;
    
    let result = CompactMembershipProver::prove_trace(trace);
    assert!(result.is_err());
}

#[test]
fn test_forged_leaf_state_is_rejected() {
    let fixture = CompactMembershipFixture::canonical();
    let mut trace = fixture.build_trace().unwrap();
    
    // Forge leaf state
    trace.rows_mut()[0].leaf_state = crate::field::GoldilocksElement::ZERO;
    
    let result = CompactMembershipProver::prove_trace(trace);
    assert!(result.is_err());
}
