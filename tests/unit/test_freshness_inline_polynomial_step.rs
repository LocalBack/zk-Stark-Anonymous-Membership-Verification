use std::fs;

use zk_membership_stark::air::{
    AirPublicInputs, AirValidationError, CompactMembershipAir,
    COMPACT_AIR_NUM_TRANSITION_CONSTRAINTS,
};
use zk_membership_stark::field::GoldilocksElement;
use zk_membership_stark::hash::poseidon_baseline::{
    freshness_bind_absorb_s1, FRESHNESS_BIND_INPUT_COUNT,
};
use zk_membership_stark::prover::CompactMembershipFixture;
use zk_membership_stark::trace::TraceTable;

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}

#[test]
fn test_freshness_path_now_has_a_genuinely_polynomially_checked_substep() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air = CompactMembershipAir::new(trace.fixed_depth(), AirPublicInputs::from_trace(&trace));

    for idx in 0..trace.rows().len() - 1 {
        let residuals = air.evaluate_transition_pair(&trace.rows()[idx], &trace.rows()[idx + 1]);
        assert_eq!(
            residuals[26],
            GoldilocksElement::ZERO,
            "freshness absorb residual must be zero at transition {idx}"
        );
    }
    assert!(COMPACT_AIR_NUM_TRANSITION_CONSTRAINTS >= 27);
}

#[test]
fn test_freshness_absorb_s1_equals_root_plus_input_count() {
    let root = fe(12_345);
    assert_eq!(
        freshness_bind_absorb_s1(root),
        root.add_mod(fe(FRESHNESS_BIND_INPUT_COUNT))
    );
}

#[test]
fn test_freshness_absorb_tamper_breaks_polynomial_constraint() {
    let trace = CompactMembershipFixture::canonical().build_trace().unwrap();
    let air = CompactMembershipAir::new(trace.fixed_depth(), AirPublicInputs::from_trace(&trace));
    let mut rows = trace.rows().to_vec();
    rows[1].freshness_bind_absorb_s1 = rows[1].freshness_bind_absorb_s1.add_mod(fe(1));
    let tampered = TraceTable::new(trace.fixed_depth(), trace.public_inputs().clone(), rows);

    let residuals = air.evaluate_transition_pair(&tampered.rows()[0], &tampered.rows()[1]);
    assert_ne!(residuals[26], GoldilocksElement::ZERO);
    assert_eq!(
        air.validate_transition_constraints(&tampered).unwrap_err(),
        AirValidationError::FreshnessBindAbsorbS1Mismatch { row: 1 }
    );
}

#[test]
fn test_freshness_path_deepening_does_not_claim_full_poseidon_completion() {
    let strategy = fs::read_to_string("docs/crypto/poseidon_strategy.toml")
        .unwrap()
        .to_ascii_lowercase();

    assert!(strategy.contains("freshness"));
    assert!(strategy.contains("native-only"));
    assert!(strategy.contains("full_poseidon_round_expansion = false"));
    assert!(!strategy.contains("benchmark_ready = true"));
}
