use crate::air::{AirPublicInputs, AirValidationError, CompactMembershipAir};
use crate::field::GoldilocksElement;
use crate::hash::poseidon_baseline::leaf_hash;
use crate::merkle::{compute_merkle_root, MerklePathElement, PathDirection};
use crate::trace::{PublicInputs, TraceBuildError, TraceBuilder, TraceTable, WitnessInputs};
use winterfell::crypto::{hashers::Blake3_256, DefaultRandomCoin};
use winterfell::math::{fields::f64::BaseElement, FieldElement};
use winterfell::matrix::ColMatrix;
use winterfell::{
    AuxTraceRandElements, ConstraintCompositionCoefficients, DefaultConstraintEvaluator,
    DefaultTraceLde, ProofOptions, Prover, ProverError, StarkDomain, StarkProof, TraceInfo,
    TracePolyTable, TraceTable as WinterfellTraceTable,
};

pub const PROVING_PATH_NOTICE: &str =
    "first end-to-end proving path; not production soundness engineering; no performance claim";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactMembershipFixture {
    pub fixed_depth: usize,
    pub public_inputs: PublicInputs,
    pub witness: WitnessInputs,
}

impl CompactMembershipFixture {
    pub fn canonical() -> Self {
        let fixed_depth = 4;
        let witness = WitnessInputs {
            membership_secret: vec![fe(5), fe(8)],
            leaf_preimage: vec![fe(13), fe(21), fe(34)],
            merkle_authentication_path: (0..fixed_depth)
                .map(|idx| MerklePathElement {
                    sibling: fe(1_700 + idx as u64),
                })
                .collect(),
            path_direction_bits: vec![
                PathDirection::Left,
                PathDirection::Right,
                PathDirection::Left,
                PathDirection::Right,
            ],
            nullifier_secret_material: vec![fe(55)],
            freshness_binding_material: vec![fe(89)],
        };

        let leaf = leaf_hash(&witness.leaf_preimage);
        let siblings = witness
            .merkle_authentication_path
            .iter()
            .map(|element| element.sibling)
            .collect::<Vec<_>>();
        let merkle_root =
            compute_merkle_root(leaf, &siblings, &witness.path_direction_bits).unwrap();

        Self {
            fixed_depth,
            public_inputs: PublicInputs {
                merkle_root,
                epoch_id: fe(2_026),
                action_tag: fe(17),
                challenge_nonce: fe(44_001),
                statement_version: fe(1),
            },
            witness,
        }
    }

    pub fn fake_member_invalid() -> Self {
        let mut fixture = Self::canonical();
        fixture.public_inputs.merkle_root = fixture
            .public_inputs
            .merkle_root
            .add_mod(GoldilocksElement::ONE);
        fixture
    }

    pub fn build_trace(&self) -> Result<TraceTable, TraceBuildError> {
        TraceBuilder::new(self.fixed_depth).build(self.public_inputs.clone(), self.witness.clone())
    }

    pub fn air_public_inputs(&self, trace: &TraceTable) -> AirPublicInputs {
        AirPublicInputs::from_trace(trace)
    }

    pub fn wrong_root_public_inputs(inputs: &AirPublicInputs) -> AirPublicInputs {
        let mut wrong = inputs.clone();
        wrong.statement.merkle_root = wrong.statement.merkle_root.add_mod(GoldilocksElement::ONE);
        wrong
    }

    pub fn wrong_nullifier_public_inputs(inputs: &AirPublicInputs) -> AirPublicInputs {
        let mut wrong = inputs.clone();
        wrong.nullifier = wrong.nullifier.add_mod(GoldilocksElement::ONE);
        wrong
    }

    pub fn wrong_freshness_public_inputs(inputs: &AirPublicInputs) -> AirPublicInputs {
        let mut wrong = inputs.clone();
        wrong.freshness_binding = wrong.freshness_binding.add_mod(GoldilocksElement::ONE);
        wrong
    }

    pub fn wrong_nullifier_commitment_public_inputs(inputs: &AirPublicInputs) -> AirPublicInputs {
        let mut wrong = inputs.clone();
        wrong.nullifier_input_commitment = wrong
            .nullifier_input_commitment
            .add_mod(GoldilocksElement::ONE);
        wrong
    }

    pub fn wrong_freshness_commitment_public_inputs(inputs: &AirPublicInputs) -> AirPublicInputs {
        let mut wrong = inputs.clone();
        wrong.freshness_input_commitment = wrong
            .freshness_input_commitment
            .add_mod(GoldilocksElement::ONE);
        wrong
    }

    pub fn wrong_nullifier_bind_mid_state_public_inputs(
        inputs: &AirPublicInputs,
    ) -> AirPublicInputs {
        let mut wrong = inputs.clone();
        wrong.nullifier_bind_mid_state = wrong
            .nullifier_bind_mid_state
            .add_mod(GoldilocksElement::ONE);
        wrong
    }

    pub fn wrong_nullifier_bind_absorb_s1_public_inputs(
        inputs: &AirPublicInputs,
    ) -> AirPublicInputs {
        let mut wrong = inputs.clone();
        wrong.nullifier_bind_absorb_s1 = wrong
            .nullifier_bind_absorb_s1
            .add_mod(GoldilocksElement::ONE);
        wrong
    }

    pub fn wrong_nullifier_bind_mid_h1_public_inputs(inputs: &AirPublicInputs) -> AirPublicInputs {
        let mut wrong = inputs.clone();
        wrong.nullifier_bind_mid_h1 = wrong.nullifier_bind_mid_h1.add_mod(GoldilocksElement::ONE);
        wrong
    }

    pub fn wrong_nullifier_bind_mid_h2_public_inputs(inputs: &AirPublicInputs) -> AirPublicInputs {
        let mut wrong = inputs.clone();
        wrong.nullifier_bind_mid_h2 = wrong.nullifier_bind_mid_h2.add_mod(GoldilocksElement::ONE);
        wrong
    }

    pub fn wrong_nullifier_bind_absorb_s2_public_inputs(
        inputs: &AirPublicInputs,
    ) -> AirPublicInputs {
        let mut wrong = inputs.clone();
        wrong.nullifier_bind_absorb_s2 = wrong
            .nullifier_bind_absorb_s2
            .add_mod(GoldilocksElement::ONE);
        wrong
    }

    pub fn wrong_leaf_perm_mds_s0_public_inputs(inputs: &AirPublicInputs) -> AirPublicInputs {
        let mut wrong = inputs.clone();
        wrong.leaf_perm_mds_s0 = wrong.leaf_perm_mds_s0.add_mod(GoldilocksElement::ONE);
        wrong
    }

    pub fn wrong_leaf_perm_mds_s1_public_inputs(inputs: &AirPublicInputs) -> AirPublicInputs {
        let mut wrong = inputs.clone();
        wrong.leaf_perm_mds_s1 = wrong.leaf_perm_mds_s1.add_mod(GoldilocksElement::ONE);
        wrong
    }

    pub fn wrong_leaf_perm_mds_s2_public_inputs(inputs: &AirPublicInputs) -> AirPublicInputs {
        let mut wrong = inputs.clone();
        wrong.leaf_perm_mds_s2 = wrong.leaf_perm_mds_s2.add_mod(GoldilocksElement::ONE);
        wrong
    }
}

#[derive(Debug)]
pub struct CompactMembershipProofArtifact {
    pub proof: StarkProof,
    pub public_inputs: AirPublicInputs,
    pub trace_root: GoldilocksElement,
    pub nullifier: GoldilocksElement,
    pub freshness_binding: GoldilocksElement,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CompactProverError {
    #[error("trace construction failed: {0}")]
    TraceConstruction(#[from] TraceBuildError),
    #[error("AIR validation failed: {0}")]
    AirValidation(#[from] AirValidationError),
    #[error("Winterfell proving failed: {0}")]
    Proving(ProverError),
}

impl From<ProverError> for CompactProverError {
    fn from(error: ProverError) -> Self {
        Self::Proving(error)
    }
}

#[derive(Clone, Debug)]
pub struct CompactMembershipProver {
    options: ProofOptions,
    public_inputs: AirPublicInputs,
}

impl CompactMembershipProver {
    pub fn new(public_inputs: AirPublicInputs) -> Self {
        Self {
            options: CompactMembershipAir::default_proof_options(),
            public_inputs,
        }
    }

    pub fn prove_fixture(
        fixture: &CompactMembershipFixture,
    ) -> Result<CompactMembershipProofArtifact, CompactProverError> {
        let trace = fixture.build_trace()?;
        Self::prove_trace(trace)
    }

    pub fn prove_trace(
        trace: TraceTable,
    ) -> Result<CompactMembershipProofArtifact, CompactProverError> {
        let public_inputs = AirPublicInputs::from_trace(&trace);
        let air = CompactMembershipAir::new(trace.fixed_depth(), public_inputs.clone());
        air.validate(&trace)?;

        let trace_root = trace.public_inputs().merkle_root;
        let nullifier = trace.nullifier_output();
        let freshness_binding = trace.freshness_output();
        let winterfell_trace = CompactMembershipAir::to_winterfell_trace(&trace)?;
        let prover = Self::new(public_inputs.clone());
        let proof = prover.prove(winterfell_trace)?;

        Ok(CompactMembershipProofArtifact {
            proof,
            public_inputs,
            trace_root,
            nullifier,
            freshness_binding,
        })
    }
}

impl Prover for CompactMembershipProver {
    type BaseField = BaseElement;
    type Air = CompactMembershipAir;
    type Trace = WinterfellTraceTable<BaseElement>;
    type HashFn = Blake3_256<BaseElement>;
    type RandomCoin = DefaultRandomCoin<Self::HashFn>;
    type TraceLde<E: FieldElement<BaseField = Self::BaseField>> = DefaultTraceLde<E, Self::HashFn>;
    type ConstraintEvaluator<'a, E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintEvaluator<'a, Self::Air, E>;

    fn get_pub_inputs(&self, _trace: &Self::Trace) -> AirPublicInputs {
        self.public_inputs.clone()
    }

    fn options(&self) -> &ProofOptions {
        &self.options
    }

    fn new_trace_lde<E>(
        &self,
        trace_info: &TraceInfo,
        main_trace: &ColMatrix<Self::BaseField>,
        domain: &StarkDomain<Self::BaseField>,
    ) -> (Self::TraceLde<E>, TracePolyTable<E>)
    where
        E: FieldElement<BaseField = Self::BaseField>,
    {
        DefaultTraceLde::new(trace_info, main_trace, domain)
    }

    fn new_evaluator<'a, E>(
        &self,
        air: &'a Self::Air,
        aux_rand_elements: AuxTraceRandElements<E>,
        composition_coefficients: ConstraintCompositionCoefficients<E>,
    ) -> Self::ConstraintEvaluator<'a, E>
    where
        E: FieldElement<BaseField = Self::BaseField>,
    {
        DefaultConstraintEvaluator::new(air, aux_rand_elements, composition_coefficients)
    }
}

fn fe(value: u64) -> GoldilocksElement {
    GoldilocksElement::new(value)
}
