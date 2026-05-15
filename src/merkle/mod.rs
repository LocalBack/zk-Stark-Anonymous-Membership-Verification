pub mod types;

use crate::field::GoldilocksElement;
use crate::hash::poseidon_baseline::merkle_parent_hash;
pub use types::{MerklePathElement, PathDirection};

pub fn status() -> &'static str {
    "merkle:fixed-depth-scaffold"
}

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum MerkleRelationError {
    #[error("mismatched Merkle path components: siblings {siblings}, directions {directions}")]
    MismatchedPathComponents { siblings: usize, directions: usize },
}

pub fn compute_merkle_root(
    leaf: GoldilocksElement,
    siblings: &[GoldilocksElement],
    directions: &[PathDirection],
) -> Result<GoldilocksElement, MerkleRelationError> {
    if siblings.len() != directions.len() {
        return Err(MerkleRelationError::MismatchedPathComponents {
            siblings: siblings.len(),
            directions: directions.len(),
        });
    }

    let mut state = leaf;
    for (sibling, direction) in siblings.iter().zip(directions.iter()) {
        let (left, right) = match direction {
            PathDirection::Left => (state, *sibling),
            PathDirection::Right => (*sibling, state),
        };
        state = merkle_parent_hash(left, right);
    }

    Ok(state)
}
