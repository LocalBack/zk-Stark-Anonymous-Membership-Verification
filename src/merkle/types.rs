use crate::field::GoldilocksElement;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathDirection {
    Left,
    Right,
}

impl PathDirection {
    pub fn bit(self) -> GoldilocksElement {
        match self {
            Self::Left => GoldilocksElement::ZERO,
            Self::Right => GoldilocksElement::ONE,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MerklePathElement {
    pub sibling: GoldilocksElement,
}
