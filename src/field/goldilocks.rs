use std::fmt;

pub const GOLDILOCKS_MODULUS: u64 = 18_446_744_069_414_584_321;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct GoldilocksElement(u64);

impl GoldilocksElement {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);

    pub fn new(value: u64) -> Self {
        Self(value % GOLDILOCKS_MODULUS)
    }

    pub fn as_u64(self) -> u64 {
        self.0
    }

    pub fn add_mod(self, rhs: Self) -> Self {
        let sum = self.0 as u128 + rhs.0 as u128;
        Self((sum % GOLDILOCKS_MODULUS as u128) as u64)
    }

    pub fn mul_u64(self, rhs: u64) -> Self {
        let product = self.0 as u128 * rhs as u128;
        Self((product % GOLDILOCKS_MODULUS as u128) as u64)
    }

    pub fn mul_mod(self, rhs: Self) -> Self {
        let product = self.0 as u128 * rhs.0 as u128;
        Self((product % GOLDILOCKS_MODULUS as u128) as u64)
    }

    pub fn pow_u64(self, mut exponent: u64) -> Self {
        let mut base = self;
        let mut acc = Self::ONE;
        while exponent > 0 {
            if exponent & 1 == 1 {
                acc = acc.mul_mod(base);
            }
            base = base.mul_mod(base);
            exponent >>= 1;
        }
        acc
    }
}

impl From<u64> for GoldilocksElement {
    fn from(value: u64) -> Self {
        Self::new(value)
    }
}

impl fmt::Display for GoldilocksElement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}
