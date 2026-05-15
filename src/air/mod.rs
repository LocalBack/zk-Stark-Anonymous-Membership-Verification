pub mod compact_membership_air;
pub mod types;

pub use compact_membership_air::{
    CompactMembershipAir, COMPACT_AIR_NUM_ASSERTIONS, COMPACT_AIR_NUM_TRANSITION_CONSTRAINTS,
};
pub use types::{AirAlignedTrace, AirPublicInputs, AirValidationError, TraceColumn};

pub fn status() -> &'static str {
    "air:compact-membership-skeleton"
}
