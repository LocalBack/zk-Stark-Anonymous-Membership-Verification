pub mod builder;
pub mod types;

pub use builder::TraceBuilder;
pub use types::{PublicInputs, Stage, TraceBuildError, TraceRow, TraceTable, WitnessInputs};

pub fn status() -> &'static str {
    "trace:builder-scaffold"
}
