pub mod advisor;
pub mod compare;
pub mod display;
pub mod inspector;
pub mod model;

pub use inspector::inspect;
pub use model::{AnalysisReport, Finding, InspectedField, InspectedLayer, Severity};
