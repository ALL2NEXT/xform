//! Pure in-memory configuration conversion primitives.
//!
//! This crate deliberately has no runtime, file-system, or network dependencies.

pub mod api;
pub mod diagnostics;
pub mod engine;
pub mod error;
pub mod formats;
pub mod model;

pub use api::{
    ApiRequest, ApiResponse, CapabilityEvidence, CapabilityResult, ConversionMode,
    ConversionStatistics, ConversionStatus, ConvertOptions, ConvertResult, DetectionResult,
    EncodedOutput, FragmentInput, NodesSummary, ParseBatchResult, ParseOptions, ParseResult,
    RoundtripResult, SemanticComparison, SemanticComparisonResult, analyze, compare_semantics,
    convert, convert_batch, detect, generate, get_capabilities, get_supported_formats,
    get_supported_protocols, invoke, parse_fragment, parse_fragments, roundtrip, validate,
};
pub use diagnostics::{
    Diagnostic, DiagnosticCode, DiagnosticStage, FieldReport, FieldStatus, Severity,
};
pub use engine::merge::{ConfigLayer, MergePolicy, MergeResult, MergeStrategy, merge};
pub use error::XformError;
pub use model::*;
