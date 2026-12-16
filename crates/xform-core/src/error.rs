use crate::diagnostics::DiagnosticCode;
use thiserror::Error;

/// Errors at the API boundary. Messages must not include input text or credentials.
#[derive(Debug, Error)]
pub enum XformError {
    #[error("input exceeds the configured byte limit")]
    InputLimitExceeded,
    #[error("unsupported or ambiguous input format")]
    FormatUnknown,
    #[error("input cannot be parsed safely")]
    Parse,
    #[error("configuration layers conflict")]
    MergeConflict,
    #[error("target or conversion scope is not supported")]
    UnsupportedTarget,
    #[error("output could not be serialized")]
    Serialize,
    #[error("request is invalid")]
    InvalidRequest,
}

impl XformError {
    pub fn code(&self) -> DiagnosticCode {
        match self {
            Self::InputLimitExceeded => DiagnosticCode::DecodeLimitExceeded,
            Self::FormatUnknown => DiagnosticCode::FormatUnknown,
            Self::Parse => DiagnosticCode::ParseError,
            Self::MergeConflict => DiagnosticCode::MergeConflict,
            Self::UnsupportedTarget => DiagnosticCode::ProtocolUnsupported,
            Self::Serialize => DiagnosticCode::ParseError,
            Self::InvalidRequest => DiagnosticCode::InvalidField,
        }
    }
}
