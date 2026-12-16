use crate::model::{Format, NodeId};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticStage {
    Detect,
    Decode,
    Merge,
    Plan,
    Encode,
    Audit,
    Roundtrip,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DiagnosticCode {
    FormatUnknown,
    FormatAmbiguous,
    ParseError,
    InvalidField,
    DecodeLimitExceeded,
    FieldConflict,
    MergeConflict,
    ProtocolUnsupported,
    TransportUnsupported,
    VersionUnsupported,
    BuildFeatureRequired,
    CoreCapabilityUnknown,
    ClientCapabilityUnknown,
    FieldUnrepresentable,
    SecuritySemanticLoss,
    ProfileLoss,
    GroupEmpty,
    ReferenceDangling,
    ReferenceAmbiguous,
    DependencyCycle,
    ResourceRequired,
    RoundtripMismatch,
    ExcludedByScope,
    ExtensionUnsupported,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub code: DiagnosticCode,
    pub severity: Severity,
    pub stage: DiagnosticStage,
    pub source_id: Option<String>,
    pub node_id: Option<NodeId>,
    pub field_path: Option<String>,
    pub message: String,
    pub target: Option<Format>,
    pub evidence: Option<String>,
}

impl Diagnostic {
    pub fn new(
        code: DiagnosticCode,
        severity: Severity,
        stage: DiagnosticStage,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            severity,
            stage,
            source_id: None,
            node_id: None,
            field_path: None,
            message: message.into(),
            target: None,
            evidence: None,
        }
    }

    pub fn at_source(mut self, source_id: impl Into<String>) -> Self {
        self.source_id = Some(source_id.into());
        self
    }

    pub fn at_node(mut self, node_id: NodeId) -> Self {
        self.node_id = Some(node_id);
        self
    }

    pub fn at_field(mut self, field_path: impl Into<String>) -> Self {
        self.field_path = Some(field_path.into());
        self
    }

    pub fn for_target(mut self, target: Format) -> Self {
        self.target = Some(target);
        self
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FieldStatus {
    Preserved,
    Normalized,
    DefaultEquivalent,
    ExtensionSupported,
    ExcludedByScope,
    GeneratedByHost,
    Lossy,
    Unsupported,
    Conflict,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FieldReport {
    pub path: String,
    pub status: FieldStatus,
    pub source_format: Option<Format>,
    pub target_format: Option<Format>,
    pub message: Option<String>,
}
