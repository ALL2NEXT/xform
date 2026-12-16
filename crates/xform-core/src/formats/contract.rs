use crate::error::XformError;
use crate::model::{Format, PartialConfig, TargetSpec, UnifiedConfig};

#[derive(Clone, Debug)]
pub struct DecodeContext {
    pub source_id: Option<String>,
    pub max_input_bytes: usize,
    pub max_nodes: usize,
}

impl Default for DecodeContext {
    fn default() -> Self {
        Self {
            source_id: None,
            max_input_bytes: 2 * 1024 * 1024,
            max_nodes: 10_000,
        }
    }
}

#[derive(Clone, Debug)]
pub struct EncodeContext {
    pub target: TargetSpec,
    pub max_output_bytes: usize,
}

impl Default for EncodeContext {
    fn default() -> Self {
        Self {
            target: TargetSpec {
                format: Format::Uri,
                scope: Default::default(),
                version: None,
                client: None,
                build_features: Vec::new(),
            },
            max_output_bytes: 4 * 1024 * 1024,
        }
    }
}

pub trait FormatAdapter {
    fn format(&self) -> Format;
    fn detect(&self, input: &str) -> bool;
    fn decode(&self, input: &str, context: &DecodeContext) -> Result<PartialConfig, XformError>;
    fn encode(&self, config: &UnifiedConfig, context: &EncodeContext)
    -> Result<String, XformError>;
}
