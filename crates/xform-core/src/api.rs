use crate::diagnostics::{
    Diagnostic, DiagnosticCode, DiagnosticStage, FieldReport, FieldStatus, Severity,
};
use crate::engine::merge::{ConfigLayer, MergePolicy, merge};
use crate::error::XformError;
use crate::formats::contract::{DecodeContext, EncodeContext};
use crate::model::{ConversionScope, Format, PartialConfig, Section, TargetSpec, UnifiedConfig};
use crate::{Node, formats};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_INPUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_BATCH_BYTES: usize = 8 * 1024 * 1024;
const MAX_BATCH_FRAGMENTS: usize = 256;
const MAX_TOTAL_NODES: usize = 10_000;
const MAX_DIAGNOSTICS: usize = 256;
const MAX_FIELD_REPORTS: usize = 100_000;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ParseOptions {
    pub format_hint: Option<Format>,
    pub source_id: Option<String>,
    pub max_input_bytes: Option<usize>,
    pub max_nodes: Option<usize>,
    pub max_diagnostics: Option<usize>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConversionMode {
    Strict,
    #[default]
    BestEffort,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ConvertOptions {
    pub mode: ConversionMode,
    pub parse: ParseOptions,
    pub max_output_bytes: Option<usize>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DetectionResult {
    pub format: Option<Format>,
    pub ambiguous: bool,
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ParseResult {
    pub partial: PartialConfig,
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FragmentInput {
    pub input: String,
    pub options: ParseOptions,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ParseBatchResult {
    pub fragments: Vec<ParseResult>,
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConversionStatus {
    Complete,
    Partial,
    Failed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EncodedOutput {
    pub format: Format,
    pub text: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NodesSummary {
    pub input: usize,
    pub parsed: usize,
    pub generated: usize,
    pub skipped: usize,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ConversionStatistics {
    pub input_bytes: usize,
    pub output_bytes: usize,
    pub diagnostics: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConvertResult {
    pub status: ConversionStatus,
    pub output: Option<EncodedOutput>,
    pub config: UnifiedConfig,
    pub diagnostics: Vec<Diagnostic>,
    pub fields: Vec<FieldReport>,
    pub nodes_summary: NodesSummary,
    pub statistics: ConversionStatistics,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticComparison {
    Equivalent,
    NormalizedEquivalent,
    Different,
    Indeterminate,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SemanticComparisonResult {
    pub result: SemanticComparison,
    pub differences: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RoundtripResult {
    pub conversion: ConvertResult,
    pub comparison: Option<SemanticComparisonResult>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityEvidence {
    NotRequested,
    Unknown,
    Verified,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapabilityResult {
    pub format: Format,
    pub protocols: Vec<String>,
    pub scopes: Vec<ConversionScope>,
    pub core_version: CapabilityEvidence,
    pub client: CapabilityEvidence,
    pub build_features: CapabilityEvidence,
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApiRequest {
    pub method: String,
    #[serde(default)]
    pub input: String,
    #[serde(default)]
    pub target: Option<TargetSpec>,
    #[serde(default)]
    pub options: ConvertOptions,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApiResponse {
    pub status: String,
    pub result: Option<Value>,
    pub diagnostics: Vec<Diagnostic>,
}

pub fn detect(input: &str) -> DetectionResult {
    let (format, diagnostics) = formats::detect(input);
    DetectionResult {
        ambiguous: format.is_none()
            && diagnostics
                .iter()
                .any(|item| item.code == DiagnosticCode::FormatAmbiguous),
        format,
        diagnostics,
    }
}

pub fn parse_fragment(input: &str, options: &ParseOptions) -> Result<ParseResult, XformError> {
    let context = decode_context(options);
    if input.len() > context.max_input_bytes {
        return Err(XformError::InputLimitExceeded);
    }
    let format = match options.format_hint {
        Some(format) => format,
        None => detect(input).format.ok_or(XformError::FormatUnknown)?,
    };
    let mut partial = formats::decode(format, input, &context)?;
    let diagnostic_limit = options
        .max_diagnostics
        .unwrap_or(MAX_DIAGNOSTICS)
        .clamp(1, MAX_DIAGNOSTICS * 4);
    if partial.diagnostics.len() > diagnostic_limit {
        partial.diagnostics.truncate(diagnostic_limit - 1);
        partial.diagnostics.push(Diagnostic::new(
            DiagnosticCode::DecodeLimitExceeded,
            Severity::Warning,
            DiagnosticStage::Decode,
            "Additional diagnostics were omitted after reaching the configured diagnostic limit.",
        ));
    }
    let diagnostics = partial.diagnostics.clone();
    Ok(ParseResult {
        partial,
        diagnostics,
    })
}

pub fn parse_fragments(inputs: &[FragmentInput]) -> Result<ParseBatchResult, XformError> {
    if inputs.len() > MAX_BATCH_FRAGMENTS {
        return Err(XformError::InputLimitExceeded);
    }
    let mut fragments = Vec::with_capacity(inputs.len());
    let mut diagnostics = Vec::new();
    let mut total_bytes = 0usize;
    let mut total_nodes = 0usize;
    for input in inputs {
        total_bytes = total_bytes
            .checked_add(input.input.len())
            .ok_or(XformError::InputLimitExceeded)?;
        if total_bytes > MAX_BATCH_BYTES {
            return Err(XformError::InputLimitExceeded);
        }
        let parsed = parse_fragment(&input.input, &input.options)?;
        total_nodes += match &parsed.partial.nodes {
            Section::Present(nodes) => nodes.len(),
            _ => 0,
        };
        if total_nodes > MAX_TOTAL_NODES {
            return Err(XformError::InputLimitExceeded);
        }
        diagnostics.extend(parsed.diagnostics.iter().cloned());
        fragments.push(parsed);
    }
    if diagnostics.len() > MAX_DIAGNOSTICS {
        diagnostics.truncate(MAX_DIAGNOSTICS - 1);
        diagnostics.push(Diagnostic::new(
            DiagnosticCode::DecodeLimitExceeded,
            Severity::Warning,
            DiagnosticStage::Decode,
            "Additional batch diagnostics were omitted after reaching the diagnostic limit.",
        ));
    }
    Ok(ParseBatchResult {
        fragments,
        diagnostics,
    })
}

pub fn convert(
    input: &str,
    target: &TargetSpec,
    options: &ConvertOptions,
) -> Result<ConvertResult, XformError> {
    let parsed = parse_fragment(input, &options.parse)?;
    convert_partial(vec![parsed.partial], target, options, input.len())
}

pub fn convert_batch(
    inputs: &[FragmentInput],
    target: &TargetSpec,
    options: &ConvertOptions,
) -> Result<ConvertResult, XformError> {
    let parsed = parse_fragments(inputs)?;
    let input_bytes = inputs.iter().map(|fragment| fragment.input.len()).sum();
    convert_partial(
        parsed
            .fragments
            .into_iter()
            .map(|item| item.partial)
            .collect(),
        target,
        options,
        input_bytes,
    )
}

fn convert_partial(
    fragments: Vec<PartialConfig>,
    target: &TargetSpec,
    options: &ConvertOptions,
    input_bytes: usize,
) -> Result<ConvertResult, XformError> {
    let merge_result = merge(
        &fragments
            .into_iter()
            .map(ConfigLayer::from)
            .collect::<Vec<_>>(),
        &MergePolicy::default(),
    )?;
    generate_from_config(
        merge_result.config,
        target,
        options,
        input_bytes,
        merge_result.diagnostics,
    )
}

pub fn generate(
    config: &UnifiedConfig,
    target: &TargetSpec,
    options: &ConvertOptions,
) -> Result<ConvertResult, XformError> {
    generate_from_config(config.clone(), target, options, 0, Vec::new())
}

fn generate_from_config(
    mut config: UnifiedConfig,
    target: &TargetSpec,
    options: &ConvertOptions,
    input_bytes: usize,
    mut diagnostics: Vec<Diagnostic>,
) -> Result<ConvertResult, XformError> {
    if config.nodes.len() > MAX_TOTAL_NODES
        || config.policy_groups.len() > MAX_TOTAL_NODES
        || config.rules.rules.len() > MAX_TOTAL_NODES
        || config.rule_sets.len() > MAX_TOTAL_NODES
        || config.inbounds.len() > MAX_TOTAL_NODES
        || config.dns.as_ref().is_some_and(|dns| {
            dns.servers.len() > MAX_TOTAL_NODES || dns.rules.len() > MAX_TOTAL_NODES
        })
    {
        diagnostics.push(Diagnostic::new(
            DiagnosticCode::DecodeLimitExceeded,
            Severity::Error,
            DiagnosticStage::Plan,
            "The configuration exceeds the generation item budget.",
        ));
        return Ok(make_result(
            ConversionStatus::Failed,
            None,
            config,
            diagnostics,
            input_bytes,
            0,
            0,
        ));
    }
    for diagnostic in &mut diagnostics {
        let path = diagnostic.field_path.as_deref().unwrap_or_default();
        if matches!(
            target.scope,
            ConversionScope::Nodes | ConversionScope::Outbounds
        ) && (path.starts_with("rules") || path.starts_with("dns"))
            || target.scope == ConversionScope::Nodes && path.starts_with("policy_groups")
        {
            diagnostic.severity = Severity::Info;
        }
    }
    let fragment_supported = target.scope == ConversionScope::Fragment
        && matches!(
            target.format,
            Format::Mihomo | Format::Xray | Format::SingBox
        );
    let profile_supported = target.scope == ConversionScope::Profile;
    if !matches!(
        target.scope,
        ConversionScope::Nodes | ConversionScope::Outbounds
    ) && !fragment_supported
        && !profile_supported
    {
        diagnostics.push(
            Diagnostic::new(
                DiagnosticCode::ProtocolUnsupported,
                Severity::Error,
                DiagnosticStage::Plan,
                "This adapter does not yet generate the requested profile or fragment scope.",
            )
            .for_target(target.format),
        );
        return Ok(make_result(
            ConversionStatus::Failed,
            None,
            config,
            diagnostics,
            input_bytes,
            0,
            0,
        ));
    }
    if target.scope == ConversionScope::Fragment {
        externalize_fragment_route_refs(&mut config);
        for diagnostic in &mut diagnostics {
            let path = diagnostic.field_path.as_deref().unwrap_or_default();
            let selected_external_route =
                path == "rules.default" || path.starts_with("rules[") && path.ends_with(".action");
            if diagnostic.code == DiagnosticCode::ReferenceDangling && selected_external_route {
                diagnostic.severity = Severity::Info;
            }
        }
    }
    if target.version.is_some() {
        diagnostics.push(Diagnostic::new(
            DiagnosticCode::CoreCapabilityUnknown,
            Severity::Warning,
            DiagnosticStage::Plan,
            "Rust version-specific capability rules have not been migrated; this target version is not verified.",
        ).for_target(target.format));
    }
    if target.client.is_some() {
        diagnostics.push(Diagnostic::new(
            DiagnosticCode::ClientCapabilityUnknown,
            Severity::Warning,
            DiagnosticStage::Plan,
            "Rust client compatibility evidence has not been migrated; this client target is not verified.",
        ).for_target(target.format));
    }
    if !config.nodes.is_empty() && target.scope == ConversionScope::Fragment {
        let mut excluded = Diagnostic::new(
            DiagnosticCode::ExcludedByScope,
            Severity::Info,
            DiagnosticStage::Plan,
            "Nodes are outside the selected routing fragment and were excluded.",
        )
        .for_target(target.format);
        excluded.field_path = Some("nodes".to_owned());
        diagnostics.push(excluded);
    }
    if !config.policy_groups.is_empty()
        && matches!(
            target.scope,
            ConversionScope::Nodes | ConversionScope::Fragment
        )
    {
        let mut excluded = Diagnostic::new(
            DiagnosticCode::ExcludedByScope,
            Severity::Info,
            DiagnosticStage::Plan,
            "Policy groups are outside the selected generation scope and were excluded.",
        )
        .for_target(target.format);
        excluded.field_path = Some("policy_groups".to_owned());
        diagnostics.push(excluded);
    }
    if matches!(
        target.scope,
        ConversionScope::Nodes | ConversionScope::Outbounds
    ) && (!config.rules.rules.is_empty() || config.rules.default.is_some())
    {
        let mut excluded = Diagnostic::new(
            DiagnosticCode::ExcludedByScope,
            Severity::Info,
            DiagnosticStage::Plan,
            "Routing rules are outside the selected node/outbound generator and were excluded.",
        )
        .for_target(target.format);
        excluded.field_path = Some("rules".to_owned());
        diagnostics.push(excluded);
    }
    if target.scope != ConversionScope::Profile {
        for (present, path) in [
            (config.dns.is_some(), "dns"),
            (!config.inbounds.is_empty(), "inbounds"),
            (!config.rule_sets.is_empty(), "rule_sets"),
            (config.global != Default::default(), "global"),
        ] {
            if present {
                let mut excluded = Diagnostic::new(
                DiagnosticCode::ExcludedByScope,
                Severity::Info,
                DiagnosticStage::Plan,
            "This configuration section is outside the selected generation scope and was excluded.",
            )
            .for_target(target.format);
                excluded.field_path = Some(path.to_owned());
                diagnostics.push(excluded);
            }
        }
    }
    let is_mapped_extension = |field: &crate::model::ExtensionField| match target.scope {
        ConversionScope::Fragment => {
            !((field.format == Format::Xray && field.scope == "routing")
                || (field.format == Format::SingBox && field.scope == "route"))
        }
        ConversionScope::Profile => match target.format {
            Format::Xray => {
                !((field.format == Format::Xray && field.scope == "profile")
                    || (field.format == Format::Xray && field.scope == "routing"))
            }
            Format::SingBox => {
                !((field.format == Format::SingBox && field.scope == "profile")
                    || (field.format == Format::SingBox && field.scope == "route"))
            }
            Format::Mihomo => !(field.format == Format::Mihomo && field.scope == "profile"),
            Format::Uri => true,
        },
        _ => !config.extensions.is_empty(),
    };
    let unmapped_extensions = config
        .extensions
        .iter()
        .filter(|field| is_mapped_extension(field))
        .collect::<Vec<_>>();
    if !unmapped_extensions.is_empty() {
        let mut excluded = Diagnostic::new(
            if target.scope == ConversionScope::Profile {
                DiagnosticCode::FieldUnrepresentable
            } else {
                DiagnosticCode::ExcludedByScope
            },
            if target.scope == ConversionScope::Profile {
                Severity::Warning
            } else {
                Severity::Info
            },
            DiagnosticStage::Plan,
            if target.scope == ConversionScope::Profile {
                "Source-specific profile fields have no verified equivalent in the selected target and were excluded."
            } else {
                "Unmapped source profile fields remain in the IR and were excluded from the selected output scope."
            },
        )
        .for_target(target.format);
        excluded.field_path = Some(
            unmapped_extensions
                .first()
                .map(|field| format!("{}.{}", field.scope, field.path))
                .unwrap_or_else(|| "profile.extensions".to_owned()),
        );
        diagnostics.push(excluded);
    }
    let mut projection = config.clone();
    let mut skipped_inbound_ids = std::collections::HashSet::new();
    if target.scope == ConversionScope::Profile {
        projection
            .extensions
            .retain(|field| !is_mapped_extension(field));
        if !matches!(target.format, Format::Mihomo | Format::SingBox)
            && !projection.policy_groups.is_empty()
        {
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::FieldUnrepresentable,
                    Severity::Warning,
                    DiagnosticStage::Plan,
                    "This target cannot represent the source policy groups in profile scope; they were excluded.",
                )
                .for_target(target.format)
                .at_field("policy_groups"),
            );
            projection.policy_groups.clear();
        }
        if !projection.inbounds.is_empty() {
            if !matches!(target.format, Format::Xray | Format::SingBox) {
                diagnostics.push(
                    Diagnostic::new(
                        DiagnosticCode::FieldUnrepresentable,
                        Severity::Warning,
                        DiagnosticStage::Plan,
                        "This target cannot represent the supported typed inbound model; the inbounds were excluded.",
                    )
                    .for_target(target.format)
                    .at_field("inbounds"),
                );
                skipped_inbound_ids
                    .extend(projection.inbounds.iter().map(|inbound| inbound.id.clone()));
                projection.inbounds.clear();
            } else {
                projection.inbounds.retain_mut(|inbound| {
                    let supported_kind = match target.format {
                        Format::Xray => matches!(inbound.kind.as_str(), "socks" | "http"),
                        Format::SingBox => matches!(inbound.kind.as_str(), "socks" | "http" | "mixed"),
                        _ => false,
                    };
                    if !supported_kind {
                        diagnostics.push(
                            Diagnostic::new(
                                DiagnosticCode::FieldUnrepresentable,
                                Severity::Warning,
                                DiagnosticStage::Plan,
                                "This inbound type has no supported mapping to the selected target and was skipped.",
                            )
                            .for_target(target.format)
                            .at_field(format!("inbounds.{}.type", inbound.id)),
                        );
                        skipped_inbound_ids.insert(inbound.id.clone());
                        return false;
                    }
                    if !inbound.extensions.is_empty()
                        && (inbound.provenance.is_empty()
                            || inbound
                                .provenance
                                .iter()
                                .any(|source| source.format != target.format))
                    {
                        diagnostics.push(
                            Diagnostic::new(
                                DiagnosticCode::FieldUnrepresentable,
                                Severity::Warning,
                                DiagnosticStage::Plan,
                                "Native inbound fields have no verified equivalent in the selected target and were excluded.",
                            )
                            .for_target(target.format)
                            .at_field(format!("inbounds.{}.extensions", inbound.id)),
                        );
                        inbound.extensions.clear();
                    }
                    true
                });
            }
        }
        if !projection.rule_sets.is_empty() {
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::FieldUnrepresentable,
                    Severity::Warning,
                    DiagnosticStage::Plan,
                    "Typed RuleSet generation is not implemented for profile scope; these RuleSets were excluded.",
                )
                .for_target(target.format)
                .at_field("rule_sets"),
            );
            projection.rule_sets.clear();
        }
        if target.format == Format::Uri {
            for (present, path) in [
                (!projection.policy_groups.is_empty(), "policy_groups"),
                (
                    !projection.rules.rules.is_empty() || projection.rules.default.is_some(),
                    "rules",
                ),
                (projection.dns.is_some(), "dns"),
                (!projection.inbounds.is_empty(), "inbounds"),
                (!projection.rule_sets.is_empty(), "rule_sets"),
                (projection.global != Default::default(), "global"),
            ] {
                if present {
                    diagnostics.push(
                        Diagnostic::new(
                            DiagnosticCode::FieldUnrepresentable,
                            Severity::Warning,
                            DiagnosticStage::Plan,
                            "URI lists cannot carry profile sections; the section was excluded.",
                        )
                        .for_target(target.format)
                        .at_field(path),
                    );
                }
            }
            projection.policy_groups.clear();
            projection.rules = Default::default();
            projection.dns = None;
            projection.global = Default::default();
        }
        let dns_has_dangling_reference = diagnostics.iter().any(|diagnostic| {
            diagnostic.code == DiagnosticCode::ReferenceDangling
                && diagnostic
                    .field_path
                    .as_deref()
                    .is_some_and(|path| path.starts_with("dns."))
        });
        if dns_has_dangling_reference && projection.dns.is_some() {
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::FieldUnrepresentable,
                    Severity::Warning,
                    DiagnosticStage::Plan,
                    "DNS references could not be closed, so the dependent DNS section was excluded.",
                )
                .for_target(target.format)
                .at_field("dns"),
            );
            projection.dns = None;
        }
        let mihomo_has_dns_detour = target.format == Format::Mihomo
            && projection
                .dns
                .as_ref()
                .is_some_and(|dns| dns.servers.iter().any(|server| server.detour.is_some()));
        if mihomo_has_dns_detour {
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::FieldUnrepresentable,
                    Severity::Warning,
                    DiagnosticStage::Plan,
                    "Mihomo DNS server detours have no verified equivalent; the dependent DNS section was excluded.",
                )
                .for_target(target.format)
                .at_field("dns.servers.detour"),
            );
            projection.dns = None;
        }
        if matches!(target.format, Format::Xray | Format::Uri) && projection.dns.is_some() {
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::FieldUnrepresentable,
                    Severity::Warning,
                    DiagnosticStage::Plan,
                    "The current DNS IR has no verified mapping to this profile target; the DNS section was excluded.",
                )
                .for_target(target.format)
                .at_field("dns"),
            );
            projection.dns = None;
        }
        if target.format == Format::SingBox
            && projection.dns.as_ref().is_some_and(|dns| {
                dns.default_servers
                    .as_ref()
                    .is_some_and(|servers| servers.len() != 1)
            })
        {
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::FieldUnrepresentable,
                    Severity::Warning,
                    DiagnosticStage::Plan,
                    "Sing-box has one default DNS server; this DNS section's default server list cannot be mapped without changing selection semantics.",
                )
                .for_target(target.format)
                .at_field("dns.default_servers"),
            );
            projection.dns = None;
        }
        if let Some(dns) = projection.dns.as_mut() {
            let source_is_sing_box = !projection.provenance.is_empty()
                && projection
                    .provenance
                    .iter()
                    .all(|source| source.format == Format::SingBox);
            if target.format == Format::Mihomo
                && dns.default_servers.is_none()
                && source_is_sing_box
            {
                let default = dns
                    .final_server
                    .clone()
                    .or_else(|| dns.servers.first().map(|server| server.id.clone()));
                dns.default_servers = Some(default.into_iter().collect());
            }
            let same_format_only = !projection.provenance.is_empty()
                && projection
                    .provenance
                    .iter()
                    .all(|source| source.format == target.format);
            let mut retained_rules = Vec::new();
            let mut mihomo_patterns =
                Vec::<(usize, crate::model::DnsRule, Vec<(String, String)>)>::new();
            for (index, rule) in std::mem::take(&mut dns.rules).into_iter().enumerate() {
                let supported = match target.format {
                    Format::SingBox => crate::formats::sing_box::dns_rule_encodable(&rule),
                    Format::Mihomo => crate::formats::mihomo::dns_rule_encodable(&rule),
                    Format::Xray | Format::Uri => false,
                };
                if !supported {
                    diagnostics.push(
                        Diagnostic::new(
                            DiagnosticCode::FieldUnrepresentable,
                            Severity::Warning,
                            DiagnosticStage::Plan,
                            "This DNS rule has no verified equivalent in the selected profile target and was excluded.",
                        )
                        .for_target(target.format)
                        .at_field(format!("dns.rules[{index}]")),
                    );
                    continue;
                }
                if target.format == Format::Mihomo {
                    let Some(entries) = crate::formats::mihomo::dns_rule_policy_entries(&rule, dns)
                    else {
                        diagnostics.push(
                            Diagnostic::new(
                                DiagnosticCode::FieldUnrepresentable,
                                Severity::Warning,
                                DiagnosticStage::Plan,
                                "The Mihomo nameserver-policy entry has no resolved single server and was excluded.",
                            )
                            .for_target(target.format)
                            .at_field(format!("dns.rules[{index}].action")),
                        );
                        continue;
                    };
                    mihomo_patterns.push((index, rule, entries));
                } else {
                    retained_rules.push(rule);
                }
            }
            if target.format == Format::Mihomo {
                let mut mapped_values = std::collections::HashMap::<String, String>::new();
                let mut conflicts = std::collections::HashSet::<String>::new();
                for (_, _, entries) in &mihomo_patterns {
                    for (pattern, address) in entries {
                        if mapped_values
                            .get(pattern)
                            .is_some_and(|previous| previous != address)
                        {
                            conflicts.insert(pattern.clone());
                        } else {
                            mapped_values.insert(pattern.clone(), address.clone());
                        }
                    }
                }
                for (index, rule, entries) in mihomo_patterns {
                    if entries
                        .iter()
                        .any(|(pattern, _)| conflicts.contains(pattern))
                    {
                        diagnostics.push(
                            Diagnostic::new(
                                DiagnosticCode::FieldUnrepresentable,
                                Severity::Warning,
                                DiagnosticStage::Plan,
                                "Conflicting Mihomo nameserver-policy entries were excluded because a mapping could not preserve rule precedence.",
                            )
                            .for_target(target.format)
                            .at_field(format!("dns.rules[{index}]")),
                        );
                    } else {
                        retained_rules.push(rule);
                    }
                }
            }
            dns.rules = retained_rules;

            let mut unsupported = Vec::new();
            if !dns.extensions.is_empty() && !same_format_only {
                unsupported.push("dns.extensions");
            }
            for path in unsupported {
                diagnostics.push(
                    Diagnostic::new(
                        DiagnosticCode::FieldUnrepresentable,
                        Severity::Warning,
                        DiagnosticStage::Plan,
                        "This DNS field has no verified equivalent in the selected profile target and was excluded.",
                    )
                    .for_target(target.format)
                    .at_field(path),
                );
                match path {
                    "dns.extensions" => dns.extensions.clear(),
                    _ => {}
                }
            }
            for server in &mut dns.servers {
                if !server.extensions.is_empty() && !same_format_only {
                    diagnostics.push(
                        Diagnostic::new(
                            DiagnosticCode::FieldUnrepresentable,
                            Severity::Warning,
                            DiagnosticStage::Plan,
                            "DNS server-specific fields are only emitted for a single same-format source.",
                        )
                        .for_target(target.format)
                        .at_field(format!("dns.servers.{}.extensions", server.id)),
                    );
                    server.extensions.clear();
                }
            }
        }
        if !projection.global.extensions.is_empty() {
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::FieldUnrepresentable,
                    Severity::Warning,
                    DiagnosticStage::Plan,
                    "Opaque global fields are not emitted without a verified target mapping.",
                )
                .for_target(target.format)
                .at_field("global.extensions"),
            );
            projection.global.extensions.clear();
        }
        if target.format != Format::Mihomo && projection.global.ipv6.is_some() {
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::FieldUnrepresentable,
                    Severity::Warning,
                    DiagnosticStage::Plan,
                    "The generic IPv6 setting has no verified mapping for this profile target.",
                )
                .for_target(target.format)
                .at_field("global.ipv6"),
            );
            projection.global.ipv6 = None;
        }
        if matches!(target.format, Format::Xray | Format::SingBox)
            && projection.global.log_level.is_some()
        {
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::FieldUnrepresentable,
                    Severity::Warning,
                    DiagnosticStage::Plan,
                    "Generic log levels are not yet mapped to Xray's logging vocabulary.",
                )
                .for_target(target.format)
                .at_field("global.log_level"),
            );
            projection.global.log_level = None;
        }
    }
    if target.scope == ConversionScope::Fragment {
        projection.rule_sets.clear();
        projection.dns = None;
        projection.inbounds.clear();
        projection.global = Default::default();
        let routing_extensions: Vec<_> = config
            .extensions
            .iter()
            .filter(|field| {
                (field.format == Format::Xray && field.scope == "routing")
                    || (field.format == Format::SingBox && field.scope == "route")
            })
            .cloned()
            .collect();
        for extension in routing_extensions
            .iter()
            .filter(|field| field.format != target.format)
        {
            diagnostics.push(
                    Diagnostic::new(
                        DiagnosticCode::FieldUnrepresentable,
                        Severity::Warning,
                        DiagnosticStage::Plan,
                        format!(
                            "{} routing metadata '{}' has no verified equivalent in this target and was excluded.",
                            match extension.format {
                                Format::Xray => "Xray",
                                Format::SingBox => "sing-box",
                                _ => "Source",
                            },
                            extension.path
                        ),
                    )
                    .at_field(format!("{}.{}", extension.scope, extension.path))
                    .for_target(target.format),
                );
        }
        projection.extensions = routing_extensions
            .into_iter()
            .filter(|field| field.format == target.format)
            .collect();
        let mut representable_rules = Vec::with_capacity(projection.rules.rules.len());
        for (index, rule) in projection.rules.rules.iter().enumerate() {
            let encodable = match target.format {
                Format::Mihomo => formats::mihomo::rule_is_encodable(rule, &projection),
                Format::Xray => formats::xray_routing::rule_is_encodable(rule, &projection),
                Format::SingBox => formats::sing_box_route::rule_is_encodable(rule, &projection),
                Format::Uri => false,
            };
            if encodable {
                representable_rules.push(rule.clone());
            } else {
                diagnostics.push(
                    Diagnostic::new(
                        DiagnosticCode::FieldUnrepresentable,
                        Severity::Warning,
                        DiagnosticStage::Plan,
                        "This rule cannot be represented by the supported routing fragment syntax and was skipped.",
                    )
                    .at_field(format!("rules[{index}]"))
                    .for_target(target.format),
                );
            }
        }
        projection.rules.rules = representable_rules;
        let default_encodable = projection
            .rules
            .default
            .as_ref()
            .is_none_or(|action| match target.format {
                Format::Mihomo => formats::mihomo::rule_action_is_encodable(action, &projection),
                Format::Xray => {
                    formats::xray_routing::rule_action_is_encodable(action, &projection)
                }
                Format::SingBox => {
                    formats::sing_box_route::default_action_is_encodable(action, &projection)
                }
                Format::Uri => false,
            });
        if !default_encodable {
            projection.rules.default = None;
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::FieldUnrepresentable,
                    Severity::Warning,
                    DiagnosticStage::Plan,
                    "The default rule action cannot be represented by the supported routing fragment syntax and was skipped.",
                )
                .at_field("rules.default")
                .for_target(target.format),
            );
        }
    }
    if target.scope == ConversionScope::Profile {
        let mut representable_rules = Vec::with_capacity(projection.rules.rules.len());
        for (index, rule) in projection.rules.rules.iter().enumerate() {
            let encodable = !rule_references_inbound_ids(rule, &skipped_inbound_ids)
                && match target.format {
                    Format::Mihomo => formats::mihomo::rule_is_encodable(rule, &projection),
                    Format::Xray => formats::xray_routing::rule_is_encodable(rule, &projection),
                    Format::SingBox => {
                        formats::sing_box_route::rule_is_encodable(rule, &projection)
                    }
                    Format::Uri => false,
                };
            if encodable {
                representable_rules.push(rule.clone());
            } else {
                diagnostics.push(
                    Diagnostic::new(
                        DiagnosticCode::FieldUnrepresentable,
                        Severity::Warning,
                        DiagnosticStage::Plan,
                        "This rule cannot be represented by the selected profile target and was skipped.",
                    )
                    .at_field(format!("rules[{index}]"))
                    .for_target(target.format),
                );
            }
        }
        projection.rules.rules = representable_rules;
        let default_encodable = projection
            .rules
            .default
            .as_ref()
            .is_none_or(|action| match target.format {
                Format::Mihomo => formats::mihomo::rule_action_is_encodable(action, &projection),
                Format::Xray => {
                    formats::xray_routing::rule_action_is_encodable(action, &projection)
                }
                Format::SingBox => {
                    formats::sing_box_route::default_action_is_encodable(action, &projection)
                }
                Format::Uri => false,
            });
        if !default_encodable {
            projection.rules.default = None;
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::FieldUnrepresentable,
                    Severity::Warning,
                    DiagnosticStage::Plan,
                    "The default route cannot be represented by the selected profile target and was skipped.",
                )
                .at_field("rules.default")
                .for_target(target.format),
            );
        }
    }
    let mut excluded_nodes = std::collections::HashSet::new();
    let reference_index = ReferenceIndex::new(&config);
    for node in config.nodes.iter().filter(|_| {
        matches!(
            target.scope,
            ConversionScope::Nodes | ConversionScope::Outbounds | ConversionScope::Profile
        )
    }) {
        if let Some((code, field, message)) =
            node_issue(node, target.format, target.scope, &reference_index)
        {
            diagnostics.push(
                Diagnostic::new(code, Severity::Warning, DiagnosticStage::Audit, message)
                    .at_node(node.id.clone())
                    .at_field(field)
                    .for_target(target.format),
            );
            excluded_nodes.insert(node.id.clone());
        }
    }
    projection.nodes.retain(|node| {
        target.scope == ConversionScope::Fragment || !excluded_nodes.contains(&node.id)
    });
    if target.scope != ConversionScope::Fragment {
        remove_nodes_with_missing_detours(&mut projection, &mut diagnostics, target.format);
    }
    let can_emit_groups = matches!(
        target.scope,
        ConversionScope::Outbounds | ConversionScope::Profile
    ) && matches!(target.format, Format::SingBox | Format::Mihomo);
    if matches!(
        target.scope,
        ConversionScope::Outbounds | ConversionScope::Profile
    ) {
        if !matches!(target.format, Format::SingBox | Format::Mihomo)
            && !projection.policy_groups.is_empty()
        {
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::FieldUnrepresentable,
                    Severity::Warning,
                    DiagnosticStage::Plan,
                    "This format cannot express policy groups in the selected outbound scope.",
                )
                .for_target(target.format),
            );
            projection.policy_groups.clear();
        } else {
            filter_invalid_groups(&mut projection, &mut diagnostics, target.format);
        }
    }
    let cycle_entities = if target.scope == ConversionScope::Fragment {
        std::collections::HashSet::new()
    } else {
        dependency_cycle_entities_for_target(&projection, target)
    };
    let mut ordered_cycles = cycle_entities.iter().collect::<Vec<_>>();
    ordered_cycles.sort();
    for entity in ordered_cycles {
        diagnostics.push(match entity {
            DependencyKey::Node(id) => Diagnostic::new(
                DiagnosticCode::DependencyCycle,
                Severity::Warning,
                DiagnosticStage::Audit,
                "The node participates in a dependency cycle and was skipped.",
            )
            .at_node(id.clone())
            .at_field("node.dial.detour")
            .for_target(target.format),
            DependencyKey::Group(id) => Diagnostic::new(
                DiagnosticCode::DependencyCycle,
                Severity::Warning,
                DiagnosticStage::Audit,
                "The policy group participates in a dependency cycle and was skipped.",
            )
            .at_field(format!("policy_groups.{id}"))
            .for_target(target.format),
        });
    }
    projection
        .nodes
        .retain(|node| !cycle_entities.contains(&DependencyKey::Node(node.id.clone())));
    projection
        .policy_groups
        .retain(|group| !cycle_entities.contains(&DependencyKey::Group(group.id.clone())));
    loop {
        let old_nodes = projection.nodes.len();
        let old_groups = projection.policy_groups.len();
        if target.scope != ConversionScope::Fragment {
            remove_nodes_with_missing_detours(&mut projection, &mut diagnostics, target.format);
        }
        if can_emit_groups {
            filter_invalid_groups(&mut projection, &mut diagnostics, target.format);
        }
        if projection.nodes.len() == old_nodes && projection.policy_groups.len() == old_groups {
            break;
        }
    }
    let context = EncodeContext {
        target: target.clone(),
        max_output_bytes: options
            .max_output_bytes
            .unwrap_or(4 * 1024 * 1024)
            .min(8 * 1024 * 1024),
    };
    let mut output = match formats::encode(target.format, &projection, &context) {
        Ok(text) => Some(EncodedOutput {
            format: target.format,
            text,
        }),
        Err(error) => {
            diagnostics.push(
                Diagnostic::new(
                    match error {
                        XformError::UnsupportedTarget => DiagnosticCode::FieldUnrepresentable,
                        XformError::InputLimitExceeded => DiagnosticCode::DecodeLimitExceeded,
                        _ => DiagnosticCode::ProtocolUnsupported,
                    },
                    Severity::Error,
                    DiagnosticStage::Encode,
                    match error {
                        XformError::UnsupportedTarget => "The selected adapter cannot safely represent one or more modeled fields.",
                        XformError::InputLimitExceeded => "Generated output exceeds the configured byte budget.",
                        _ => "The selected adapter cannot encode this configuration.",
                    },
                )
                .for_target(target.format),
            );
            None
        }
    };
    let mut audited_fields = Vec::new();
    if let Some(encoded) = &output {
        match audit_generated_output(&projection, target, &encoded.text) {
            Ok((fields, comparison)) => {
                audited_fields = fields;
                match comparison.result {
                    SemanticComparison::Equivalent
                    | SemanticComparison::NormalizedEquivalent => {}
                    SemanticComparison::Different => diagnostics.push(
                        Diagnostic::new(
                            DiagnosticCode::RoundtripMismatch,
                            Severity::Warning,
                            DiagnosticStage::Roundtrip,
                            format!(
                                "Generated output changed modeled semantics in: {}.",
                                comparison.differences.join(", ")
                            ),
                        )
                        .for_target(target.format),
                    ),
                    SemanticComparison::Indeterminate => diagnostics.push(
                        Diagnostic::new(
                            DiagnosticCode::RoundtripMismatch,
                            Severity::Warning,
                            DiagnosticStage::Roundtrip,
                            "Generated output could not be fully verified against the modeled configuration.",
                        )
                        .for_target(target.format),
                    ),
                }
            }
            Err(_) => {
                diagnostics.push(
                    Diagnostic::new(
                        DiagnosticCode::RoundtripMismatch,
                        Severity::Error,
                        DiagnosticStage::Roundtrip,
                        "Generated output could not be parsed and merged by its target adapter.",
                    )
                    .for_target(target.format),
                );
                output = None;
            }
        }
    }
    let diagnostic_field_count = diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.field_path.is_some())
        .count();
    let field_budget = MAX_FIELD_REPORTS.saturating_sub(diagnostic_field_count);
    if audited_fields.len() > field_budget {
        audited_fields.truncate(field_budget);
        diagnostics.push(
            Diagnostic::new(
                DiagnosticCode::DecodeLimitExceeded,
                Severity::Warning,
                DiagnosticStage::Audit,
                "Additional field reports were omitted after reaching the audit budget.",
            )
            .for_target(target.format),
        );
    }
    cap_generation_diagnostics(&mut diagnostics, target.format);
    let strict_blocked = matches!(options.mode, ConversionMode::Strict)
        && diagnostics
            .iter()
            .any(|item| matches!(item.severity, Severity::Warning | Severity::Error));
    let output = if strict_blocked { None } else { output };
    let generated = output.as_ref().map(|_| projection.nodes.len()).unwrap_or(0);
    let skipped = if target.scope == ConversionScope::Fragment {
        0
    } else {
        config.nodes.len().saturating_sub(generated)
    };
    let status = if output.is_none() {
        ConversionStatus::Failed
    } else if diagnostics
        .iter()
        .any(|item| matches!(item.severity, Severity::Warning | Severity::Error))
        || skipped > 0
    {
        ConversionStatus::Partial
    } else {
        ConversionStatus::Complete
    };
    let output_bytes = output.as_ref().map(|item| item.text.len()).unwrap_or(0);
    let mut result = make_result(
        status,
        output,
        config,
        diagnostics,
        input_bytes,
        output_bytes,
        generated,
    );
    result.fields.extend(audited_fields);
    Ok(result)
}

fn cap_generation_diagnostics(diagnostics: &mut Vec<Diagnostic>, target: Format) {
    if diagnostics.len() > MAX_DIAGNOSTICS {
        diagnostics.truncate(MAX_DIAGNOSTICS - 1);
        diagnostics.push(
            Diagnostic::new(
                DiagnosticCode::DecodeLimitExceeded,
                Severity::Warning,
                DiagnosticStage::Audit,
                "Additional diagnostics were omitted after reaching the configured diagnostic budget.",
            )
            .for_target(target),
        );
    }
}

fn cap_diagnostics(diagnostics: &mut Vec<Diagnostic>) {
    if diagnostics.len() > MAX_DIAGNOSTICS {
        diagnostics.truncate(MAX_DIAGNOSTICS - 1);
        diagnostics.push(Diagnostic::new(
            DiagnosticCode::DecodeLimitExceeded,
            Severity::Warning,
            DiagnosticStage::Audit,
            "Additional diagnostics were omitted after reaching the configured diagnostic budget.",
        ));
    }
}

fn audit_generated_output(
    expected: &UnifiedConfig,
    target: &TargetSpec,
    text: &str,
) -> Result<(Vec<FieldReport>, SemanticComparisonResult), XformError> {
    let source_is_sing_box = !expected.provenance.is_empty()
        && expected
            .provenance
            .iter()
            .all(|source| source.format == Format::SingBox);
    let context = DecodeContext {
        source_id: Some("xform-roundtrip-audit".to_owned()),
        max_input_bytes: text.len().max(1),
        max_nodes: MAX_TOTAL_NODES,
    };
    let decoded = formats::decode(target.format, text, &context)?;
    let merged = merge(&[ConfigLayer::from(decoded)], &MergePolicy::default())?;
    let mut expected = audit_scope_projection(expected, target.scope);
    normalize_dns_target_representation(&mut expected, target, source_is_sing_box);
    if target.scope == ConversionScope::Profile && target.format == Format::Mihomo {
        // Mihomo represents the default DNS server through `nameserver`, so its
        // parsed profile has no separate final-server reference.
        if let Some(dns) = &mut expected.dns {
            dns.final_server = None;
        }
    }
    let mut actual_config = merged.config;
    if target.scope == ConversionScope::Fragment {
        externalize_fragment_route_refs(&mut actual_config);
    }
    let actual = audit_scope_projection(&actual_config, target.scope);
    let comparison = compare_semantics(&expected, &actual);
    let mut fields = audit_node_fields(&expected, &actual, &comparison, target.format);
    if matches!(
        target.scope,
        ConversionScope::Outbounds | ConversionScope::Profile
    ) {
        fields.extend(audit_group_fields(
            &expected,
            &actual,
            &comparison,
            target.format,
        ));
    }
    if target.scope == ConversionScope::Profile {
        fields.extend(audit_inbound_fields(
            &expected,
            &actual,
            &comparison,
            target.format,
        ));
    }
    Ok((fields, comparison))
}

fn audit_scope_projection(config: &UnifiedConfig, scope: ConversionScope) -> UnifiedConfig {
    let mut projected = config.clone();
    match scope {
        ConversionScope::Nodes => {
            projected.policy_groups.clear();
            projected.rules = Default::default();
            projected.rule_sets.clear();
            projected.dns = None;
            projected.inbounds.clear();
            projected.global = Default::default();
            projected.extensions.clear();
        }
        ConversionScope::Outbounds => {
            projected.rules = Default::default();
            projected.rule_sets.clear();
            projected.dns = None;
            projected.inbounds.clear();
            projected.global = Default::default();
            projected.extensions.clear();
        }
        ConversionScope::Fragment => {
            projected.nodes.clear();
            projected.policy_groups.clear();
            projected.rule_sets.clear();
            projected.dns = None;
            projected.inbounds.clear();
            projected.global = Default::default();
            projected.extensions.retain(|field| {
                (field.format == Format::Xray && field.scope == "routing")
                    || (field.format == Format::SingBox && field.scope == "route")
            });
        }
        ConversionScope::Profile => {}
    }
    projected.provenance.clear();
    projected
}

fn externalize_fragment_route_refs(config: &mut UnifiedConfig) {
    use crate::model::{RuleAction, TargetRef};

    let externalize = |action: &mut RuleAction| {
        if let RuleAction::Route(TargetRef::Unresolved(name)) = action {
            *action = RuleAction::Route(TargetRef::External(name.clone()));
        }
    };
    for rule in &mut config.rules.rules {
        externalize(&mut rule.action);
    }
    if let Some(action) = &mut config.rules.default {
        externalize(action);
    }
}

fn audit_node_fields(
    expected: &UnifiedConfig,
    actual: &UnifiedConfig,
    comparison: &SemanticComparisonResult,
    target_format: Format,
) -> Vec<FieldReport> {
    let mut used = std::collections::HashSet::new();
    let node_index = AuditNodeIndex::new(&actual.nodes);
    let mut reports = Vec::with_capacity(expected.nodes.len() * 10);
    for (index, source) in expected.nodes.iter().enumerate() {
        let target = node_index.find(source, &used);
        if let Some(target_index) = target {
            used.insert(target_index);
        }
        let target_node = target.map(|index| &actual.nodes[index]);
        let source_format = source.provenance.first().map(|item| item.format);
        let path = format!("nodes[{index}]");
        macro_rules! report {
            ($field:literal, $left:expr, $right:expr) => {
                reports.push(FieldReport {
                    path: format!("{path}.{}", $field),
                    status: audited_field_status($left, $right, comparison),
                    source_format,
                    target_format: Some(target_format),
                    message: None,
                });
            };
        }
        report!("name", &source.name, target_node.map(|node| &node.name));
        report!(
            "server",
            &source.server,
            target_node.map(|node| &node.server)
        );
        report!("port", &source.port, target_node.map(|node| &node.port));
        report!(
            "protocol",
            &source.protocol,
            target_node.map(|node| &node.protocol)
        );
        report!(
            "transport",
            &source.transport,
            target_node.map(|node| &node.transport)
        );
        report!(
            "security",
            &source.security,
            target_node.map(|node| &node.security)
        );
        report!(
            "dial.detour",
            &source.dial.detour,
            target_node.map(|node| &node.dial.detour)
        );
        report!(
            "dial.tcp_fast_open",
            &source.dial.tcp_fast_open,
            target_node.map(|node| &node.dial.tcp_fast_open)
        );
        report!(
            "dial.udp",
            &source.dial.udp,
            target_node.map(|node| &node.dial.udp)
        );
        report!(
            "dial.interface",
            &source.dial.interface,
            target_node.map(|node| &node.dial.interface)
        );
        append_leaf_reports(
            &mut reports,
            &path,
            &node_audit_leaves(source),
            target_node.map(node_audit_leaves).as_ref(),
            source_format,
            target_format,
            comparison,
        );
    }
    reports
}

struct AuditNodeIndex<'a> {
    nodes: &'a [Node],
    by_name: std::collections::HashMap<String, Vec<usize>>,
    by_endpoint: std::collections::HashMap<(String, u16, String), Vec<usize>>,
}

impl<'a> AuditNodeIndex<'a> {
    fn new(nodes: &'a [Node]) -> Self {
        let mut index = Self {
            nodes,
            by_name: std::collections::HashMap::new(),
            by_endpoint: std::collections::HashMap::new(),
        };
        for (node_index, node) in nodes.iter().enumerate() {
            index
                .by_name
                .entry(node.name.clone())
                .or_default()
                .push(node_index);
            for alias in &node.aliases {
                index
                    .by_name
                    .entry(alias.clone())
                    .or_default()
                    .push(node_index);
            }
            index
                .by_endpoint
                .entry((
                    node.server.clone(),
                    node.port,
                    protocol_family(&node.protocol),
                ))
                .or_default()
                .push(node_index);
        }
        index
    }

    fn find(&self, source: &Node, used: &std::collections::HashSet<usize>) -> Option<usize> {
        let mut named = Vec::new();
        for name in std::iter::once(&source.name).chain(source.aliases.iter()) {
            if let Some(matches) = self.by_name.get(name) {
                named.extend(
                    matches
                        .iter()
                        .copied()
                        .filter(|index| !used.contains(index)),
                );
            }
        }
        named.sort_unstable();
        named.dedup();
        if let Some(index) = self.unique(named, source) {
            return Some(index);
        }
        let endpoint = self
            .by_endpoint
            .get(&(
                source.server.clone(),
                source.port,
                protocol_family(&source.protocol),
            ))
            .into_iter()
            .flatten()
            .copied()
            .filter(|index| !used.contains(index))
            .collect();
        self.unique(endpoint, source)
    }

    fn unique(&self, candidates: Vec<usize>, source: &Node) -> Option<usize> {
        if candidates.len() == 1 {
            return Some(candidates[0]);
        }
        let endpoint = candidates
            .into_iter()
            .filter(|index| {
                let node = &self.nodes[*index];
                node.server == source.server
                    && node.port == source.port
                    && protocol_family(&node.protocol) == protocol_family(&source.protocol)
            })
            .collect::<Vec<_>>();
        (endpoint.len() == 1).then_some(endpoint[0])
    }
}

fn protocol_family(protocol: &crate::model::ProxyProtocol) -> String {
    use crate::model::ProxyProtocol;
    match protocol {
        ProxyProtocol::Shadowsocks { .. } => "shadowsocks".to_owned(),
        ProxyProtocol::Vmess { .. } => "vmess".to_owned(),
        ProxyProtocol::Vless { .. } => "vless".to_owned(),
        ProxyProtocol::Trojan { .. } => "trojan".to_owned(),
        ProxyProtocol::Socks { .. } => "socks".to_owned(),
        ProxyProtocol::Http { .. } => "http".to_owned(),
        ProxyProtocol::AnyTls { .. } => "anytls".to_owned(),
        ProxyProtocol::Hysteria2 { .. } => "hysteria2".to_owned(),
        ProxyProtocol::Tuic { .. } => "tuic".to_owned(),
        ProxyProtocol::Opaque { protocol, .. } => protocol.clone(),
    }
}

fn audited_field_status<T: PartialEq>(
    expected: &T,
    actual: Option<&T>,
    comparison: &SemanticComparisonResult,
) -> FieldStatus {
    let Some(actual) = actual else {
        return FieldStatus::Unknown;
    };
    if expected == actual {
        return FieldStatus::Preserved;
    }
    match comparison.result {
        SemanticComparison::NormalizedEquivalent => FieldStatus::Normalized,
        SemanticComparison::Different => FieldStatus::Lossy,
        SemanticComparison::Equivalent | SemanticComparison::Indeterminate => FieldStatus::Unknown,
    }
}

fn append_leaf_reports(
    reports: &mut Vec<FieldReport>,
    prefix: &str,
    expected: &std::collections::BTreeMap<String, Value>,
    actual: Option<&std::collections::BTreeMap<String, Value>>,
    source_format: Option<Format>,
    target_format: Format,
    comparison: &SemanticComparisonResult,
) {
    for (path, expected_value) in expected {
        let actual_value = actual.and_then(|fields| fields.get(path));
        reports.push(FieldReport {
            path: format!("{prefix}.{path}"),
            status: match actual_value {
                Some(actual_value) => {
                    audited_field_status(expected_value, Some(actual_value), comparison)
                }
                None => missing_audit_leaf_status(comparison),
            },
            source_format,
            target_format: Some(target_format),
            message: None,
        });
    }
    if let Some(actual) = actual {
        for path in actual.keys().filter(|path| !expected.contains_key(*path)) {
            reports.push(FieldReport {
                path: format!("{prefix}.{path}"),
                status: added_audit_leaf_status(comparison),
                source_format,
                target_format: Some(target_format),
                message: None,
            });
        }
    }
}

fn node_audit_leaves(node: &Node) -> std::collections::BTreeMap<String, Value> {
    let Ok(value) = serde_json::to_value(node) else {
        return std::collections::BTreeMap::new();
    };
    let Some(object) = value.as_object() else {
        return std::collections::BTreeMap::new();
    };
    let mut leaves = std::collections::BTreeMap::new();
    for key in [
        "name",
        "server",
        "port",
        "protocol",
        "transport",
        "security",
        "dial",
        "aliases",
    ] {
        if let Some(value) = object.get(key) {
            flatten_audit_value(value, key, &mut leaves);
        }
    }
    leaves
}

fn group_audit_leaves(
    group: &crate::model::PolicyGroup,
) -> std::collections::BTreeMap<String, Value> {
    let Ok(value) = serde_json::to_value(group) else {
        return std::collections::BTreeMap::new();
    };
    let Some(object) = value.as_object() else {
        return std::collections::BTreeMap::new();
    };
    let mut leaves = std::collections::BTreeMap::new();
    for key in ["name", "kind", "members", "default"] {
        if let Some(value) = object.get(key) {
            flatten_audit_value(value, key, &mut leaves);
        }
    }
    leaves
}

fn flatten_audit_value(
    value: &Value,
    path: &str,
    output: &mut std::collections::BTreeMap<String, Value>,
) {
    match value {
        Value::Object(object) if !object.is_empty() => {
            for (key, value) in object {
                flatten_audit_value(value, &format!("{path}.{key}"), output);
            }
        }
        Value::Array(items) if !items.is_empty() => {
            for (index, value) in items.iter().enumerate() {
                flatten_audit_value(value, &format!("{path}[{index}]"), output);
            }
        }
        _ => {
            output.insert(path.to_owned(), value.clone());
        }
    }
}

fn missing_audit_leaf_status(comparison: &SemanticComparisonResult) -> FieldStatus {
    match comparison.result {
        SemanticComparison::Different => FieldStatus::Lossy,
        SemanticComparison::NormalizedEquivalent => FieldStatus::Normalized,
        SemanticComparison::Equivalent | SemanticComparison::Indeterminate => FieldStatus::Unknown,
    }
}

fn added_audit_leaf_status(comparison: &SemanticComparisonResult) -> FieldStatus {
    match comparison.result {
        SemanticComparison::Equivalent | SemanticComparison::NormalizedEquivalent => {
            FieldStatus::DefaultEquivalent
        }
        SemanticComparison::Different => FieldStatus::Lossy,
        SemanticComparison::Indeterminate => FieldStatus::Unknown,
    }
}

fn audit_group_fields(
    expected: &UnifiedConfig,
    actual: &UnifiedConfig,
    comparison: &SemanticComparisonResult,
    target_format: Format,
) -> Vec<FieldReport> {
    let mut used = std::collections::HashSet::new();
    let mut by_name = std::collections::HashMap::<&str, Vec<usize>>::new();
    for (index, group) in actual.policy_groups.iter().enumerate() {
        by_name.entry(group.name.as_str()).or_default().push(index);
    }
    let mut reports = Vec::with_capacity(expected.policy_groups.len() * 3);
    for (index, source) in expected.policy_groups.iter().enumerate() {
        let target = by_name
            .get(source.name.as_str())
            .into_iter()
            .flatten()
            .find(|actual_index| !used.contains(*actual_index))
            .map(|actual_index| {
                used.insert(*actual_index);
                &actual.policy_groups[*actual_index]
            });
        let path = format!("policy_groups[{index}]");
        let source_format = source.provenance.first().map(|item| item.format);
        reports.push(FieldReport {
            path: format!("{path}.kind"),
            status: audited_field_status(&source.kind, target.map(|group| &group.kind), comparison),
            source_format,
            target_format: Some(target_format),
            message: None,
        });
        reports.push(FieldReport {
            path: format!("{path}.members"),
            status: audited_field_status(
                &source.members,
                target.map(|group| &group.members),
                comparison,
            ),
            source_format,
            target_format: Some(target_format),
            message: None,
        });
        reports.push(FieldReport {
            path: format!("{path}.default"),
            status: audited_field_status(
                &source.default,
                target.map(|group| &group.default),
                comparison,
            ),
            source_format,
            target_format: Some(target_format),
            message: None,
        });
        append_leaf_reports(
            &mut reports,
            &path,
            &group_audit_leaves(source),
            target.map(group_audit_leaves).as_ref(),
            source_format,
            target_format,
            comparison,
        );
    }
    reports
}

fn audit_inbound_fields(
    expected: &UnifiedConfig,
    actual: &UnifiedConfig,
    comparison: &SemanticComparisonResult,
    target_format: Format,
) -> Vec<FieldReport> {
    let mut used = std::collections::HashSet::new();
    let mut by_id = std::collections::HashMap::<&str, Vec<usize>>::new();
    for (index, inbound) in actual.inbounds.iter().enumerate() {
        by_id.entry(inbound.id.as_str()).or_default().push(index);
    }
    let mut reports = Vec::with_capacity(expected.inbounds.len() * 6);
    for (index, source) in expected.inbounds.iter().enumerate() {
        let target = by_id
            .get(source.id.as_str())
            .into_iter()
            .flatten()
            .find(|actual_index| !used.contains(*actual_index))
            .map(|actual_index| {
                used.insert(*actual_index);
                &actual.inbounds[*actual_index]
            });
        let path = format!("inbounds[{index}]");
        let source_format = source.provenance.first().map(|item| item.format);
        macro_rules! report {
            ($field:literal, $left:expr, $right:expr) => {
                reports.push(FieldReport {
                    path: format!("{path}.{}", $field),
                    status: audited_field_status($left, $right, comparison),
                    source_format,
                    target_format: Some(target_format),
                    message: None,
                });
            };
        }
        report!("id", &source.id, target.map(|inbound| &inbound.id));
        report!("kind", &source.kind, target.map(|inbound| &inbound.kind));
        report!(
            "listen",
            &source.listen,
            target.map(|inbound| &inbound.listen)
        );
        report!("port", &source.port, target.map(|inbound| &inbound.port));
        report!(
            "username",
            &source.username,
            target.map(|inbound| &inbound.username)
        );
        report!(
            "password",
            &source.password,
            target.map(|inbound| &inbound.password)
        );
        report!(
            "extensions",
            &source.extensions,
            target.map(|inbound| &inbound.extensions)
        );
    }
    reports
}

fn make_result(
    status: ConversionStatus,
    output: Option<EncodedOutput>,
    config: UnifiedConfig,
    diagnostics: Vec<Diagnostic>,
    input_bytes: usize,
    output_bytes: usize,
    generated_nodes: usize,
) -> ConvertResult {
    let parsed = config.nodes.len();
    let generated = output.as_ref().map(|_| generated_nodes).unwrap_or(0);
    let fields = diagnostics
        .iter()
        .filter_map(|item| {
            item.field_path.as_ref().map(|path| FieldReport {
                path: path.clone(),
                status: match item.code {
                    DiagnosticCode::ExcludedByScope => FieldStatus::ExcludedByScope,
                    DiagnosticCode::FieldUnrepresentable | DiagnosticCode::ProtocolUnsupported => {
                        FieldStatus::Unsupported
                    }
                    DiagnosticCode::FieldConflict | DiagnosticCode::MergeConflict => {
                        FieldStatus::Conflict
                    }
                    _ => FieldStatus::Unknown,
                },
                source_format: None,
                target_format: item.target,
                message: Some(item.message.clone()),
            })
        })
        .collect();
    ConvertResult {
        status,
        output,
        config,
        diagnostics: diagnostics.clone(),
        fields,
        nodes_summary: NodesSummary {
            input: parsed,
            parsed,
            generated,
            skipped: parsed.saturating_sub(generated),
        },
        statistics: ConversionStatistics {
            input_bytes,
            output_bytes,
            diagnostics: diagnostics.len(),
        },
    }
}

pub fn compare_semantics(
    before: &UnifiedConfig,
    after: &UnifiedConfig,
) -> SemanticComparisonResult {
    let before_has_non_extension_unknown = before_has_unmodeled_non_extension_semantics(before);
    let after_has_non_extension_unknown = before_has_unmodeled_non_extension_semantics(after);
    if before == after && !before_has_non_extension_unknown {
        return SemanticComparisonResult {
            result: SemanticComparison::Equivalent,
            differences: Vec::new(),
        };
    }
    let (Some(before_semantics), Some(after_semantics)) =
        (semantic_snapshot(before), semantic_snapshot(after))
    else {
        return SemanticComparisonResult {
            result: SemanticComparison::Indeterminate,
            differences: vec![
                "a reference could not be resolved while building the semantic comparison"
                    .to_owned(),
            ],
        };
    };
    let differences = semantic_snapshot_differences(&before_semantics, &after_semantics);
    if before_has_unmodeled_semantics(before) || before_has_unmodeled_semantics(after) {
        if before_has_non_extension_unknown
            || after_has_non_extension_unknown
            || !extension_payloads_equal(before, after)
        {
            return SemanticComparisonResult {
                result: SemanticComparison::Indeterminate,
                differences: vec![
                    "opaque, unresolved, or extension semantics changed and cannot be compared safely"
                        .to_owned(),
                ],
            };
        }
        return if differences.is_empty() {
            SemanticComparisonResult {
                result: SemanticComparison::NormalizedEquivalent,
                differences: vec!["opaque or extension values were preserved exactly".to_owned()],
            }
        } else {
            SemanticComparisonResult {
                result: SemanticComparison::Different,
                differences,
            }
        };
    }
    if !differences.is_empty() {
        return SemanticComparisonResult {
            result: SemanticComparison::Different,
            differences,
        };
    }

    SemanticComparisonResult {
        result: SemanticComparison::NormalizedEquivalent,
        differences: vec![
            "display labels, internal IDs, ordering, or provenance changed".to_owned(),
        ],
    }
}

fn semantic_snapshot_differences(
    before: &SemanticSnapshot,
    after: &SemanticSnapshot,
) -> Vec<String> {
    let mut differences = Vec::new();
    if before.nodes != after.nodes {
        differences.push("nodes".to_owned());
    }
    if before.policy_groups != after.policy_groups {
        differences.push("policy_groups".to_owned());
    }
    if before.rules != after.rules {
        differences.push("rules".to_owned());
    }
    if before.rule_sets != after.rule_sets {
        differences.push("rule_sets".to_owned());
    }
    if before.dns != after.dns {
        differences.push("dns".to_owned());
    }
    if before.inbounds != after.inbounds {
        differences.push("inbounds".to_owned());
    }
    if before.global != after.global {
        differences.push("global".to_owned());
    }
    differences
}

#[derive(PartialEq)]
struct SemanticSnapshot {
    nodes: Vec<Node>,
    policy_groups: Vec<crate::model::PolicyGroup>,
    rules: crate::model::RuleModel,
    rule_sets: Vec<crate::model::RuleSet>,
    dns: Option<crate::model::DnsConfig>,
    inbounds: Vec<crate::model::Inbound>,
    global: crate::model::GlobalConfig,
}

fn before_has_unmodeled_semantics(config: &UnifiedConfig) -> bool {
    has_extension_values(config) || before_has_unmodeled_non_extension_semantics(config)
}

fn before_has_unmodeled_non_extension_semantics(config: &UnifiedConfig) -> bool {
    use crate::model::{
        DnsAction, PolicyGroupKind, ProxyProtocol, RuleAction, RuleExpr, Security, TargetRef,
        Transport,
    };

    let has_unknown_ref = |reference: &TargetRef| matches!(reference, TargetRef::Unresolved(_));
    let opaque_expr = |expression: &RuleExpr| rule_expr_is_opaque(expression);
    let rule_set_refs = config
        .rule_sets
        .iter()
        .flat_map(|rule_set| [rule_set.id.as_str(), rule_set.name.as_str()])
        .collect::<std::collections::HashSet<_>>();
    let inbound_refs = config
        .inbounds
        .iter()
        .map(|inbound| inbound.id.as_str())
        .collect::<std::collections::HashSet<_>>();
    let has_unresolved_expr_ref = |expression: &RuleExpr| {
        rule_expr_has_unresolved_labels(expression, &rule_set_refs, &inbound_refs)
    };

    has_duplicate_strings(config.nodes.iter().map(|node| node.id.0.as_str()))
        || has_duplicate_strings(config.policy_groups.iter().map(|group| group.id.as_str()))
        || has_duplicate_strings(config.policy_groups.iter().map(|group| group.name.as_str()))
        || rule_set_aliases_are_ambiguous(&config.rule_sets)
        || has_duplicate_strings(config.inbounds.iter().map(|inbound| inbound.id.as_str()))
        || config.dns.as_ref().is_some_and(|dns| {
            has_duplicate_strings(dns.servers.iter().map(|server| server.id.as_str()))
        })
        || config.nodes.iter().any(|node| {
            matches!(node.protocol, ProxyProtocol::Opaque { .. })
                || matches!(node.security, Security::Opaque { .. })
                || matches!(node.transport, Transport::Opaque { .. })
                || node.dial.detour.as_ref().is_some_and(has_unknown_ref)
        })
        || config.policy_groups.iter().any(|group| {
            matches!(group.kind, PolicyGroupKind::Opaque { .. })
                || group.members.iter().any(has_unknown_ref)
                || group.default.as_ref().is_some_and(has_unknown_ref)
        })
        || config.rules.rules.iter().any(|rule| {
            opaque_expr(&rule.expression)
                || has_unresolved_expr_ref(&rule.expression)
                || matches!(rule.action, RuleAction::Opaque { .. })
                || matches!(rule.action, RuleAction::Route(ref target) if has_unknown_ref(target))
        })
        || config.rules.default.as_ref().is_some_and(|action| {
            matches!(action, RuleAction::Opaque { .. })
                || matches!(action, RuleAction::Route(target) if has_unknown_ref(target))
        })
        || config.dns.as_ref().is_some_and(|dns| {
            dns.servers
                .iter()
                .any(|server| server.detour.as_ref().is_some_and(has_unknown_ref))
                || dns.rules.iter().any(|rule| {
                    opaque_expr(&rule.expression)
                        || has_unresolved_expr_ref(&rule.expression)
                        || matches!(rule.action, DnsAction::Opaque { .. })
                })
        })
        || dependency_graph_has_cycle(config)
}

fn has_extension_values(config: &UnifiedConfig) -> bool {
    !config.extensions.is_empty()
        || config.nodes.iter().any(|node| !node.extensions.is_empty())
        || config
            .policy_groups
            .iter()
            .any(|group| !group.extensions.is_empty())
        || config
            .rules
            .rules
            .iter()
            .any(|rule| !rule.extensions.is_empty())
        || config
            .rule_sets
            .iter()
            .any(|rule_set| !rule_set.extensions.is_empty())
        || config.dns.as_ref().is_some_and(|dns| {
            !dns.extensions.is_empty()
                || dns
                    .servers
                    .iter()
                    .any(|server| !server.extensions.is_empty())
                || dns.rules.iter().any(|rule| !rule.extensions.is_empty())
        })
        || config
            .inbounds
            .iter()
            .any(|inbound| !inbound.extensions.is_empty())
        || !config.global.extensions.is_empty()
}

fn extension_payloads_equal(before: &UnifiedConfig, after: &UnifiedConfig) -> bool {
    fn payload(config: &UnifiedConfig) -> Option<Value> {
        let dns = config.dns.as_ref().map(|dns| {
            (
                &dns.extensions,
                dns.servers
                    .iter()
                    .map(|server| &server.extensions)
                    .collect::<Vec<_>>(),
                dns.rules
                    .iter()
                    .map(|rule| &rule.extensions)
                    .collect::<Vec<_>>(),
            )
        });
        serde_json::to_value((
            &config.extensions,
            config
                .nodes
                .iter()
                .map(|node| &node.extensions)
                .collect::<Vec<_>>(),
            config
                .policy_groups
                .iter()
                .map(|group| &group.extensions)
                .collect::<Vec<_>>(),
            config
                .rules
                .rules
                .iter()
                .map(|rule| &rule.extensions)
                .collect::<Vec<_>>(),
            config
                .rule_sets
                .iter()
                .map(|rule_set| &rule_set.extensions)
                .collect::<Vec<_>>(),
            dns,
            config
                .inbounds
                .iter()
                .map(|inbound| &inbound.extensions)
                .collect::<Vec<_>>(),
            &config.global.extensions,
        ))
        .ok()
    }
    payload(before) == payload(after)
}

fn has_duplicate_strings<'a>(values: impl IntoIterator<Item = &'a str>) -> bool {
    let mut seen = std::collections::HashSet::new();
    values.into_iter().any(|value| !seen.insert(value))
}

fn rule_set_aliases_are_ambiguous(rule_sets: &[crate::model::RuleSet]) -> bool {
    let mut seen = std::collections::HashSet::new();
    rule_sets.iter().any(|rule_set| {
        !seen.insert(rule_set.id.as_str())
            || rule_set.name != rule_set.id && !seen.insert(rule_set.name.as_str())
    })
}

fn rule_expr_has_unresolved_labels(
    expression: &crate::model::RuleExpr,
    rule_set_refs: &std::collections::HashSet<&str>,
    inbound_refs: &std::collections::HashSet<&str>,
) -> bool {
    use crate::model::{Matcher, RuleExpr};
    match expression {
        RuleExpr::Opaque { .. } => true,
        RuleExpr::All(expressions) | RuleExpr::Any(expressions) => expressions
            .iter()
            .any(|expr| rule_expr_has_unresolved_labels(expr, rule_set_refs, inbound_refs)),
        RuleExpr::Not(expression) => {
            rule_expr_has_unresolved_labels(expression, rule_set_refs, inbound_refs)
        }
        RuleExpr::Match(Matcher::RuleSet(references)) => references
            .iter()
            .any(|reference| !rule_set_refs.contains(reference.as_str())),
        RuleExpr::Match(Matcher::Inbound(references)) => references
            .iter()
            .any(|reference| !inbound_refs.contains(reference.as_str())),
        RuleExpr::Match(_) => false,
    }
}

fn rule_references_inbound_ids(
    rule: &crate::model::Rule,
    inbound_ids: &std::collections::HashSet<String>,
) -> bool {
    use crate::model::{Matcher, RuleExpr};
    fn expression_references(
        expression: &RuleExpr,
        inbound_ids: &std::collections::HashSet<String>,
    ) -> bool {
        match expression {
            RuleExpr::Match(Matcher::Inbound(references)) => references
                .iter()
                .any(|reference| inbound_ids.contains(reference)),
            RuleExpr::All(expressions) | RuleExpr::Any(expressions) => expressions
                .iter()
                .any(|item| expression_references(item, inbound_ids)),
            RuleExpr::Not(expression) => expression_references(expression, inbound_ids),
            RuleExpr::Match(_) | RuleExpr::Opaque { .. } => false,
        }
    }
    expression_references(&rule.expression, inbound_ids)
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
enum DependencyKey {
    Node(crate::model::NodeId),
    Group(String),
}

fn dependency_graph(
    config: &UnifiedConfig,
    include_groups: bool,
) -> std::collections::HashMap<DependencyKey, Vec<DependencyKey>> {
    use crate::model::TargetRef;

    let mut graph = std::collections::HashMap::<DependencyKey, Vec<DependencyKey>>::new();
    for node in &config.nodes {
        graph
            .entry(DependencyKey::Node(node.id.clone()))
            .or_default();
    }
    if include_groups {
        for group in &config.policy_groups {
            graph
                .entry(DependencyKey::Group(group.id.clone()))
                .or_default();
        }
    }
    for node in &config.nodes {
        let source = DependencyKey::Node(node.id.clone());
        if let Some(target) = &node.dial.detour {
            let target = match target {
                TargetRef::Node(id) => Some(DependencyKey::Node(id.clone())),
                TargetRef::Group(id) => Some(DependencyKey::Group(id.clone())),
                TargetRef::Builtin(_) | TargetRef::Unresolved(_) | TargetRef::External(_) => None,
            };
            if let Some(target) = target.filter(|target| graph.contains_key(target)) {
                graph.entry(source).or_default().push(target);
            }
        }
    }
    if include_groups {
        for group in &config.policy_groups {
            let source = DependencyKey::Group(group.id.clone());
            for reference in group.members.iter().chain(group.default.iter()) {
                let target = match reference {
                    TargetRef::Node(id) => Some(DependencyKey::Node(id.clone())),
                    TargetRef::Group(id) => Some(DependencyKey::Group(id.clone())),
                    TargetRef::Builtin(_) | TargetRef::Unresolved(_) | TargetRef::External(_) => {
                        None
                    }
                };
                if let Some(target) = target.filter(|target| graph.contains_key(target)) {
                    graph.entry(source.clone()).or_default().push(target);
                }
            }
        }
    }
    graph
}

fn dependency_cycle_entities(
    config: &UnifiedConfig,
    include_groups: bool,
) -> std::collections::HashSet<DependencyKey> {
    let graph = dependency_graph(config, include_groups);
    let mut state = std::collections::HashMap::<DependencyKey, u8>::new();
    let mut cyclic = std::collections::HashSet::new();
    for start in graph.keys() {
        if state.contains_key(start) {
            continue;
        }
        let mut stack = vec![(start.clone(), 0usize)];
        let mut path = vec![start.clone()];
        let mut positions = std::collections::HashMap::from([(start.clone(), 0usize)]);
        state.insert(start.clone(), 1);
        while let Some((current, edge_index)) = stack.last_mut() {
            let edges = graph.get(current).map(Vec::as_slice).unwrap_or_default();
            if *edge_index < edges.len() {
                let next = edges[*edge_index].clone();
                *edge_index += 1;
                match state.get(&next).copied().unwrap_or_default() {
                    0 => {
                        state.insert(next.clone(), 1);
                        positions.insert(next.clone(), path.len());
                        path.push(next.clone());
                        stack.push((next, 0));
                    }
                    1 => {
                        if let Some(position) = positions.get(&next) {
                            cyclic.extend(path[*position..].iter().cloned());
                        }
                    }
                    _ => {}
                }
            } else {
                let Some((finished, _)) = stack.pop() else {
                    break;
                };
                path.pop();
                positions.remove(&finished);
                state.insert(finished, 2);
            }
        }
    }
    cyclic
}

fn dependency_cycle_entities_for_target(
    config: &UnifiedConfig,
    target: &TargetSpec,
) -> std::collections::HashSet<DependencyKey> {
    let include_groups = matches!(
        target.scope,
        ConversionScope::Outbounds | ConversionScope::Profile
    ) && matches!(target.format, Format::SingBox | Format::Mihomo);
    dependency_cycle_entities(config, include_groups)
}

fn dependency_cycle_diagnostics(
    entities: &std::collections::HashSet<DependencyKey>,
    target: Format,
) -> Vec<Diagnostic> {
    let mut entities = entities.iter().collect::<Vec<_>>();
    entities.sort();
    entities
        .into_iter()
        .map(|entity| match entity {
            DependencyKey::Node(id) => Diagnostic::new(
                DiagnosticCode::DependencyCycle,
                Severity::Warning,
                DiagnosticStage::Audit,
                "The node participates in a dependency cycle and cannot be emitted safely.",
            )
            .at_node(id.clone())
            .at_field("node.dial.detour")
            .for_target(target),
            DependencyKey::Group(id) => Diagnostic::new(
                DiagnosticCode::DependencyCycle,
                Severity::Warning,
                DiagnosticStage::Audit,
                "The policy group participates in a dependency cycle and cannot be emitted safely.",
            )
            .at_field(format!("policy_groups.{id}"))
            .for_target(target),
        })
        .collect()
}

fn dependency_graph_has_cycle(config: &UnifiedConfig) -> bool {
    !dependency_cycle_entities(config, true).is_empty()
}

fn rule_expr_is_opaque(expression: &crate::model::RuleExpr) -> bool {
    use crate::model::RuleExpr;
    match expression {
        RuleExpr::Opaque { .. } => true,
        RuleExpr::All(expressions) | RuleExpr::Any(expressions) => {
            expressions.iter().any(rule_expr_is_opaque)
        }
        RuleExpr::Not(expression) => rule_expr_is_opaque(expression),
        RuleExpr::Match(_) => false,
    }
}

fn semantic_snapshot(config: &UnifiedConfig) -> Option<SemanticSnapshot> {
    let lookup = SemanticLookup::new(config);
    let rule_set_keys = config
        .rule_sets
        .iter()
        .flat_map(|rule_set| {
            let key = format!(
                "{}:{}",
                rule_set.kind,
                rule_set.source.as_deref().unwrap_or_default()
            );
            [
                (rule_set.id.clone(), key.clone()),
                (rule_set.name.clone(), key),
            ]
        })
        .collect::<std::collections::HashMap<_, _>>();
    let inbound_keys = config
        .inbounds
        .iter()
        .map(|inbound| {
            (
                inbound.id.clone(),
                format!(
                    "{:?}",
                    (
                        &inbound.kind,
                        &inbound.listen,
                        inbound.port,
                        &inbound.username,
                        &inbound.password
                    )
                ),
            )
        })
        .collect::<std::collections::HashMap<_, _>>();

    let mut nodes = Vec::with_capacity(config.nodes.len());
    for node in &config.nodes {
        let mut node = node.clone();
        node.id = crate::model::NodeId(format!(
            "semantic-node:{}",
            semantic_node_key(&node.id, &lookup, &mut Vec::new())?
        ));
        node.name.clear();
        node.aliases.clear();
        node.provenance.clear();
        node.dial.detour = normalize_optional_target_ref(&node.dial.detour, &lookup)?;
        nodes.push(node);
    }
    nodes.sort_by(|left, right| left.id.cmp(&right.id));

    let mut policy_groups = Vec::with_capacity(config.policy_groups.len());
    for group in &config.policy_groups {
        let mut group = group.clone();
        group.id = format!("semantic-group:{}", group.name);
        group.provenance.clear();
        group.members = group
            .members
            .iter()
            .map(|reference| semantic_target_ref(reference, &lookup))
            .collect::<Option<Vec<_>>>()?;
        group.default = normalize_optional_target_ref(&group.default, &lookup)?;
        policy_groups.push(group);
    }
    policy_groups.sort_by(|left, right| left.name.cmp(&right.name));

    let mut rules = config.rules.clone();
    for rule in &mut rules.rules {
        rule.id.clear();
        rule.provenance.clear();
        normalize_rule_action(&mut rule.action, &lookup)?;
        normalize_rule_expr(&mut rule.expression, &rule_set_keys, &inbound_keys);
    }
    if let Some(action) = &mut rules.default {
        normalize_rule_action(action, &lookup)?;
    }

    let mut rule_sets = config.rule_sets.clone();
    for rule_set in &mut rule_sets {
        rule_set.id.clear();
    }
    rule_sets.sort_by(|left, right| left.name.cmp(&right.name));

    let dns = match &config.dns {
        Some(dns) => Some(normalize_dns(dns, &lookup, &rule_set_keys, &inbound_keys)?),
        None => None,
    };

    let mut inbounds = config.inbounds.clone();
    for inbound in &mut inbounds {
        inbound.id.clear();
        inbound.provenance.clear();
    }
    inbounds.sort_by(|left, right| {
        (&left.kind, &left.listen, left.port).cmp(&(&right.kind, &right.listen, right.port))
    });

    Some(SemanticSnapshot {
        nodes,
        policy_groups,
        rules,
        rule_sets,
        dns,
        inbounds,
        global: config.global.clone(),
    })
}

struct SemanticLookup<'a> {
    nodes: std::collections::HashMap<crate::model::NodeId, &'a Node>,
    groups: std::collections::HashMap<&'a str, &'a crate::model::PolicyGroup>,
}

impl<'a> SemanticLookup<'a> {
    fn new(config: &'a UnifiedConfig) -> Self {
        Self {
            nodes: config
                .nodes
                .iter()
                .map(|node| (node.id.clone(), node))
                .collect(),
            groups: config
                .policy_groups
                .iter()
                .map(|group| (group.id.as_str(), group))
                .collect(),
        }
    }
}

fn semantic_node_key(
    id: &crate::model::NodeId,
    lookup: &SemanticLookup<'_>,
    active: &mut Vec<crate::model::NodeId>,
) -> Option<String> {
    use crate::model::TargetRef;

    if active.contains(id) || active.len() >= 64 {
        return None;
    }
    let node = lookup.nodes.get(id)?;
    active.push(id.clone());
    let detour = match &node.dial.detour {
        Some(TargetRef::Node(target)) => semantic_node_key(target, lookup, active)?,
        Some(TargetRef::Group(target)) => lookup
            .groups
            .get(target.as_str())
            .map(|group| format!("group:{}", group.name))?,
        Some(TargetRef::Builtin(target)) => format!("builtin:{target}"),
        Some(TargetRef::Unresolved(_) | TargetRef::External(_)) => return None,
        None => "none".to_owned(),
    };
    active.pop();
    Some(format!(
        "{:?}",
        (
            &node.server,
            node.port,
            &node.protocol,
            &node.transport,
            &node.security,
            node.dial.tcp_fast_open,
            node.dial.udp,
            &node.dial.interface,
            detour
        )
    ))
}

fn semantic_target_ref(
    reference: &crate::model::TargetRef,
    lookup: &SemanticLookup<'_>,
) -> Option<crate::model::TargetRef> {
    use crate::model::{NodeId, TargetRef};
    match reference {
        TargetRef::Node(id) => Some(TargetRef::Node(NodeId(format!(
            "semantic-node:{}",
            semantic_node_key(id, lookup, &mut Vec::new())?
        )))),
        TargetRef::Group(id) => lookup
            .groups
            .get(id.as_str())
            .map(|group| TargetRef::Group(format!("semantic-group:{}", group.name))),
        TargetRef::Builtin(_) => Some(reference.clone()),
        TargetRef::External(name) => Some(TargetRef::External(name.clone())),
        TargetRef::Unresolved(_) => None,
    }
}

fn normalize_optional_target_ref(
    reference: &Option<crate::model::TargetRef>,
    lookup: &SemanticLookup<'_>,
) -> Option<Option<crate::model::TargetRef>> {
    match reference {
        Some(reference) => Some(Some(semantic_target_ref(reference, lookup)?)),
        None => Some(None),
    }
}

fn normalize_rule_action(
    action: &mut crate::model::RuleAction,
    lookup: &SemanticLookup<'_>,
) -> Option<()> {
    if let crate::model::RuleAction::Route(reference) = action {
        *reference = semantic_target_ref(reference, lookup)?;
    }
    Some(())
}

fn normalize_rule_expr(
    expression: &mut crate::model::RuleExpr,
    rule_set_keys: &std::collections::HashMap<String, String>,
    inbound_keys: &std::collections::HashMap<String, String>,
) {
    use crate::model::{Matcher, RuleExpr};
    match expression {
        RuleExpr::Match(Matcher::RuleSet(references)) => {
            for reference in references {
                if let Some(key) = rule_set_keys.get(reference) {
                    *reference = format!("semantic-ruleset:{key}");
                }
            }
        }
        RuleExpr::Match(Matcher::Inbound(references)) => {
            for reference in references {
                if let Some(key) = inbound_keys.get(reference) {
                    *reference = format!("semantic-inbound:{key}");
                }
            }
        }
        RuleExpr::All(expressions) | RuleExpr::Any(expressions) => {
            for expression in expressions {
                normalize_rule_expr(expression, rule_set_keys, inbound_keys);
            }
        }
        RuleExpr::Not(expression) => {
            normalize_rule_expr(expression, rule_set_keys, inbound_keys);
        }
        RuleExpr::Match(_) | RuleExpr::Opaque { .. } => {}
    }
}

fn normalize_dns(
    dns: &crate::model::DnsConfig,
    lookup: &SemanticLookup<'_>,
    rule_set_keys: &std::collections::HashMap<String, String>,
    inbound_keys: &std::collections::HashMap<String, String>,
) -> Option<crate::model::DnsConfig> {
    use crate::model::DnsAction;

    let server_keys = dns
        .servers
        .iter()
        .map(|server| {
            let detour = normalize_optional_target_ref(&server.detour, lookup)?;
            Some((
                server.id.clone(),
                format!("{:?}", (&server.address, detour)),
            ))
        })
        .collect::<Option<std::collections::HashMap<_, _>>>()?;

    let mut normalized = dns.clone();
    for server in &mut normalized.servers {
        server.id = format!("semantic-dns:{}", server_keys.get(&server.id)?);
        server.detour = normalize_optional_target_ref(&server.detour, lookup)?;
    }
    if let Some(server) = &mut normalized.final_server {
        *server = format!("semantic-dns:{}", server_keys.get(server)?);
    }
    if let Some(servers) = &mut normalized.default_servers {
        for server in servers {
            *server = format!("semantic-dns:{}", server_keys.get(server)?);
        }
    }
    for rule in &mut normalized.rules {
        normalize_rule_expr(&mut rule.expression, rule_set_keys, inbound_keys);
        if let DnsAction::UseServer(server) = &mut rule.action {
            *server = format!("semantic-dns:{}", server_keys.get(server)?);
        }
        rule.provenance.clear();
    }
    Some(normalized)
}

pub fn roundtrip(
    input: &str,
    target: &TargetSpec,
    options: &ConvertOptions,
) -> Result<RoundtripResult, XformError> {
    let conversion = convert(input, target, options)?;
    let Some(output) = &conversion.output else {
        return Ok(RoundtripResult {
            conversion,
            comparison: None,
        });
    };
    let reparsed = parse_fragment(
        &output.text,
        &ParseOptions {
            format_hint: Some(target.format),
            ..options.parse.clone()
        },
    )?;
    let merged = merge(
        &[ConfigLayer::from(reparsed.partial)],
        &MergePolicy::default(),
    )?;
    let expected =
        roundtrip_expected_projection(&conversion.config, target, &conversion.diagnostics);
    let mut actual_config = merged.config;
    if target.scope == ConversionScope::Fragment {
        externalize_fragment_route_refs(&mut actual_config);
    }
    let actual = audit_scope_projection(&actual_config, target.scope);
    let comparison = compare_semantics(&expected, &actual);
    Ok(RoundtripResult {
        conversion,
        comparison: Some(comparison),
    })
}

fn roundtrip_expected_projection(
    config: &UnifiedConfig,
    target: &TargetSpec,
    diagnostics: &[Diagnostic],
) -> UnifiedConfig {
    let source_is_sing_box = !config.provenance.is_empty()
        && config
            .provenance
            .iter()
            .all(|source| source.format == Format::SingBox);
    let mut expected = audit_scope_projection(config, target.scope);
    if diagnostics.iter().any(|diagnostic| {
        diagnostic.stage == DiagnosticStage::Plan
            && diagnostic.field_path.as_deref() == Some("dns.default_servers")
    }) {
        expected.dns = None;
    }
    normalize_dns_target_representation(&mut expected, target, source_is_sing_box);
    if target.scope == ConversionScope::Profile && target.format == Format::Mihomo {
        // Mihomo expresses the default DNS server set through `nameserver`; it has
        // no separate `final_server` reference in the shared DNS model.
        if let Some(dns) = &mut expected.dns {
            dns.final_server = None;
        }
    }
    if target.scope == ConversionScope::Fragment {
        expected
            .extensions
            .retain(|field| field.format == target.format);
        let mut index = 0usize;
        expected.rules.rules.retain(|_| {
            let path = format!("rules[{index}]");
            index += 1;
            !diagnostics.iter().any(|diagnostic| {
                diagnostic.stage == DiagnosticStage::Plan
                    && diagnostic.field_path.as_deref() == Some(path.as_str())
                    && matches!(diagnostic.severity, Severity::Warning | Severity::Error)
            })
        });
        if diagnostics.iter().any(|diagnostic| {
            diagnostic.stage == DiagnosticStage::Plan
                && diagnostic.field_path.as_deref() == Some("rules.default")
                && matches!(diagnostic.severity, Severity::Warning | Severity::Error)
        }) {
            expected.rules.default = None;
        }
    }
    expected.nodes.retain(|node| {
        !diagnostics.iter().any(|diagnostic| {
            diagnostic.node_id.as_ref() == Some(&node.id)
                && matches!(
                    diagnostic.code,
                    DiagnosticCode::ProtocolUnsupported
                        | DiagnosticCode::TransportUnsupported
                        | DiagnosticCode::FieldUnrepresentable
                        | DiagnosticCode::SecuritySemanticLoss
                        | DiagnosticCode::ReferenceDangling
                        | DiagnosticCode::ReferenceAmbiguous
                        | DiagnosticCode::DependencyCycle
                )
                && matches!(diagnostic.severity, Severity::Warning | Severity::Error)
        })
    });
    if !matches!(
        target.scope,
        ConversionScope::Outbounds | ConversionScope::Profile
    ) || !matches!(target.format, Format::SingBox | Format::Mihomo)
    {
        expected.policy_groups.clear();
    } else {
        expected.policy_groups.retain(|group| {
            let path_prefix = format!("policy_groups.{}.", group.id);
            let path_exact = format!("policy_groups.{}", group.id);
            !diagnostics.iter().any(|diagnostic| {
                diagnostic
                    .field_path
                    .as_deref()
                    .is_some_and(|path| path == path_exact || path.starts_with(&path_prefix))
                    && matches!(diagnostic.severity, Severity::Warning | Severity::Error)
            })
        });
    }
    expected
}

fn normalize_dns_target_representation(
    config: &mut UnifiedConfig,
    target: &TargetSpec,
    source_is_sing_box: bool,
) {
    if target.scope != ConversionScope::Profile {
        return;
    }
    let Some(dns) = config.dns.as_mut() else {
        return;
    };
    match target.format {
        Format::Mihomo => {
            if dns.default_servers.is_none() {
                if let Some(final_server) = dns.final_server.clone() {
                    dns.default_servers = Some(vec![final_server]);
                } else if source_is_sing_box {
                    dns.default_servers = Some(
                        dns.servers
                            .first()
                            .map(|server| server.id.clone())
                            .into_iter()
                            .collect(),
                    );
                }
            }
            dns.final_server = None;
        }
        Format::SingBox => {
            let default_server = dns
                .default_servers
                .as_ref()
                .filter(|servers| servers.len() == 1)
                .and_then(|servers| servers.first())
                .cloned();
            if let Some(default_server) = default_server {
                if dns.final_server.is_none() {
                    dns.final_server = Some(default_server);
                }
                dns.default_servers = None;
            }
        }
        Format::Uri | Format::Xray => {}
    }
}

pub fn validate(config: &UnifiedConfig) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for node in &config.nodes {
        if node.server.is_empty() || node.port == 0 {
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::InvalidField,
                    Severity::Error,
                    DiagnosticStage::Audit,
                    "A node has an empty server or zero port.",
                )
                .at_node(node.id.clone()),
            );
        }
        if let Some(crate::model::TargetRef::Unresolved(reference)) = &node.dial.detour {
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::ReferenceDangling,
                    Severity::Warning,
                    DiagnosticStage::Audit,
                    "A node detour remains unresolved.",
                )
                .at_node(node.id.clone())
                .at_field(format!("dial.detour:{reference}")),
            );
        }
    }
    cap_diagnostics(&mut diagnostics);
    diagnostics
}

pub fn analyze(config: &UnifiedConfig, target: &TargetSpec) -> Vec<Diagnostic> {
    if target.scope == ConversionScope::Profile {
        return match generate(
            config,
            target,
            &ConvertOptions {
                mode: ConversionMode::BestEffort,
                ..ConvertOptions::default()
            },
        ) {
            Ok(result) => result.diagnostics,
            Err(error) => vec![
                Diagnostic::new(
                    error.code(),
                    Severity::Error,
                    DiagnosticStage::Plan,
                    "The profile could not be analyzed by the selected adapter.",
                )
                .for_target(target.format),
            ],
        };
    }
    if target.scope == ConversionScope::Fragment
        && matches!(
            target.format,
            Format::Mihomo | Format::Xray | Format::SingBox
        )
    {
        let mut diagnostics = Vec::new();
        if target.version.is_some() {
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::CoreCapabilityUnknown,
                    Severity::Warning,
                    DiagnosticStage::Plan,
                    "Routing rule syntax has not been verified against the requested core version.",
                )
                .for_target(target.format),
            );
        }
        if target.client.is_some() {
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::ClientCapabilityUnknown,
                    Severity::Warning,
                    DiagnosticStage::Plan,
                    "Routing rule import has not been verified against the requested client version.",
                )
                .for_target(target.format),
            );
        }
        if !target.build_features.is_empty() {
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::CoreCapabilityUnknown,
                    Severity::Warning,
                    DiagnosticStage::Plan,
                    "Build-feature compatibility has not been verified in the Rust migration.",
                )
                .for_target(target.format),
            );
        }
        let context = EncodeContext {
            target: target.clone(),
            max_output_bytes: 4 * 1024 * 1024,
        };
        if formats::encode(target.format, config, &context).is_err() {
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::FieldUnrepresentable,
                    Severity::Warning,
                    DiagnosticStage::Plan,
                    "One or more rules use syntax outside the supported routing fragment subset.",
                )
                .for_target(target.format)
                .at_field("rules"),
            );
        }
        cap_generation_diagnostics(&mut diagnostics, target.format);
        return diagnostics;
    }
    let mut diagnostics = validate(config);
    if !matches!(
        target.scope,
        ConversionScope::Nodes | ConversionScope::Outbounds | ConversionScope::Profile
    ) {
        diagnostics.push(
            Diagnostic::new(
                DiagnosticCode::ProtocolUnsupported,
                Severity::Error,
                DiagnosticStage::Plan,
                "Rust migration currently analyzes node and outbound scopes only.",
            )
            .for_target(target.format),
        );
        cap_generation_diagnostics(&mut diagnostics, target.format);
        return diagnostics;
    }
    if target.version.is_some() {
        diagnostics.push(
            Diagnostic::new(
                DiagnosticCode::CoreCapabilityUnknown,
                Severity::Warning,
                DiagnosticStage::Plan,
                "Rust version-specific capability rules have not been migrated; this target version is not verified.",
            )
            .for_target(target.format),
        );
    }
    if target.client.is_some() {
        diagnostics.push(
            Diagnostic::new(
                DiagnosticCode::ClientCapabilityUnknown,
                Severity::Warning,
                DiagnosticStage::Plan,
                "Rust client compatibility evidence has not been migrated; this client target is not verified.",
            )
            .for_target(target.format),
        );
    }
    let reference_index = ReferenceIndex::new(config);
    for node in &config.nodes {
        if let Some((code, field, message)) =
            node_issue(node, target.format, target.scope, &reference_index)
        {
            diagnostics.push(
                Diagnostic::new(code, Severity::Warning, DiagnosticStage::Audit, message)
                    .at_node(node.id.clone())
                    .at_field(field)
                    .for_target(target.format),
            );
        }
    }
    diagnostics.extend(dependency_cycle_diagnostics(
        &dependency_cycle_entities_for_target(config, target),
        target.format,
    ));
    if matches!(
        target.scope,
        ConversionScope::Outbounds | ConversionScope::Profile
    ) {
        if !matches!(target.format, Format::SingBox | Format::Mihomo)
            && !config.policy_groups.is_empty()
        {
            let mut diagnostic = Diagnostic::new(
                DiagnosticCode::FieldUnrepresentable,
                Severity::Warning,
                DiagnosticStage::Plan,
                "This format cannot express policy groups in the selected outbound scope.",
            )
            .for_target(target.format);
            diagnostic.field_path = Some("policy_groups".to_owned());
            diagnostics.push(diagnostic);
        } else {
            for group in &config.policy_groups {
                if let Some((code, path, message)) =
                    group_issue(group, target.format, &reference_index)
                {
                    diagnostics.push(
                        Diagnostic::new(code, Severity::Warning, DiagnosticStage::Audit, message)
                            .at_field(path)
                            .for_target(target.format),
                    );
                }
            }
        }
    } else if !config.policy_groups.is_empty() {
        let mut diagnostic = Diagnostic::new(
            DiagnosticCode::ExcludedByScope,
            Severity::Info,
            DiagnosticStage::Plan,
            "Policy groups are outside the selected nodes scope and are excluded.",
        )
        .for_target(target.format);
        diagnostic.field_path = Some("policy_groups".to_owned());
        diagnostics.push(diagnostic);
    }
    if matches!(
        target.scope,
        ConversionScope::Nodes | ConversionScope::Outbounds
    ) && (!config.rules.rules.is_empty() || config.rules.default.is_some())
    {
        let mut diagnostic = Diagnostic::new(
            DiagnosticCode::ExcludedByScope,
            Severity::Info,
            DiagnosticStage::Plan,
            "Rules are outside the selected node/outbound scope and are excluded.",
        )
        .for_target(target.format);
        diagnostic.field_path = Some("rules".to_owned());
        diagnostics.push(diagnostic);
    }
    if matches!(
        target.scope,
        ConversionScope::Nodes | ConversionScope::Outbounds
    ) {
        for (present, path) in [
            (config.dns.is_some(), "dns"),
            (!config.inbounds.is_empty(), "inbounds"),
            (!config.rule_sets.is_empty(), "rule_sets"),
            (config.global != Default::default(), "global"),
            (!config.extensions.is_empty(), "profile.extensions"),
        ] {
            if present {
                let mut diagnostic = Diagnostic::new(
                DiagnosticCode::ExcludedByScope,
                Severity::Info,
                DiagnosticStage::Plan,
                "This configuration section is outside the selected node/outbound scope and is excluded.",
            )
            .for_target(target.format);
                diagnostic.field_path = Some(path.to_owned());
                diagnostics.push(diagnostic);
            }
        }
    }
    cap_generation_diagnostics(&mut diagnostics, target.format);
    diagnostics
}

pub fn get_supported_formats() -> Vec<Format> {
    Format::ALL.to_vec()
}

struct ReferenceIndex {
    nodes: std::collections::HashMap<crate::model::NodeId, usize>,
    groups: std::collections::HashMap<String, usize>,
    node_names: std::collections::HashMap<String, usize>,
    group_names: std::collections::HashMap<String, usize>,
}

impl ReferenceIndex {
    fn new(config: &UnifiedConfig) -> Self {
        let mut index = Self {
            nodes: std::collections::HashMap::with_capacity(config.nodes.len()),
            groups: std::collections::HashMap::with_capacity(config.policy_groups.len()),
            node_names: std::collections::HashMap::with_capacity(config.nodes.len()),
            group_names: std::collections::HashMap::with_capacity(config.policy_groups.len()),
        };
        for node in &config.nodes {
            *index.nodes.entry(node.id.clone()).or_default() += 1;
            *index.node_names.entry(node.name.clone()).or_default() += 1;
        }
        for group in &config.policy_groups {
            *index.groups.entry(group.id.clone()).or_default() += 1;
            *index.group_names.entry(group.name.clone()).or_default() += 1;
        }
        index
    }

    fn exists(&self, reference: &crate::model::TargetRef) -> bool {
        use crate::model::TargetRef;
        match reference {
            TargetRef::Node(id) => self.nodes.contains_key(id),
            TargetRef::Group(id) => self.groups.contains_key(id),
            TargetRef::Builtin(_) => true,
            TargetRef::Unresolved(_) | TargetRef::External(_) => false,
        }
    }

    fn node_name_is_ambiguous(&self, name: &str) -> bool {
        self.node_names.get(name).copied().unwrap_or_default() > 1
    }

    fn node_id_is_ambiguous(&self, id: &crate::model::NodeId) -> bool {
        self.nodes.get(id).copied().unwrap_or_default() > 1
    }

    fn group_name_is_ambiguous(&self, name: &str) -> bool {
        self.group_names.get(name).copied().unwrap_or_default() > 1
    }

    fn group_id_is_ambiguous(&self, id: &str) -> bool {
        self.groups.get(id).copied().unwrap_or_default() > 1
    }
}

fn node_issue(
    node: &Node,
    target: Format,
    scope: ConversionScope,
    references: &ReferenceIndex,
) -> Option<(DiagnosticCode, &'static str, &'static str)> {
    use crate::model::{ProxyProtocol as Protocol, Security, Transport};

    if references.node_id_is_ambiguous(&node.id) {
        return Some((
            DiagnosticCode::ReferenceAmbiguous,
            "node.id",
            "Multiple nodes use the same internal identity, so references cannot be resolved safely.",
        ));
    }
    if references.node_name_is_ambiguous(&node.name) {
        return Some((
            DiagnosticCode::ReferenceAmbiguous,
            "node.name",
            "Another node uses the same label, so stable references cannot be generated.",
        ));
    }
    if !node.extensions.is_empty()
        && (target == Format::Uri
            || node.provenance.is_empty()
            || !node.provenance.iter().all(|source| source.format == target))
    {
        return Some((
            DiagnosticCode::FieldUnrepresentable,
            "node.extensions",
            "Unmodeled node fields can only be emitted by their original format adapter.",
        ));
    }
    let protocol_supported = match target {
        Format::Uri | Format::SingBox | Format::Mihomo => {
            !matches!(node.protocol, Protocol::Opaque { .. })
        }
        Format::Xray => matches!(
            node.protocol,
            Protocol::Shadowsocks { .. }
                | Protocol::Vmess { .. }
                | Protocol::Vless { .. }
                | Protocol::Trojan { .. }
                | Protocol::Socks { .. }
                | Protocol::Http { .. }
        ),
    };
    if !protocol_supported {
        return Some((
            DiagnosticCode::ProtocolUnsupported,
            "node.protocol",
            "The target adapter has no verified encoder for this protocol.",
        ));
    }
    match &node.security {
        Security::Opaque { .. } => {
            return Some((
                DiagnosticCode::SecuritySemanticLoss,
                "node.security",
                "The source security fields were not understood and cannot be emitted safely.",
            ));
        }
        Security::Tls(tls) => {
            let unsupported = match target {
                Format::Uri => false,
                Format::Xray => tls.ech.is_some() || tls.verify_name.is_some(),
                Format::SingBox => tls.certificate_sha256.is_some() || tls.verify_name.is_some(),
                Format::Mihomo => {
                    tls.certificate_sha256.is_some()
                        || tls.verify_name.is_some()
                        || tls.ech.is_some()
                }
            };
            if unsupported {
                return Some((
                    DiagnosticCode::SecuritySemanticLoss,
                    "node.security",
                    "The target cannot represent one or more certificate or ECH settings without changing their meaning.",
                ));
            }
        }
        Security::None | Security::Reality(_) => {}
    }
    let transport_supported = match (&node.transport, target) {
        (Transport::Tcp, _) => true,
        (
            Transport::WebSocket {
                headers,
                early_data,
                ..
            },
            Format::SingBox,
        ) => headers.keys().all(|key| key.eq_ignore_ascii_case("host")) && early_data.is_none(),
        (Transport::WebSocket { headers, .. }, Format::Xray) => {
            headers.keys().all(|key| key.eq_ignore_ascii_case("host"))
        }
        (Transport::WebSocket { .. }, _) => true,
        (Transport::Grpc { .. }, _) => true,
        (Transport::Http { extra, .. }, Format::SingBox) => extra.as_ref().is_none_or(|value| {
            value.as_object().is_none_or(|map| {
                map.keys()
                    .all(|key| matches!(key.as_str(), "type" | "path" | "host" | "headers"))
            })
        }),
        (Transport::Http { extra, .. }, Format::Uri) => extra.is_none(),
        (Transport::Http { extra, .. }, Format::Mihomo) => extra.as_ref().is_none_or(|value| {
            value.as_object().is_none_or(|map| {
                map.keys()
                    .all(|key| matches!(key.as_str(), "path" | "host" | "mode"))
            })
        }),
        (Transport::Http { .. }, Format::Xray) => true,
        (Transport::HttpUpgrade { .. }, _) => true,
        _ => false,
    };
    if !transport_supported {
        return Some((
            DiagnosticCode::TransportUnsupported,
            "node.transport",
            "The target transport projection would omit one or more configured transport fields.",
        ));
    }
    if let Some(detour) = &node.dial.detour {
        if matches!(target, Format::Uri | Format::Xray)
            || !reference_encodable(detour)
            || !references.exists(detour)
            || scope == ConversionScope::Nodes
                && matches!(detour, crate::model::TargetRef::Group(_))
        {
            return Some((
                DiagnosticCode::FieldUnrepresentable,
                "node.dial.detour",
                "This target cannot preserve or resolve the configured detour reference.",
            ));
        }
    }
    let has_dial = node.dial.tcp_fast_open.is_some()
        || node.dial.udp.is_some()
        || node.dial.interface.is_some();
    if has_dial && !matches!(target, Format::Mihomo) {
        return Some((
            DiagnosticCode::FieldUnrepresentable,
            "node.dial",
            "This target cannot preserve all configured dial options.",
        ));
    }
    None
}

fn group_issue(
    group: &crate::model::PolicyGroup,
    target: Format,
    references: &ReferenceIndex,
) -> Option<(DiagnosticCode, String, &'static str)> {
    if references.group_id_is_ambiguous(&group.id) {
        return Some((
            DiagnosticCode::ReferenceAmbiguous,
            format!("policy_groups.{}.id", group.id),
            "Multiple policy groups use the same internal identity, so references cannot be resolved safely.",
        ));
    }
    if references.group_name_is_ambiguous(&group.name) {
        return Some((
            DiagnosticCode::ReferenceAmbiguous,
            format!("policy_groups.{}.name", group.id),
            "Another policy group has the same name, so stable references cannot be emitted.",
        ));
    }
    if group.members.is_empty() {
        return Some((
            DiagnosticCode::GroupEmpty,
            format!("policy_groups.{}.members", group.id),
            "An empty policy group is not emitted.",
        ));
    }
    if !group.extensions.is_empty()
        && (group.provenance.is_empty()
            || !group
                .provenance
                .iter()
                .all(|source| source.format == target))
    {
        return Some((
            DiagnosticCode::FieldUnrepresentable,
            format!("policy_groups.{}.extensions", group.id),
            "The group has native fields that are not represented by this encoder.",
        ));
    }
    if matches!(group.kind, crate::model::PolicyGroupKind::Opaque { .. })
        || target == Format::SingBox
            && !matches!(
                group.kind,
                crate::model::PolicyGroupKind::Select
                    | crate::model::PolicyGroupKind::UrlTest { .. }
            )
    {
        return Some((
            DiagnosticCode::FieldUnrepresentable,
            format!("policy_groups.{}.type", group.id),
            "The target has no equivalent policy-group strategy.",
        ));
    }
    for (index, member) in group.members.iter().enumerate() {
        if !reference_encodable(member) || !references.exists(member) {
            return Some((
                DiagnosticCode::ReferenceDangling,
                format!("policy_groups.{}.members[{index}]", group.id),
                "The group references a missing, ambiguous, or external member and was skipped.",
            ));
        }
    }
    if let Some(default) = &group.default {
        if !references.exists(default) {
            return Some((
                DiagnosticCode::ReferenceDangling,
                format!("policy_groups.{}.default", group.id),
                "The group default points to a missing or unresolved member and was skipped.",
            ));
        }
    }
    None
}

fn filter_invalid_groups(
    config: &mut UnifiedConfig,
    diagnostics: &mut Vec<Diagnostic>,
    target: Format,
) {
    let references = ReferenceIndex::new(config);
    let mut rejected = std::collections::HashSet::new();
    for group in &config.policy_groups {
        if let Some((code, path, message)) = group_issue(group, target, &references) {
            diagnostics.push(
                Diagnostic::new(code, Severity::Warning, DiagnosticStage::Audit, message)
                    .at_field(path)
                    .for_target(target),
            );
            rejected.insert(group.id.clone());
        }
    }
    if rejected.is_empty() {
        return;
    }

    let mut reverse = std::collections::HashMap::<DependencyKey, Vec<String>>::new();
    for group in &config.policy_groups {
        for reference in group.members.iter().chain(group.default.iter()) {
            let dependency = match reference {
                crate::model::TargetRef::Node(id) => Some(DependencyKey::Node(id.clone())),
                crate::model::TargetRef::Group(id) => Some(DependencyKey::Group(id.clone())),
                crate::model::TargetRef::Builtin(_)
                | crate::model::TargetRef::Unresolved(_)
                | crate::model::TargetRef::External(_) => None,
            };
            if let Some(dependency) = dependency {
                reverse
                    .entry(dependency)
                    .or_default()
                    .push(group.id.clone());
            }
        }
    }
    let mut queue = rejected.iter().cloned().collect::<Vec<_>>();
    queue.sort();
    while let Some(removed_id) = queue.pop() {
        if let Some(dependents) = reverse.get(&DependencyKey::Group(removed_id.clone())) {
            for dependent in dependents {
                if rejected.insert(dependent.clone()) {
                    diagnostics.push(
                        Diagnostic::new(
                            DiagnosticCode::ReferenceDangling,
                            Severity::Warning,
                            DiagnosticStage::Audit,
                            "The group depends on a group that was skipped and was skipped too.",
                        )
                        .at_field(format!("policy_groups.{dependent}.members"))
                        .for_target(target),
                    );
                    queue.push(dependent.clone());
                }
            }
        }
    }
    config
        .policy_groups
        .retain(|group| !rejected.contains(&group.id));
}

fn remove_nodes_with_missing_detours(
    config: &mut UnifiedConfig,
    diagnostics: &mut Vec<Diagnostic>,
    target: Format,
) {
    let node_ids = config
        .nodes
        .iter()
        .map(|node| node.id.clone())
        .collect::<std::collections::HashSet<_>>();
    let group_ids = config
        .policy_groups
        .iter()
        .map(|group| group.id.clone())
        .collect::<std::collections::HashSet<_>>();
    let mut reverse = std::collections::HashMap::<DependencyKey, Vec<crate::model::NodeId>>::new();
    let mut invalid = std::collections::HashSet::new();
    for node in &config.nodes {
        let Some(detour) = &node.dial.detour else {
            continue;
        };
        match detour {
            crate::model::TargetRef::Node(id) if node_ids.contains(id) => {
                reverse
                    .entry(DependencyKey::Node(id.clone()))
                    .or_default()
                    .push(node.id.clone());
            }
            crate::model::TargetRef::Group(id) if group_ids.contains(id) => {
                reverse
                    .entry(DependencyKey::Group(id.clone()))
                    .or_default()
                    .push(node.id.clone());
            }
            crate::model::TargetRef::Builtin(_) => {}
            _ => {
                invalid.insert(node.id.clone());
            }
        }
    }
    let mut queue = config
        .nodes
        .iter()
        .filter(|node| invalid.contains(&node.id))
        .map(|node| node.id.clone())
        .collect::<Vec<_>>();
    while let Some(removed_id) = queue.pop() {
        if let Some(dependents) = reverse.get(&DependencyKey::Node(removed_id)) {
            for dependent in dependents {
                if invalid.insert(dependent.clone()) {
                    queue.push(dependent.clone());
                }
            }
        }
    }
    for node in &config.nodes {
        if invalid.contains(&node.id) {
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::ReferenceDangling,
                    Severity::Warning,
                    DiagnosticStage::Audit,
                    "A required detour target was skipped, so the dependent node was skipped too.",
                )
                .at_node(node.id.clone())
                .at_field("node.dial.detour")
                .for_target(target),
            );
        }
    }
    config.nodes.retain(|node| !invalid.contains(&node.id));
}

fn reference_encodable(reference: &crate::model::TargetRef) -> bool {
    matches!(
        reference,
        crate::model::TargetRef::Node(_)
            | crate::model::TargetRef::Group(_)
            | crate::model::TargetRef::Builtin(_)
    )
}

pub fn get_supported_protocols() -> Vec<&'static str> {
    vec![
        "shadowsocks",
        "vmess",
        "vless",
        "trojan",
        "socks",
        "http",
        "anytls",
        "hysteria2",
        "tuic",
    ]
}

pub fn get_capabilities(target: &TargetSpec) -> CapabilityResult {
    let protocols = match target.format {
        Format::Xray => vec!["shadowsocks", "vmess", "vless", "trojan", "socks", "http"],
        Format::Uri | Format::SingBox | Format::Mihomo => get_supported_protocols(),
    }
    .into_iter()
    .map(str::to_owned)
    .collect();
    let core_version = if target.version.is_some() {
        CapabilityEvidence::Unknown
    } else {
        CapabilityEvidence::NotRequested
    };
    let client = if target.client.is_some() {
        CapabilityEvidence::Unknown
    } else {
        CapabilityEvidence::NotRequested
    };
    let build_features = if target.build_features.is_empty() {
        CapabilityEvidence::NotRequested
    } else {
        CapabilityEvidence::Unknown
    };
    let mut diagnostics = Vec::new();
    if core_version == CapabilityEvidence::Unknown {
        diagnostics.push(
            Diagnostic::new(
                DiagnosticCode::CoreCapabilityUnknown,
                Severity::Warning,
                DiagnosticStage::Plan,
                "No verified core-version capability matrix is available in the Rust migration.",
            )
            .for_target(target.format),
        );
    }
    if client == CapabilityEvidence::Unknown {
        diagnostics.push(
            Diagnostic::new(
                DiagnosticCode::ClientCapabilityUnknown,
                Severity::Warning,
                DiagnosticStage::Plan,
                "No verified client compatibility evidence is available in the Rust migration.",
            )
            .for_target(target.format),
        );
    }
    if build_features == CapabilityEvidence::Unknown {
        diagnostics.push(
            Diagnostic::new(
                DiagnosticCode::CoreCapabilityUnknown,
                Severity::Warning,
                DiagnosticStage::Plan,
                "Build-feature compatibility has not been verified in the Rust migration.",
            )
            .for_target(target.format),
        );
    }
    CapabilityResult {
        format: target.format,
        protocols,
        scopes: if matches!(
            target.format,
            Format::Mihomo | Format::Xray | Format::SingBox
        ) {
            vec![
                ConversionScope::Nodes,
                ConversionScope::Outbounds,
                ConversionScope::Profile,
                ConversionScope::Fragment,
            ]
        } else {
            vec![
                ConversionScope::Nodes,
                ConversionScope::Outbounds,
                ConversionScope::Profile,
            ]
        },
        core_version,
        client,
        build_features,
        diagnostics,
    }
}

pub fn invoke(request_json: &str) -> Result<String, XformError> {
    if request_json.len() > 2 * 1024 * 1024 {
        return Err(XformError::InputLimitExceeded);
    }
    let request: ApiRequest =
        serde_json::from_str(request_json).map_err(|_| XformError::InvalidRequest)?;
    let response = match request.method.as_str() {
        "detect" => {
            let result = detect(&request.input);
            ApiResponse {
                status: if result.format.is_some() {
                    "complete"
                } else {
                    "failed"
                }
                .to_owned(),
                result: serde_json::to_value(result).ok(),
                diagnostics: Vec::new(),
            }
        }
        "parse" => match parse_fragment(&request.input, &request.options.parse) {
            Ok(result) => ApiResponse {
                status: "complete".to_owned(),
                result: serde_json::to_value(result).ok(),
                diagnostics: Vec::new(),
            },
            Err(error) => ApiResponse {
                status: "failed".to_owned(),
                result: None,
                diagnostics: vec![Diagnostic::new(
                    error.code(),
                    Severity::Error,
                    DiagnosticStage::Decode,
                    "Request could not be parsed safely.",
                )],
            },
        },
        "capabilities" => match request.target.as_ref() {
            Some(target) => ApiResponse {
                status: "complete".to_owned(),
                result: serde_json::to_value(get_capabilities(target)).ok(),
                diagnostics: Vec::new(),
            },
            None => ApiResponse {
                status: "failed".to_owned(),
                result: None,
                diagnostics: vec![Diagnostic::new(
                    DiagnosticCode::InvalidField,
                    Severity::Error,
                    DiagnosticStage::Plan,
                    "A capability request requires a target.",
                )],
            },
        },
        "convert" => match request.target {
            Some(target) => match convert(&request.input, &target, &request.options) {
                Ok(result) => ApiResponse {
                    status: format!("{:?}", result.status).to_ascii_lowercase(),
                    result: serde_json::to_value(result).ok(),
                    diagnostics: Vec::new(),
                },
                Err(error) => ApiResponse {
                    status: "failed".to_owned(),
                    result: None,
                    diagnostics: vec![Diagnostic::new(
                        error.code(),
                        Severity::Error,
                        DiagnosticStage::Decode,
                        "Conversion failed before output generation.",
                    )],
                },
            },
            None => ApiResponse {
                status: "failed".to_owned(),
                result: None,
                diagnostics: vec![Diagnostic::new(
                    DiagnosticCode::InvalidField,
                    Severity::Error,
                    DiagnosticStage::Plan,
                    "A conversion request requires a target.",
                )],
            },
        },
        _ => ApiResponse {
            status: "failed".to_owned(),
            result: None,
            diagnostics: vec![Diagnostic::new(
                DiagnosticCode::InvalidField,
                Severity::Error,
                DiagnosticStage::Plan,
                "Unknown API method.",
            )],
        },
    };
    serde_json::to_string(&response).map_err(|_| XformError::Serialize)
}

fn decode_context(options: &ParseOptions) -> DecodeContext {
    DecodeContext {
        source_id: options.source_id.clone(),
        max_input_bytes: options
            .max_input_bytes
            .unwrap_or(MAX_INPUT_BYTES)
            .min(MAX_INPUT_BYTES),
        max_nodes: options
            .max_nodes
            .unwrap_or(MAX_TOTAL_NODES)
            .min(MAX_TOTAL_NODES),
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    use crate::model::{NodeId, ProxyProtocol};
    use std::collections::BTreeMap;

    #[test]
    fn field_audit_marks_changed_secret_as_lossy_without_disclosing_it() {
        let mut config = UnifiedConfig::default();
        config.nodes.push(Node {
            id: NodeId::from("node-1"),
            name: "Edge".to_owned(),
            server: "edge.example".to_owned(),
            port: 443,
            protocol: ProxyProtocol::Trojan {
                password: "source-secret".to_owned(),
            },
            transport: Default::default(),
            security: Default::default(),
            dial: Default::default(),
            aliases: Vec::new(),
            extensions: BTreeMap::new(),
            provenance: Vec::new(),
        });
        let target = TargetSpec {
            format: Format::Mihomo,
            scope: ConversionScope::Nodes,
            version: None,
            client: None,
            build_features: Vec::new(),
        };
        let output = "proxies:\n  - name: Edge\n    type: trojan\n    server: edge.example\n    port: 443\n    password: changed-secret\n";
        let (fields, comparison) = audit_generated_output(&config, &target, output).unwrap();
        assert_eq!(comparison.result, SemanticComparison::Different);
        let password = fields
            .iter()
            .find(|field| field.path == "nodes[0].protocol.password")
            .expect("leaf-level password audit");
        assert_eq!(password.status, FieldStatus::Lossy);
        let reports = serde_json::to_string(&fields).unwrap();
        assert!(!reports.contains("source-secret"));
        assert!(!reports.contains("changed-secret"));
    }
}
