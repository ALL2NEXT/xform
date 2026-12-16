pub mod contract;
pub mod mihomo;
pub mod shared;
pub mod sing_box;
pub(crate) mod sing_box_route;
pub mod uri;
pub mod xray;
pub(crate) mod xray_routing;

use crate::diagnostics::{Diagnostic, DiagnosticCode, DiagnosticStage, Severity};
use crate::error::XformError;
use crate::model::{Format, PartialConfig, SourceInfo};

pub use contract::{DecodeContext, EncodeContext, FormatAdapter};

pub fn detect(input: &str) -> (Option<Format>, Vec<Diagnostic>) {
    if input.len() > DecodeContext::default().max_input_bytes {
        return (
            None,
            vec![Diagnostic::new(
                DiagnosticCode::DecodeLimitExceeded,
                Severity::Error,
                DiagnosticStage::Detect,
                "Input exceeds the format detection size limit.",
            )],
        );
    }
    if let Some(format) = detect_uri(input) {
        return (Some(format), Vec::new());
    }
    if uri::detect_wrapped_uri(input) {
        return (Some(Format::Uri), Vec::new());
    }

    let document = match shared::parse_document(input) {
        Ok(value) => value,
        Err(_) => {
            return (
                None,
                vec![Diagnostic::new(
                    DiagnosticCode::FormatUnknown,
                    Severity::Error,
                    DiagnosticStage::Detect,
                    "Input does not match a supported format signature.",
                )],
            );
        }
    };
    let Some(map) = document.as_object() else {
        return (None, Vec::new());
    };
    let has = |name: &str| map.contains_key(name);

    if has("proxies") || has("proxy-groups") || has("proxy-providers") {
        return (Some(Format::Mihomo), Vec::new());
    }

    let mut xray = false;
    let mut sing_box = false;
    if let Some(outbounds) = map.get("outbounds").and_then(serde_json::Value::as_array) {
        for outbound in outbounds.iter().filter_map(serde_json::Value::as_object) {
            xray |= outbound.contains_key("protocol");
            sing_box |= outbound.contains_key("type");
        }
    }
    if xray && sing_box {
        return (
            None,
            vec![Diagnostic::new(
                DiagnosticCode::FormatAmbiguous,
                Severity::Error,
                DiagnosticStage::Detect,
                "Input contains both Xray and sing-box outbound signatures; provide a format hint.",
            )],
        );
    }
    if xray || has("routing") && !has("route") {
        return (Some(Format::Xray), Vec::new());
    }
    if sing_box || has("route") || has("endpoints") {
        return (Some(Format::SingBox), Vec::new());
    }
    (
        None,
        vec![Diagnostic::new(
            DiagnosticCode::FormatAmbiguous,
            Severity::Error,
            DiagnosticStage::Detect,
            "The document is valid YAML/JSON but has no unique supported format signature.",
        )],
    )
}

pub fn decode(
    format: Format,
    input: &str,
    context: &DecodeContext,
) -> Result<PartialConfig, XformError> {
    match format {
        Format::Uri => uri::decode(input, context),
        Format::Xray => xray::decode(input, context),
        Format::SingBox => sing_box::decode(input, context),
        Format::Mihomo => mihomo::decode(input, context),
    }
}

pub fn encode(
    format: Format,
    config: &crate::model::UnifiedConfig,
    context: &EncodeContext,
) -> Result<String, XformError> {
    match format {
        Format::Uri => uri::encode(config, context),
        Format::Xray => xray::encode(config, context),
        Format::SingBox => sing_box::encode(config, context),
        Format::Mihomo => mihomo::encode(config, context),
    }
}

pub fn source_for(format: Format, context: &DecodeContext) -> SourceInfo {
    SourceInfo {
        id: context
            .source_id
            .clone()
            .unwrap_or_else(|| format!("{}-input", format_name(format))),
        format,
        label: None,
        version: None,
    }
}

pub fn format_name(format: Format) -> &'static str {
    match format {
        Format::Uri => "uri",
        Format::Xray => "xray",
        Format::SingBox => "sing-box",
        Format::Mihomo => "mihomo",
    }
}

pub(crate) fn detect_uri(input: &str) -> Option<Format> {
    let trimmed = input.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return None;
    }
    let lines: Vec<_> = trimmed
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with(';'))
        .collect();
    if lines.is_empty() {
        return None;
    }
    let known = [
        "ss://",
        "vmess://",
        "vless://",
        "trojan://",
        "socks://",
        "socks5://",
        "http://",
        "https://",
        "anytls://",
        "hysteria2://",
        "hy2://",
        "tuic://",
    ];
    if lines.iter().all(|line| {
        known
            .iter()
            .any(|scheme| line.to_ascii_lowercase().starts_with(scheme))
            || line.to_ascii_lowercase().starts_with("vmess://")
    }) {
        Some(Format::Uri)
    } else {
        None
    }
}
