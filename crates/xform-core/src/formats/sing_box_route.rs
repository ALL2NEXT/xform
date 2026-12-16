use crate::diagnostics::{Diagnostic, DiagnosticCode, DiagnosticStage, Severity};
use crate::error::XformError;
use crate::formats::shared::{provenance, warning};
use crate::model::{
    ExtensionField, Format, Matcher, Rule, RuleAction, RuleExpr, RuleModel, TargetRef,
    UnifiedConfig,
};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

const MAX_EXPR_DEPTH: usize = 32;
const RAW_RULE: &str = "sing-box.raw_rule";
const FIELD_PREFIX: &str = "sing-box.field.";

pub(crate) fn decode_route(
    value: &Value,
    source_id: &str,
    max_rules: usize,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<(Option<RuleModel>, Vec<ExtensionField>), XformError> {
    let Some(route) = value.as_object() else {
        diagnostics.push(warning(
            DiagnosticCode::InvalidField,
            DiagnosticStage::Decode,
            "sing-box route must be an object; its raw value was retained for same-format output.",
            source_id,
            Some("route".to_owned()),
        ));
        return Ok((
            Some(RuleModel::default()),
            vec![route_extension("$raw", value.clone())],
        ));
    };

    let mut extensions = Vec::new();
    for (key, value) in route {
        if key != "rules" && key != "final" {
            extensions.push(route_extension(key, value.clone()));
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::FieldUnrepresentable,
                    Severity::Info,
                    DiagnosticStage::Decode,
                    format!(
                        "sing-box route field '{key}' was retained for same-format fragment output."
                    ),
                )
                .at_source(source_id)
                .at_field(format!("route.{key}")),
            );
        }
    }

    let mut rules = Vec::new();
    let mut remaining = max_rules;
    if let Some(rule_values) = route.get("rules") {
        if let Some(rule_values) = rule_values.as_array() {
            let item_count = rule_values
                .iter()
                .map(count_rule_items)
                .fold(0usize, usize::saturating_add);
            if item_count > max_rules {
                return Err(XformError::InputLimitExceeded);
            }
            for (index, value) in rule_values.iter().enumerate() {
                if remaining == 0 {
                    return Err(XformError::InputLimitExceeded);
                }
                remaining -= 1;
                let path = format!("route.rules[{index}]");
                let rule = match decode_rule(value, source_id, index, &path, &mut remaining) {
                    Ok(rule) => rule,
                    Err(()) => {
                        diagnostics.push(
                            Diagnostic::new(
                                DiagnosticCode::FieldUnrepresentable,
                                Severity::Info,
                                DiagnosticStage::Decode,
                                "This sing-box route rule was retained as a raw same-format rule.",
                            )
                            .at_source(source_id)
                            .at_field(path),
                        );
                        opaque_rule(value, source_id, index)
                    }
                };
                if !rule.extensions.is_empty() && !rule.extensions.contains_key(RAW_RULE) {
                    diagnostics.push(
                        Diagnostic::new(
                            DiagnosticCode::FieldUnrepresentable,
                            Severity::Info,
                            DiagnosticStage::Decode,
                            "Unmodeled sing-box rule fields were retained for same-format output.",
                        )
                        .at_source(source_id)
                        .at_field(format!("route.rules[{index}]")),
                    );
                }
                rules.push(rule);
            }
        } else {
            diagnostics.push(warning(
                DiagnosticCode::InvalidField,
                DiagnosticStage::Decode,
                "sing-box route.rules must be an array; the raw value was retained for same-format output.",
                source_id,
                Some("route.rules".to_owned()),
            ));
            extensions.push(route_extension("rules", rule_values.clone()));
        }
    }

    let mut default = None;
    if let Some(final_tag) = route.get("final") {
        if let Some(tag) = final_tag.as_str().filter(|tag| !tag.is_empty()) {
            default = Some(RuleAction::Route(TargetRef::Unresolved(tag.to_owned())));
        } else {
            extensions.push(route_extension("final", final_tag.clone()));
            diagnostics.push(warning(
                DiagnosticCode::InvalidField,
                DiagnosticStage::Decode,
                "sing-box route.final must be a non-empty outbound tag; its raw value was retained.",
                source_id,
                Some("route.final".to_owned()),
            ));
        }
    }

    Ok((Some(RuleModel { rules, default }), extensions))
}

fn count_rule_items(value: &Value) -> usize {
    let Some(object) = value.as_object() else {
        return 1;
    };
    if object.get("type").and_then(Value::as_str) != Some("logical") {
        return 1;
    }
    let nested = object
        .get("rules")
        .and_then(Value::as_array)
        .map(|rules| {
            rules
                .iter()
                .map(count_rule_items)
                .fold(0usize, usize::saturating_add)
        })
        .unwrap_or_default();
    nested.saturating_add(1)
}

fn route_extension(path: &str, value: Value) -> ExtensionField {
    ExtensionField {
        format: Format::SingBox,
        scope: "route".to_owned(),
        path: path.to_owned(),
        value,
    }
}

fn decode_rule(
    value: &Value,
    source_id: &str,
    index: usize,
    path: &str,
    remaining: &mut usize,
) -> Result<Rule, ()> {
    let object = value.as_object().ok_or(())?;
    let expression = decode_expression(object, 0, remaining, true)?;
    let action = decode_action(object)?;
    let expression_fields = [
        "type",
        "mode",
        "rules",
        "invert",
        "inbound",
        "network",
        "protocol",
        "domain",
        "domain_suffix",
        "domain_keyword",
        "domain_regex",
        "geosite",
        "source_geoip",
        "geoip",
        "source_ip_cidr",
        "ip_cidr",
        "source_port",
        "source_port_range",
        "port",
        "port_range",
        "rule_set",
    ];
    let mut extensions = BTreeMap::new();
    for (key, value) in object {
        if !expression_fields.contains(&key.as_str()) && !action_field_is_modeled(key, &action) {
            extensions.insert(format!("{FIELD_PREFIX}{key}"), value.clone());
        }
    }
    Ok(Rule {
        id: format!("sing-box:{source_id}:{index}"),
        expression,
        action,
        no_resolve: false,
        continue_matching: false,
        extensions,
        provenance: vec![provenance(
            Format::SingBox,
            source_id,
            Some(path.to_owned()),
        )],
    })
}

fn action_field_is_modeled(key: &str, action: &RuleAction) -> bool {
    match action {
        RuleAction::Route(_) => matches!(key, "action" | "outbound"),
        RuleAction::Reject { .. } => matches!(key, "action" | "method"),
        RuleAction::Sniff { .. } => matches!(key, "action" | "sniffer"),
        RuleAction::HijackDns => key == "action",
        RuleAction::Resolve { .. } => matches!(key, "action" | "server"),
        RuleAction::Opaque { .. } => false,
    }
}

fn decode_action(object: &Map<String, Value>) -> Result<RuleAction, ()> {
    let kind = object
        .get("action")
        .and_then(Value::as_str)
        .or_else(|| object.contains_key("outbound").then_some("route"))
        .ok_or(())?;
    match kind {
        "route" => {
            let tag = object
                .get("outbound")
                .and_then(Value::as_str)
                .filter(|tag| !tag.is_empty())
                .ok_or(())?;
            Ok(RuleAction::Route(TargetRef::Unresolved(tag.to_owned())))
        }
        "reject" => {
            let method = optional_string(object.get("method"))?;
            Ok(RuleAction::Reject { method })
        }
        "sniff" => {
            let protocols = match object.get("sniffer") {
                Some(value) => string_values(value).ok_or(())?,
                None => Vec::new(),
            };
            Ok(RuleAction::Sniff { protocols })
        }
        "hijack-dns" => Ok(RuleAction::HijackDns),
        "resolve" => Ok(RuleAction::Resolve {
            server: optional_string(object.get("server"))?,
        }),
        _ => Err(()),
    }
}

fn optional_string(value: Option<&Value>) -> Result<Option<String>, ()> {
    match value {
        None => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(()),
    }
}

pub(crate) fn decode_expression(
    object: &Map<String, Value>,
    depth: usize,
    remaining: &mut usize,
    allow_unknown: bool,
) -> Result<RuleExpr, ()> {
    if depth >= MAX_EXPR_DEPTH {
        return Err(());
    }
    if object.get("type").and_then(Value::as_str) == Some("logical") {
        let mode = object.get("mode").and_then(Value::as_str).ok_or(())?;
        let rules = object.get("rules").and_then(Value::as_array).ok_or(())?;
        let mut expressions = Vec::with_capacity(rules.len());
        for rule in rules {
            if *remaining == 0 {
                return Err(());
            }
            *remaining -= 1;
            let child = rule.as_object().ok_or(())?;
            if child.contains_key("action") || child.contains_key("outbound") {
                return Err(());
            }
            expressions.push(decode_expression(child, depth + 1, remaining, false)?);
        }
        let mut expression = match mode {
            "and" if expressions.is_empty() => RuleExpr::Match(Matcher::MatchAll),
            "and" if expressions.len() == 1 => expressions.pop().ok_or(())?,
            "and" => RuleExpr::All(expressions),
            "or" if expressions.len() == 1 => expressions.pop().ok_or(())?,
            "or" if expressions.len() >= 2 => RuleExpr::Any(expressions),
            "or" => return Err(()),
            _ => return Err(()),
        };
        match object.get("invert") {
            Some(Value::Bool(true)) => expression = RuleExpr::Not(Box::new(expression)),
            Some(Value::Bool(false)) | None => {}
            Some(_) => return Err(()),
        }
        if object.keys().any(|key| {
            !["type", "mode", "rules", "invert"].contains(&key.as_str())
                && !(allow_unknown
                    && [
                        "action",
                        "outbound",
                        "method",
                        "no_drop",
                        "sniffer",
                        "timeout",
                        "server",
                        "strategy",
                        "disable_cache",
                        "disable_optimistic_cache",
                        "rewrite_ttl",
                        "client_subnet",
                    ]
                    .contains(&key.as_str()))
        }) {
            return Err(());
        }
        return Ok(expression);
    }

    let mut destination = Vec::new();
    let mut source_ip = Vec::new();
    let mut destination_port = Vec::new();
    let mut source_port = Vec::new();
    let mut other = Vec::new();
    for (key, value) in object {
        let expression = match key.as_str() {
            "domain" => Some(Matcher::DomainExact(valid_strings(value)?)),
            "domain_suffix" => Some(Matcher::DomainSuffix(valid_strings(value)?)),
            "domain_keyword" => Some(Matcher::DomainKeyword(valid_strings(value)?)),
            "domain_regex" => Some(Matcher::DomainRegex(valid_strings(value)?)),
            "geosite" => Some(Matcher::GeoSite(valid_strings(value)?)),
            "geoip" => Some(Matcher::GeoIp(valid_strings(value)?)),
            "source_geoip" => Some(Matcher::SourceGeoIp(valid_strings(value)?)),
            "ip_cidr" => Some(Matcher::IpCidr(valid_ip_values(value)?)),
            "source_ip_cidr" => Some(Matcher::SourceIp(valid_ip_values(value)?)),
            "port" => Some(Matcher::Port(valid_port_values(value)?)),
            "port_range" => Some(Matcher::Port(canonical_port_ranges(valid_port_ranges(
                value,
            )?))),
            "source_port" => Some(Matcher::SourcePort(valid_port_values(value)?)),
            "source_port_range" => Some(Matcher::SourcePort(canonical_port_ranges(
                valid_port_ranges(value)?,
            ))),
            "inbound" => Some(Matcher::Inbound(valid_strings(value)?)),
            "network" => Some(Matcher::Network(valid_strings(value)?)),
            "protocol" => Some(Matcher::Protocol(valid_strings(value)?)),
            "rule_set" => Some(Matcher::RuleSet(valid_strings(value)?)),
            "invert" | "type" => None,
            _ if allow_unknown => None,
            _ => return Err(()),
        };
        if let Some(matcher) = expression.filter(|matcher| !matcher_values_empty(matcher)) {
            let expression = RuleExpr::Match(matcher);
            match key.as_str() {
                "domain" | "domain_suffix" | "domain_keyword" | "domain_regex" | "geosite"
                | "geoip" | "ip_cidr" => destination.push(expression),
                "source_geoip" | "source_ip_cidr" => source_ip.push(expression),
                "port" | "port_range" => destination_port.push(expression),
                "source_port" | "source_port_range" => source_port.push(expression),
                _ => other.push(expression),
            }
        }
    }
    if object
        .get("type")
        .is_some_and(|value| value.as_str() != Some("field"))
    {
        return Err(());
    }
    if object
        .get("invert")
        .is_some_and(|value| !value.is_boolean())
    {
        return Err(());
    }
    let mut groups = Vec::new();
    for group in [destination, source_ip, destination_port, source_port] {
        if !group.is_empty() {
            groups.push(or_group(group));
        }
    }
    groups.extend(other);
    let mut expression = and_group(groups);
    if object.get("invert") == Some(&Value::Bool(true)) {
        expression = RuleExpr::Not(Box::new(expression));
    }
    Ok(expression)
}

fn matcher_values_empty(matcher: &Matcher) -> bool {
    match matcher {
        Matcher::DomainExact(values)
        | Matcher::DomainSuffix(values)
        | Matcher::DomainKeyword(values)
        | Matcher::DomainRegex(values)
        | Matcher::IpCidr(values)
        | Matcher::SourceIp(values)
        | Matcher::GeoIp(values)
        | Matcher::SourceGeoIp(values)
        | Matcher::GeoSite(values)
        | Matcher::RuleSet(values)
        | Matcher::Port(values)
        | Matcher::SourcePort(values)
        | Matcher::Network(values)
        | Matcher::Protocol(values)
        | Matcher::Inbound(values) => values.is_empty(),
        Matcher::MatchAll => true,
    }
}

fn or_group(mut expressions: Vec<RuleExpr>) -> RuleExpr {
    if expressions.len() == 1 {
        expressions.pop().expect("one expression")
    } else {
        RuleExpr::Any(expressions)
    }
}

fn and_group(mut expressions: Vec<RuleExpr>) -> RuleExpr {
    if expressions.is_empty() {
        RuleExpr::Match(Matcher::MatchAll)
    } else if expressions.len() == 1 {
        expressions.pop().expect("one expression")
    } else {
        RuleExpr::All(expressions)
    }
}

fn valid_strings(value: &Value) -> Result<Vec<String>, ()> {
    let values = string_values(value).ok_or(())?;
    if values
        .iter()
        .any(|item| item.is_empty() || item.chars().any(char::is_control))
    {
        return Err(());
    }
    Ok(values)
}

fn string_values(value: &Value) -> Option<Vec<String>> {
    match value {
        Value::Array(values) => values
            .iter()
            .map(Value::as_str)
            .map(|value| value.map(str::to_owned))
            .collect(),
        Value::String(value) => Some(vec![value.clone()]),
        _ => None,
    }
}

fn valid_ip_values(value: &Value) -> Result<Vec<String>, ()> {
    let values = valid_strings(value)?;
    if values.iter().any(|value| !valid_ip_or_cidr(value)) {
        return Err(());
    }
    Ok(values)
}

fn valid_ip_or_cidr(value: &str) -> bool {
    let (address, prefix) = value.split_once('/').unwrap_or((value, ""));
    let Ok(address) = address.parse::<std::net::IpAddr>() else {
        return false;
    };
    if value.contains('/') {
        let Ok(prefix) = prefix.parse::<u8>() else {
            return false;
        };
        prefix <= if address.is_ipv4() { 32 } else { 128 }
    } else {
        true
    }
}

fn valid_port_values(value: &Value) -> Result<Vec<String>, ()> {
    let values = match value {
        Value::Array(values) => values
            .iter()
            .map(value_as_string)
            .collect::<Option<Vec<_>>>(),
        Value::Number(_) | Value::String(_) => value_as_string(value).map(|value| vec![value]),
        _ => None,
    }
    .ok_or(())?;
    if values.iter().any(|value| value.parse::<u16>().is_err()) {
        return Err(());
    }
    Ok(values)
}

fn valid_port_ranges(value: &Value) -> Result<Vec<String>, ()> {
    let values = valid_strings(value)?;
    if values.iter().any(|value| !valid_port_range(value)) {
        return Err(());
    }
    Ok(values)
}

fn canonical_port_ranges(values: Vec<String>) -> Vec<String> {
    values
        .into_iter()
        .map(|value| {
            let (start, end) = value.split_once(':').expect("validated port range");
            if !start.is_empty() && !end.is_empty() {
                format!("{start}-{end}")
            } else {
                value
            }
        })
        .collect()
}

fn valid_port_range(value: &str) -> bool {
    let Some((start, end)) = value.split_once(':') else {
        return false;
    };
    if value.matches(':').count() != 1 || start.is_empty() && end.is_empty() {
        return false;
    }
    let start = if start.is_empty() {
        None
    } else if let Ok(start) = start.parse::<u16>() {
        Some(start)
    } else {
        return false;
    };
    let end = if end.is_empty() {
        None
    } else if let Ok(end) = end.parse::<u16>() {
        Some(end)
    } else {
        return false;
    };
    match (start, end) {
        (Some(start), Some(end)) => start <= end,
        _ => true,
    }
}

fn value_as_string(value: &Value) -> Option<String> {
    match value {
        Value::String(value) => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        _ => None,
    }
}

fn opaque_rule(value: &Value, source_id: &str, index: usize) -> Rule {
    Rule {
        id: format!("sing-box:{source_id}:{index}"),
        expression: RuleExpr::Opaque {
            source: Format::SingBox,
            text: value.to_string(),
        },
        action: RuleAction::Opaque {
            source: Format::SingBox,
            value: value.clone(),
        },
        no_resolve: false,
        continue_matching: false,
        extensions: BTreeMap::from([(RAW_RULE.to_owned(), value.clone())]),
        provenance: vec![provenance(
            Format::SingBox,
            source_id,
            Some(format!("route.rules[{index}]")),
        )],
    }
}

pub(crate) fn rule_is_encodable(rule: &Rule, config: &UnifiedConfig) -> bool {
    encode_rule(rule, config).is_ok()
}

pub(crate) fn default_action_is_encodable(action: &RuleAction, config: &UnifiedConfig) -> bool {
    route_final(action, config).is_ok()
}

pub(crate) fn encode_route_fragment(config: &UnifiedConfig) -> Result<String, XformError> {
    let route_extensions = config
        .extensions
        .iter()
        .filter(|field| field.format == Format::SingBox && field.scope == "route")
        .collect::<Vec<_>>();
    if let Some(raw) = route_extensions.iter().find(|field| field.path == "$raw") {
        if route_extensions.len() == 1
            && config.rules.rules.is_empty()
            && config.rules.default.is_none()
        {
            return serde_json::to_string_pretty(&json!({"route": raw.value}))
                .map_err(|_| XformError::Serialize);
        }
        return Err(XformError::UnsupportedTarget);
    }
    let mut route = Map::new();
    let mut rules = Vec::with_capacity(config.rules.rules.len());
    for rule in &config.rules.rules {
        rules.push(encode_rule(rule, config)?);
    }
    route.insert("rules".to_owned(), Value::Array(rules));
    if let Some(action) = &config.rules.default {
        route.insert("final".to_owned(), json!(route_final(action, config)?));
    }
    for extension in route_extensions {
        if extension.path == "rules" {
            if config.rules.rules.is_empty() {
                route.insert("rules".to_owned(), extension.value.clone());
                continue;
            }
            return Err(XformError::UnsupportedTarget);
        }
        if extension.path == "final" {
            if config.rules.default.is_none() {
                route.insert("final".to_owned(), extension.value.clone());
                continue;
            }
            return Err(XformError::UnsupportedTarget);
        }
        if route.contains_key(&extension.path) || extension.path.is_empty() {
            return Err(XformError::UnsupportedTarget);
        }
        route.insert(extension.path.clone(), extension.value.clone());
    }
    serde_json::to_string_pretty(&json!({"route": route})).map_err(|_| XformError::Serialize)
}

fn route_final(action: &RuleAction, config: &UnifiedConfig) -> Result<String, XformError> {
    match action {
        RuleAction::Route(target) => target_name(target, config),
        _ => Err(XformError::UnsupportedTarget),
    }
}

fn encode_rule(rule: &Rule, config: &UnifiedConfig) -> Result<Value, XformError> {
    if rule.continue_matching || rule.no_resolve {
        return Err(XformError::UnsupportedTarget);
    }
    if let Some(raw) = rule.extensions.get(RAW_RULE) {
        if matches!(
            rule.expression,
            RuleExpr::Opaque {
                source: Format::SingBox,
                ..
            }
        ) {
            return Ok(raw.clone());
        }
    }
    let mut fields = expression_fields(&rule.expression, 0)?;
    insert_action(&mut fields, &rule.action, config)?;
    for (key, value) in &rule.extensions {
        let Some(name) = key.strip_prefix(FIELD_PREFIX) else {
            return Err(XformError::UnsupportedTarget);
        };
        if fields.contains_key(name) {
            return Err(XformError::UnsupportedTarget);
        }
        fields.insert(name.to_owned(), value.clone());
    }
    Ok(Value::Object(fields))
}

fn expression_fields(
    expression: &RuleExpr,
    depth: usize,
) -> Result<Map<String, Value>, XformError> {
    if depth >= MAX_EXPR_DEPTH {
        return Err(XformError::UnsupportedTarget);
    }
    match expression {
        RuleExpr::Match(matcher) => matcher_fields(matcher),
        RuleExpr::All(children) if children.len() >= 2 => logical_fields("and", children, depth),
        RuleExpr::Any(children) if children.len() >= 2 => logical_fields("or", children, depth),
        RuleExpr::Not(child) => {
            let mut fields = expression_fields(child, depth + 1)?;
            if !fields.contains_key("invert") {
                fields.insert("invert".to_owned(), json!(true));
                Ok(fields)
            } else {
                let child = Value::Object(fields);
                let mut logical = Map::new();
                logical.insert("type".to_owned(), json!("logical"));
                logical.insert("mode".to_owned(), json!("and"));
                logical.insert("rules".to_owned(), json!([child]));
                logical.insert("invert".to_owned(), json!(true));
                Ok(logical)
            }
        }
        _ => Err(XformError::UnsupportedTarget),
    }
}

pub(crate) fn encode_expression_fields(
    expression: &RuleExpr,
) -> Result<Map<String, Value>, XformError> {
    expression_fields(expression, 0)
}

fn logical_fields(
    mode: &str,
    children: &[RuleExpr],
    depth: usize,
) -> Result<Map<String, Value>, XformError> {
    let mut fields = Map::new();
    fields.insert("type".to_owned(), json!("logical"));
    fields.insert("mode".to_owned(), json!(mode));
    fields.insert(
        "rules".to_owned(),
        Value::Array(
            children
                .iter()
                .map(|child| expression_fields(child, depth + 1).map(Value::Object))
                .collect::<Result<Vec<_>, _>>()?,
        ),
    );
    Ok(fields)
}

fn matcher_fields(matcher: &Matcher) -> Result<Map<String, Value>, XformError> {
    let mut result = Map::new();
    match matcher {
        Matcher::DomainExact(values) => insert_strings(&mut result, "domain", values)?,
        Matcher::DomainSuffix(values) => insert_strings(&mut result, "domain_suffix", values)?,
        Matcher::DomainKeyword(values) => insert_strings(&mut result, "domain_keyword", values)?,
        Matcher::DomainRegex(values) => insert_strings(&mut result, "domain_regex", values)?,
        Matcher::GeoSite(values) => insert_strings(&mut result, "geosite", values)?,
        Matcher::IpCidr(values) => insert_strings(&mut result, "ip_cidr", values)?,
        Matcher::SourceIp(values) => insert_strings(&mut result, "source_ip_cidr", values)?,
        Matcher::GeoIp(values) => insert_strings(&mut result, "geoip", values)?,
        Matcher::SourceGeoIp(values) => insert_strings(&mut result, "source_geoip", values)?,
        Matcher::RuleSet(values) => insert_strings(&mut result, "rule_set", values)?,
        Matcher::Port(values) => insert_ports(&mut result, "port", "port_range", values)?,
        Matcher::SourcePort(values) => {
            insert_ports(&mut result, "source_port", "source_port_range", values)?
        }
        Matcher::Network(values) => insert_strings(&mut result, "network", values)?,
        Matcher::Protocol(values) => insert_strings(&mut result, "protocol", values)?,
        Matcher::Inbound(values) => insert_strings(&mut result, "inbound", values)?,
        Matcher::MatchAll => {}
    }
    Ok(result)
}

fn insert_strings(
    fields: &mut Map<String, Value>,
    key: &str,
    values: &[String],
) -> Result<(), XformError> {
    if values.is_empty()
        || values
            .iter()
            .any(|value| value.is_empty() || value.chars().any(char::is_control))
    {
        return Err(XformError::UnsupportedTarget);
    }
    fields.insert(key.to_owned(), json!(values));
    Ok(())
}

fn insert_ports(
    fields: &mut Map<String, Value>,
    ports_key: &str,
    ranges_key: &str,
    values: &[String],
) -> Result<(), XformError> {
    if values.is_empty() {
        return Err(XformError::UnsupportedTarget);
    }
    let mut ports = Vec::new();
    let mut ranges = Vec::new();
    for value in values {
        if value.contains(':') {
            if !valid_port_range(value) {
                return Err(XformError::UnsupportedTarget);
            }
            ranges.push(value.clone());
        } else if value.contains('-') {
            let Some((start, end)) = value.split_once('-') else {
                return Err(XformError::UnsupportedTarget);
            };
            let start = start
                .parse::<u16>()
                .map_err(|_| XformError::UnsupportedTarget)?;
            let end = end
                .parse::<u16>()
                .map_err(|_| XformError::UnsupportedTarget)?;
            if value.matches('-').count() != 1 || start > end {
                return Err(XformError::UnsupportedTarget);
            }
            ranges.push(format!("{start}:{end}"));
        } else {
            ports.push(
                value
                    .parse::<u16>()
                    .map_err(|_| XformError::UnsupportedTarget)?,
            );
        }
    }
    if !ports.is_empty() {
        fields.insert(ports_key.to_owned(), json!(ports));
    }
    if !ranges.is_empty() {
        fields.insert(ranges_key.to_owned(), json!(ranges));
    }
    Ok(())
}

fn insert_action(
    fields: &mut Map<String, Value>,
    action: &RuleAction,
    config: &UnifiedConfig,
) -> Result<(), XformError> {
    match action {
        RuleAction::Route(target) => {
            fields.insert("action".to_owned(), json!("route"));
            fields.insert("outbound".to_owned(), json!(target_name(target, config)?));
        }
        RuleAction::Reject { method } => {
            fields.insert("action".to_owned(), json!("reject"));
            if let Some(method) = method {
                fields.insert("method".to_owned(), json!(safe_string(method)?));
            }
        }
        RuleAction::Sniff { protocols } => {
            fields.insert("action".to_owned(), json!("sniff"));
            if !protocols.is_empty() {
                fields.insert("sniffer".to_owned(), json!(safe_strings(protocols)?));
            }
        }
        RuleAction::HijackDns => {
            fields.insert("action".to_owned(), json!("hijack-dns"));
        }
        RuleAction::Resolve { server } => {
            fields.insert("action".to_owned(), json!("resolve"));
            if let Some(server) = server {
                if server.chars().any(char::is_control) {
                    return Err(XformError::UnsupportedTarget);
                }
                fields.insert("server".to_owned(), json!(server));
            }
        }
        RuleAction::Opaque { .. } => return Err(XformError::UnsupportedTarget),
    }
    Ok(())
}

fn target_name(target: &TargetRef, config: &UnifiedConfig) -> Result<String, XformError> {
    match target {
        TargetRef::Unresolved(name) | TargetRef::External(name) | TargetRef::Builtin(name) => {
            safe_string(name)
        }
        TargetRef::Node(id) => config
            .nodes
            .iter()
            .find(|node| &node.id == id)
            .map(|node| node.name.clone())
            .ok_or(XformError::UnsupportedTarget),
        TargetRef::Group(id) => config
            .policy_groups
            .iter()
            .find(|group| &group.id == id)
            .map(|group| group.name.clone())
            .ok_or(XformError::UnsupportedTarget),
    }
}

fn safe_string(value: &str) -> Result<String, XformError> {
    if value.is_empty() || value.chars().any(char::is_control) {
        Err(XformError::UnsupportedTarget)
    } else {
        Ok(value.to_owned())
    }
}

fn safe_strings(values: &[String]) -> Result<Vec<String>, XformError> {
    if values.is_empty() {
        return Err(XformError::UnsupportedTarget);
    }
    values.iter().map(|value| safe_string(value)).collect()
}
