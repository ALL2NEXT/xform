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
const RAW_RULE: &str = "xray.raw_rule";
const FIELD_PREFIX: &str = "xray.field.";

pub(crate) fn decode_routing(
    value: &Value,
    source_id: &str,
    max_rules: usize,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<(Option<RuleModel>, Vec<ExtensionField>), XformError> {
    let Some(routing) = value.as_object() else {
        return Err(XformError::Parse);
    };
    let mut extensions = Vec::new();
    for (key, value) in routing {
        if key != "rules" {
            extensions.push(ExtensionField {
                format: Format::Xray,
                scope: "routing".to_owned(),
                path: key.clone(),
                value: value.clone(),
            });
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::FieldUnrepresentable,
                    Severity::Info,
                    DiagnosticStage::Decode,
                    format!(
                        "Xray routing field '{key}' was retained for same-format fragment output."
                    ),
                )
                .at_source(source_id)
                .at_field(format!("routing.{key}")),
            );
        }
    }
    let Some(rule_values) = routing.get("rules") else {
        return Ok((None, extensions));
    };
    let Some(rule_values) = rule_values.as_array() else {
        diagnostics.push(warning(
            DiagnosticCode::InvalidField,
            DiagnosticStage::Decode,
            "Xray routing.rules must be an array; the field was retained as a routing extension.",
            source_id,
            Some("routing.rules".to_owned()),
        ));
        extensions.push(ExtensionField {
            format: Format::Xray,
            scope: "routing".to_owned(),
            path: "rules".to_owned(),
            value: rule_values.clone(),
        });
        return Ok((None, extensions));
    };
    if rule_values.len() > max_rules {
        return Err(XformError::InputLimitExceeded);
    }

    let mut rules = Vec::with_capacity(rule_values.len());
    for (index, value) in rule_values.iter().enumerate() {
        match decode_rule(value, source_id, index, diagnostics) {
            Some(rule) => rules.push(rule),
            None => diagnostics.push(warning(
                DiagnosticCode::ProtocolUnsupported,
                DiagnosticStage::Decode,
                "This Xray routing rule could not be represented and was skipped.",
                source_id,
                Some(format!("routing.rules[{index}]")),
            )),
        }
    }

    let mut default = None;
    if rules.last().is_some_and(is_plain_catch_all) {
        default = rules.pop().map(|rule| rule.action);
    }
    Ok((Some(RuleModel { rules, default }), extensions))
}

fn is_plain_catch_all(rule: &Rule) -> bool {
    matches!(rule.expression, RuleExpr::Match(Matcher::MatchAll))
        && rule.extensions.is_empty()
        && !rule.no_resolve
        && !rule.continue_matching
        && rule.id.starts_with("xray:")
}

fn decode_rule(
    value: &Value,
    source_id: &str,
    index: usize,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<Rule> {
    let object = value.as_object()?;
    if object
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|kind| kind != "field")
    {
        diagnostics.push(
            Diagnostic::new(
                DiagnosticCode::FieldUnrepresentable,
                Severity::Info,
                DiagnosticStage::Decode,
                "This Xray rule type was retained as an opaque Xray rule.",
            )
            .at_source(source_id)
            .at_field(format!("routing.rules[{index}]")),
        );
        return Some(opaque_rule(value, source_id, index));
    }

    let mut expressions = Vec::new();
    let mut extensions = BTreeMap::new();
    let mut unsupported = Vec::new();

    for key in ["domain", "ip", "sourceIP"] {
        if let Some(field) = object.get(key) {
            match decode_list_field(key, field) {
                Some(Some(expression)) => expressions.push(expression),
                Some(None) => {}
                None => unsupported.push(key.to_owned()),
            }
        }
    }
    for (key, matcher) in [
        ("port", 0u8),
        ("sourcePort", 1),
        ("network", 2),
        ("protocol", 3),
        ("inboundTag", 4),
    ] {
        if let Some(field) = object.get(key) {
            match decode_simple_field(matcher, field) {
                Some(Some(expression)) => expressions.push(expression),
                Some(None) => {}
                None => unsupported.push(key.to_owned()),
            }
        }
    }

    let known = [
        "type",
        "domain",
        "ip",
        "sourceIP",
        "port",
        "sourcePort",
        "network",
        "protocol",
        "inboundTag",
        "outboundTag",
        "balancerTag",
        "ruleTag",
    ];
    for (key, value) in object {
        if !known.contains(&key.as_str()) {
            extensions.insert(format!("{FIELD_PREFIX}{key}"), value.clone());
            unsupported.push(key.clone());
        }
    }

    for key in unsupported
        .iter()
        .collect::<std::collections::BTreeSet<_>>()
    {
        extensions.insert(format!("{FIELD_PREFIX}{key}"), object[key].clone());
    }

    let has_outbound = object.get("outboundTag").is_some();
    let has_balancer = object.get("balancerTag").is_some();
    let action = match (has_outbound, has_balancer) {
        (true, false) => object
            .get("outboundTag")
            .and_then(value_as_string)
            .map(|tag| RuleAction::Route(TargetRef::Unresolved(tag)))?,
        (false, true) => RuleAction::Opaque {
            source: Format::Xray,
            value: json!({"balancerTag": object.get("balancerTag")?}),
        },
        (false, false) | (true, true) => {
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::FieldUnrepresentable,
                    Severity::Info,
                    DiagnosticStage::Decode,
                    "The Xray rule action was retained as an opaque Xray rule.",
                )
                .at_source(source_id)
                .at_field(format!("routing.rules[{index}]")),
            );
            return Some(opaque_rule(value, source_id, index));
        }
    };

    if !unsupported.is_empty() {
        diagnostics.push(
            Diagnostic::new(
                DiagnosticCode::FieldUnrepresentable,
                Severity::Info,
                DiagnosticStage::Decode,
                format!(
                    "Xray rule fields ({}) were retained for same-format output.",
                    unsupported.join(", ")
                ),
            )
            .at_source(source_id)
            .at_field(format!("routing.rules[{index}]")),
        );
    }

    if has_balancer {
        diagnostics.push(
            Diagnostic::new(
                DiagnosticCode::FieldUnrepresentable,
                Severity::Info,
                DiagnosticStage::Decode,
                "Xray balancerTag was kept as an Xray action because its selection semantics differ from a policy group.",
            )
            .at_source(source_id)
            .at_field(format!("routing.rules[{index}].balancerTag")),
        );
    }

    let expression = match expressions.len() {
        0 => RuleExpr::Match(Matcher::MatchAll),
        1 => expressions.pop()?,
        _ => RuleExpr::All(expressions),
    };
    Some(Rule {
        id: object
            .get("ruleTag")
            .and_then(Value::as_str)
            .filter(|tag| !tag.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("xray:{source_id}:{index}")),
        expression,
        action,
        no_resolve: false,
        continue_matching: false,
        extensions,
        provenance: vec![provenance(
            Format::Xray,
            source_id,
            Some(format!("routing.rules[{index}]")),
        )],
    })
}

fn opaque_rule(value: &Value, source_id: &str, index: usize) -> Rule {
    Rule {
        id: format!("xray:{source_id}:{index}"),
        expression: RuleExpr::Opaque {
            source: Format::Xray,
            text: value.to_string(),
        },
        action: RuleAction::Opaque {
            source: Format::Xray,
            value: value.clone(),
        },
        no_resolve: false,
        continue_matching: false,
        extensions: BTreeMap::from([(RAW_RULE.to_owned(), value.clone())]),
        provenance: vec![provenance(
            Format::Xray,
            source_id,
            Some(format!("routing.rules[{index}]")),
        )],
    }
}

fn decode_list_field(key: &str, value: &Value) -> Option<Option<RuleExpr>> {
    let values = string_values(value)?;
    if values.is_empty() {
        return Some(None);
    }
    let mut expressions = Vec::with_capacity(values.len());
    for value in values {
        let matcher = match key {
            "domain" => decode_domain(&value)?,
            "sourceIP" => decode_source_ip(&value)?,
            _ => decode_ip(&value)?,
        };
        expressions.push(RuleExpr::Match(matcher));
    }
    Some(Some(match expressions.len() {
        1 => expressions.pop()?,
        _ => RuleExpr::Any(expressions),
    }))
}

fn decode_domain(value: &str) -> Option<Matcher> {
    let (kind, pattern) = value.split_once(':').unwrap_or(("keyword", value));
    if pattern.is_empty() || pattern.chars().any(char::is_control) {
        return None;
    }
    let values = vec![pattern.to_owned()];
    match kind {
        "full" => Some(Matcher::DomainExact(values)),
        "domain" => Some(Matcher::DomainSuffix(values)),
        "keyword" => Some(Matcher::DomainKeyword(values)),
        "regexp" => Some(Matcher::DomainRegex(values)),
        "geosite" => Some(Matcher::GeoSite(values)),
        _ => None,
    }
}

fn decode_ip(value: &str) -> Option<Matcher> {
    if let Some(code) = value.strip_prefix("geoip:") {
        if code.is_empty() || code.starts_with('!') || code.chars().any(char::is_control) {
            return None;
        }
        return Some(Matcher::GeoIp(vec![code.to_owned()]));
    }
    let (address, prefix) = value.split_once('/').unwrap_or((value, ""));
    let parsed = address.parse::<std::net::IpAddr>().ok()?;
    if value.contains('/') {
        let prefix = prefix.parse::<u8>().ok()?;
        let limit = if parsed.is_ipv4() { 32 } else { 128 };
        if prefix > limit {
            return None;
        }
    }
    Some(Matcher::IpCidr(vec![value.to_owned()]))
}

fn decode_source_ip(value: &str) -> Option<Matcher> {
    if let Some(value) = value.strip_prefix("geoip:") {
        if value.is_empty() || value.starts_with('!') || value.chars().any(char::is_control) {
            return None;
        }
        return Some(Matcher::SourceGeoIp(vec![value.to_owned()]));
    }
    if value.starts_with("ext:") || value.starts_with('!') {
        return None;
    }
    match decode_ip(value)? {
        Matcher::IpCidr(values) => Some(Matcher::SourceIp(values)),
        _ => None,
    }
}

fn decode_simple_field(kind: u8, value: &Value) -> Option<Option<RuleExpr>> {
    let values = match kind {
        0 | 1 => number_or_string_values(value)?,
        2 => value.as_str().map(|value| vec![value.to_owned()])?,
        3 | 4 => string_values(value)?,
        _ => return None,
    };
    let values = if matches!(kind, 0..=2) {
        values
            .into_iter()
            .flat_map(|item| item.split(',').map(str::to_owned).collect::<Vec<_>>())
            .collect::<Vec<_>>()
    } else {
        values
    };
    if values.is_empty() {
        return Some(None);
    }
    let expressions = values
        .into_iter()
        .map(|item| {
            let value = vec![item];
            let matcher = match kind {
                0 => Matcher::Port(value),
                1 => Matcher::SourcePort(value),
                2 => Matcher::Network(value),
                3 => Matcher::Protocol(value),
                4 => Matcher::Inbound(value),
                _ => return None,
            };
            Some(RuleExpr::Match(matcher))
        })
        .collect::<Option<Vec<_>>>()?;
    Some(Some(match expressions.len() {
        1 => expressions.into_iter().next()?,
        _ => RuleExpr::Any(expressions),
    }))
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

fn number_or_string_values(value: &Value) -> Option<Vec<String>> {
    match value {
        Value::Array(values) => values.iter().map(value_as_string).collect(),
        Value::String(_) | Value::Number(_) => value_as_string(value).map(|value| vec![value]),
        _ => None,
    }
}

fn value_as_string(value: &Value) -> Option<String> {
    match value {
        Value::String(value) => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        _ => None,
    }
}

pub(crate) fn rule_is_encodable(rule: &Rule, config: &UnifiedConfig) -> bool {
    encode_rule(rule, config).is_ok()
}

pub(crate) fn rule_action_is_encodable(action: &RuleAction, config: &UnifiedConfig) -> bool {
    encode_action(action, config).is_ok()
}

pub(crate) fn encode_routing_fragment(config: &UnifiedConfig) -> Result<String, XformError> {
    let mut routing = Map::new();
    let mut rules =
        Vec::with_capacity(config.rules.rules.len() + usize::from(config.rules.default.is_some()));
    for rule in &config.rules.rules {
        rules.push(encode_rule(rule, config)?);
    }
    if let Some(action) = &config.rules.default {
        let mut fields = Map::new();
        insert_action(&mut fields, action, config)?;
        fields.insert("type".to_owned(), json!("field"));
        rules.push(Value::Object(fields));
    }
    routing.insert("rules".to_owned(), Value::Array(rules));
    for extension in config
        .extensions
        .iter()
        .filter(|field| field.format == Format::Xray && field.scope == "routing")
    {
        if extension.path == "rules" {
            if config.rules.rules.is_empty() && config.rules.default.is_none() {
                routing.insert("rules".to_owned(), extension.value.clone());
                continue;
            }
            return Err(XformError::UnsupportedTarget);
        }
        if routing.contains_key(&extension.path) {
            return Err(XformError::UnsupportedTarget);
        }
        routing.insert(extension.path.clone(), extension.value.clone());
    }
    serde_json::to_string_pretty(&json!({"routing": routing})).map_err(|_| XformError::Serialize)
}

fn encode_rule(rule: &Rule, config: &UnifiedConfig) -> Result<Value, XformError> {
    if rule.continue_matching || rule.no_resolve {
        return Err(XformError::UnsupportedTarget);
    }
    if let Some(raw) = rule.extensions.get(RAW_RULE) {
        if rule.expression_is_xray_opaque() {
            return raw
                .as_object()
                .cloned()
                .map(Value::Object)
                .ok_or(XformError::UnsupportedTarget);
        }
    }
    let mut fields = expression_fields(&rule.expression, 0)?;
    fields.insert("type".to_owned(), json!("field"));
    insert_action(&mut fields, &rule.action, config)?;
    if !rule.id.is_empty() && !rule.id.starts_with("xray:") {
        fields.insert("ruleTag".to_owned(), json!(rule.id));
    }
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

trait XrayOpaqueExpr {
    fn expression_is_xray_opaque(&self) -> bool;
}

impl XrayOpaqueExpr for Rule {
    fn expression_is_xray_opaque(&self) -> bool {
        matches!(
            self.expression,
            RuleExpr::Opaque {
                source: Format::Xray,
                ..
            }
        )
    }
}

fn insert_action(
    fields: &mut Map<String, Value>,
    action: &RuleAction,
    config: &UnifiedConfig,
) -> Result<(), XformError> {
    match action {
        RuleAction::Route(target) => {
            fields.insert(
                "outboundTag".to_owned(),
                json!(target_name(target, config)?),
            );
        }
        RuleAction::Opaque {
            source: Format::Xray,
            value,
        } => {
            if let Some(balancer) = value.as_object().and_then(|map| map.get("balancerTag")) {
                fields.insert("balancerTag".to_owned(), balancer.clone());
            } else {
                return Err(XformError::UnsupportedTarget);
            }
        }
        _ => return Err(XformError::UnsupportedTarget),
    }
    Ok(())
}

fn encode_action(action: &RuleAction, config: &UnifiedConfig) -> Result<(), XformError> {
    let mut map = Map::new();
    insert_action(&mut map, action, config)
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
        TargetRef::Group(_) => Err(XformError::UnsupportedTarget),
    }
}

fn safe_string(value: &str) -> Result<String, XformError> {
    if value.is_empty() || value.chars().any(char::is_control) {
        Err(XformError::UnsupportedTarget)
    } else {
        Ok(value.to_owned())
    }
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
        RuleExpr::All(children) if children.len() >= 2 => {
            let mut fields = Map::new();
            for child in children {
                merge_conjunctive_fields(&mut fields, expression_fields(child, depth + 1)?)?;
            }
            Ok(fields)
        }
        RuleExpr::Any(children) if children.len() >= 2 => encode_any(children, depth + 1),
        _ => Err(XformError::UnsupportedTarget),
    }
}

fn encode_any(children: &[RuleExpr], depth: usize) -> Result<Map<String, Value>, XformError> {
    if depth >= MAX_EXPR_DEPTH {
        return Err(XformError::UnsupportedTarget);
    }
    let mut field_name: Option<String> = None;
    let mut values = Vec::new();
    for child in children {
        let fields = match child {
            RuleExpr::Match(matcher) => matcher_fields(matcher)?,
            _ => return Err(XformError::UnsupportedTarget),
        };
        if fields.len() != 1 {
            return Err(XformError::UnsupportedTarget);
        }
        let (name, value) = fields
            .into_iter()
            .next()
            .ok_or(XformError::UnsupportedTarget)?;
        if field_name
            .as_ref()
            .is_some_and(|existing| existing != &name)
        {
            return Err(XformError::UnsupportedTarget);
        }
        field_name = Some(name);
        match value {
            Value::Array(items) => values.extend(items),
            Value::String(value) => values.push(Value::String(value)),
            _ => return Err(XformError::UnsupportedTarget),
        }
    }
    let mut result = Map::new();
    let field_name = field_name.ok_or(XformError::UnsupportedTarget)?;
    let value = if matches!(field_name.as_str(), "port" | "sourcePort" | "network") {
        let flattened = values
            .into_iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .ok_or(XformError::UnsupportedTarget)
            })
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .flat_map(|value| value.split(',').map(str::to_owned).collect::<Vec<_>>())
            .collect::<Vec<_>>();
        Value::String(flattened.join(","))
    } else {
        Value::Array(values)
    };
    result.insert(field_name, value);
    Ok(result)
}

fn merge_conjunctive_fields(
    target: &mut Map<String, Value>,
    source: Map<String, Value>,
) -> Result<(), XformError> {
    for (name, value) in source {
        if target.contains_key(&name) {
            return Err(XformError::UnsupportedTarget);
        }
        target.insert(name, value);
    }
    Ok(())
}

fn matcher_fields(matcher: &Matcher) -> Result<Map<String, Value>, XformError> {
    let (name, values) = match matcher {
        Matcher::DomainExact(values) => ("domain", prefixed(values, "full:")?),
        Matcher::DomainSuffix(values) => ("domain", prefixed(values, "domain:")?),
        Matcher::DomainKeyword(values) => ("domain", prefixed(values, "keyword:")?),
        Matcher::DomainRegex(values) => ("domain", prefixed(values, "regexp:")?),
        Matcher::GeoSite(values) => ("domain", prefixed(values, "geosite:")?),
        Matcher::IpCidr(values) => ("ip", values_to_values(values)?),
        Matcher::SourceIp(values) => ("sourceIP", values_to_values(values)?),
        Matcher::GeoIp(values) => ("ip", prefixed(values, "geoip:")?),
        Matcher::SourceGeoIp(values) => ("sourceIP", prefixed(values, "geoip:")?),
        Matcher::Port(values) => ("port", joined_port_value(values)?),
        Matcher::SourcePort(values) => ("sourcePort", joined_port_value(values)?),
        Matcher::Network(values) => ("network", joined_network_value(values)?),
        Matcher::Protocol(values) => ("protocol", values_to_values(values)?),
        Matcher::Inbound(values) => ("inboundTag", values_to_values(values)?),
        Matcher::MatchAll => return Ok(Map::new()),
        Matcher::RuleSet(_) => return Err(XformError::UnsupportedTarget),
    };
    let mut result = Map::new();
    result.insert(name.to_owned(), values);
    Ok(result)
}

fn prefixed(values: &[String], prefix: &str) -> Result<Value, XformError> {
    if values.is_empty() {
        return Err(XformError::UnsupportedTarget);
    }
    values
        .iter()
        .map(|value| safe_string(value).map(|value| Value::String(format!("{prefix}{value}"))))
        .collect::<Result<Vec<_>, _>>()
        .map(Value::Array)
}

fn values_to_values(values: &[String]) -> Result<Value, XformError> {
    if values.is_empty() {
        return Err(XformError::UnsupportedTarget);
    }
    values
        .iter()
        .map(|value| safe_string(value).map(Value::String))
        .collect::<Result<Vec<_>, _>>()
        .map(Value::Array)
}

fn joined_value(values: &[String]) -> Result<Value, XformError> {
    if values.is_empty() {
        return Err(XformError::UnsupportedTarget);
    }
    let values = values
        .iter()
        .map(|value| safe_string(value))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Value::String(values.join(",")))
}

fn joined_port_value(values: &[String]) -> Result<Value, XformError> {
    if values.iter().any(|value| value.contains(':')) {
        return Err(XformError::UnsupportedTarget);
    }
    joined_value(values)
}

fn joined_network_value(values: &[String]) -> Result<Value, XformError> {
    if values
        .iter()
        .any(|value| !matches!(value.as_str(), "tcp" | "udp"))
    {
        return Err(XformError::UnsupportedTarget);
    }
    joined_value(values)
}
