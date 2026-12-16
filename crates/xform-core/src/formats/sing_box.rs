use crate::diagnostics::{Diagnostic, DiagnosticCode, DiagnosticStage, Severity};
use crate::error::XformError;
use crate::formats::contract::{DecodeContext, EncodeContext};
use crate::formats::shared::*;
use crate::model::{
    DnsAction, DnsConfig, DnsRule, Format, Inbound, Node, PartialConfig, PolicyGroup,
    PolicyGroupKind, Presence, ProxyProtocol, RuleExpr, Section, Security, SourceInfo, TargetRef,
    Transport, UnifiedConfig,
};
use serde_json::{Map, Value, json};

pub fn decode(input: &str, context: &DecodeContext) -> Result<PartialConfig, XformError> {
    let input = check_input(input, context)?;
    let value = parse_document(input)?;
    let source_id = source_id(Format::SingBox, context);
    let mut partial = PartialConfig::empty(SourceInfo {
        id: source_id.clone(),
        format: Format::SingBox,
        label: None,
        version: None,
    });
    let root = value.as_object().ok_or(XformError::Parse)?;
    let decoded_inbounds = root.get("inbounds").map(|value| {
        decode_inbounds(
            value,
            &source_id,
            context.max_nodes,
            &mut partial.diagnostics,
        )
    });
    if let Some(Some(inbounds)) = &decoded_inbounds {
        partial.inbounds = Section::Present(inbounds.clone());
    }
    let mut nodes = Vec::new();
    let mut groups = Vec::new();
    if let Some(outbounds) = root.get("outbounds") {
        let entries = outbounds.as_array().ok_or(XformError::Parse)?;
        for (index, outbound) in entries.iter().enumerate() {
            if nodes.len() + groups.len() >= context.max_nodes {
                return Err(XformError::InputLimitExceeded);
            }
            let Some(kind) = string(get(outbound, "type")) else {
                partial.diagnostics.push(warning(
                    DiagnosticCode::InvalidField,
                    DiagnosticStage::Decode,
                    "An outbound without a type was skipped.",
                    &source_id,
                    Some(format!("outbounds[{index}].type")),
                ));
                continue;
            };
            let tag = string(get(outbound, "tag")).unwrap_or_else(|| format!("outbound-{index}"));
            if matches!(kind.as_str(), "selector" | "urltest") {
                if let Some(group) = decode_group(outbound, &kind, &tag, &source_id, index) {
                    groups.push(group);
                }
                continue;
            }
            match decode_node(outbound, &kind, &tag, &source_id, index, &mut partial.diagnostics) {
                Some(node) => nodes.push(node),
                None => partial.diagnostics.push(warning(
                    DiagnosticCode::ProtocolUnsupported,
                    DiagnosticStage::Decode,
                    "This sing-box outbound is not represented by the supported proxy model and was skipped.",
                    &source_id,
                    Some(format!("outbounds[{index}].type")),
                )),
            }
        }
        partial.nodes = Section::Present(nodes);
    }
    if !groups.is_empty() || root.contains_key("outbounds") && groups.is_empty() {
        partial.policy_groups = Section::Present(groups);
    }
    let known = [
        "outbounds",
        "endpoints",
        "route",
        "dns",
        "inbounds",
        "log",
        "ntp",
        "experimental",
        "certificate",
        "services",
    ];
    for (key, item) in root {
        if !known.contains(&key.as_str()) {
            partial.extensions.push(crate::model::ExtensionField {
                format: Format::SingBox,
                scope: "profile".to_owned(),
                path: key.clone(),
                value: item.clone(),
            });
        }
    }
    for key in [
        "endpoints",
        "inbounds",
        "log",
        "ntp",
        "experimental",
        "certificate",
        "services",
    ] {
        if let Some(item) = root.get(key) {
            if key == "inbounds"
                && decoded_inbounds
                    .as_ref()
                    .is_some_and(|decoded| decoded.as_ref().is_some_and(|items| !items.is_empty()))
            {
                continue;
            }
            partial.extensions.push(crate::model::ExtensionField {
                format: Format::SingBox,
                scope: "profile".to_owned(),
                path: key.to_owned(),
                value: item.clone(),
            });
        }
    }
    if let Some(dns) = root.get("dns") {
        partial.dns = decode_dns(dns, &source_id, context.max_nodes)?;
    }
    if let Some(route) = root.get("route") {
        let (rules, extensions) = crate::formats::sing_box_route::decode_route(
            route,
            &source_id,
            context.max_nodes,
            &mut partial.diagnostics,
        )?;
        if let Some(rules) = rules {
            partial.rules = Section::Present(rules);
        }
        partial.extensions.extend(extensions);
    }
    if root.contains_key("log") || root.contains_key("inbounds") && decoded_inbounds == Some(None) {
        partial.diagnostics.push(
            Diagnostic::new(
                DiagnosticCode::ExcludedByScope,
                Severity::Info,
                DiagnosticStage::Decode,
                "Unsupported inbounds and global sections are retained as same-format profile extensions.",
            )
            .at_source(source_id.clone()),
        );
    }
    Ok(partial)
}

fn decode_inbounds(
    value: &Value,
    source_id: &str,
    max_items: usize,
    diagnostics: &mut Vec<crate::diagnostics::Diagnostic>,
) -> Option<Vec<Inbound>> {
    let entries = value.as_array().or_else(|| {
        diagnostics.push(warning(
            DiagnosticCode::InvalidField,
            DiagnosticStage::Decode,
            "The sing-box inbounds section must be an array and was retained as a native profile section.",
            source_id,
            Some("inbounds".to_owned()),
        ));
        None
    })?;
    if entries.len() > max_items {
        diagnostics.push(warning(
            DiagnosticCode::DecodeLimitExceeded,
            DiagnosticStage::Decode,
            "The sing-box inbounds section exceeds the configured item limit and was retained as a native profile section.",
            source_id,
            Some("inbounds".to_owned()),
        ));
        return None;
    }
    let mut inbounds = Vec::with_capacity(entries.len());
    for (index, item) in entries.iter().enumerate() {
        if !item.is_object() {
            diagnostics.push(warning(
                DiagnosticCode::InvalidField,
                DiagnosticStage::Decode,
                "A non-object sing-box inbound was retained as a native profile section.",
                source_id,
                Some(format!("inbounds[{index}]")),
            ));
            return None;
        }
        let Some(kind) = string(get(item, "type")) else {
            diagnostics.push(warning(
                DiagnosticCode::InvalidField,
                DiagnosticStage::Decode,
                "An inbound without a type was retained as a native profile section.",
                source_id,
                Some(format!("inbounds[{index}].type")),
            ));
            return None;
        };
        if !matches!(kind.as_str(), "mixed" | "socks" | "http") {
            diagnostics.push(warning(
                DiagnosticCode::ProtocolUnsupported,
                DiagnosticStage::Decode,
                "This sing-box inbound type is retained as a native profile section.",
                source_id,
                Some(format!("inbounds[{index}].type")),
            ));
            return None;
        }
        if get(item, "listen").is_some_and(|value| !value.is_string())
            || get(item, "listen_port").is_some_and(|value| u16_value(Some(value)).is_none())
            || get(item, "tag").is_some_and(|value| !value.is_string())
        {
            diagnostics.push(warning(
                DiagnosticCode::InvalidField,
                DiagnosticStage::Decode,
                "An inbound listen address, port, or tag has an unsupported value; the section was retained as native data.",
                source_id,
                Some(format!("inbounds[{index}]")),
            ));
            return None;
        }
        if get(item, "users").is_some_and(|value| !value.is_array()) {
            diagnostics.push(warning(
                DiagnosticCode::InvalidField,
                DiagnosticStage::Decode,
                "The sing-box inbound users value is not an array and was retained as native data.",
                source_id,
                Some(format!("inbounds[{index}].users")),
            ));
            return None;
        }
        let users = get(item, "users").and_then(Value::as_array);
        if users.is_some_and(|users| users.len() > 1) {
            diagnostics.push(warning(
                DiagnosticCode::FieldUnrepresentable,
                DiagnosticStage::Decode,
                "Multiple inbound users cannot be represented by the current inbound model; the section was retained as native data.",
                source_id,
                Some(format!("inbounds[{index}].users")),
            ));
            return None;
        }
        let user = users.and_then(|users| users.first());
        if user.is_some_and(|user| {
            !user.is_object()
                || get(user, "username").is_some_and(|value| !value.is_string())
                || get(user, "password").is_some_and(|value| !value.is_string())
        }) {
            diagnostics.push(warning(
                DiagnosticCode::InvalidField,
                DiagnosticStage::Decode,
                "A sing-box inbound user has unsupported fields and was retained as native data.",
                source_id,
                Some(format!("inbounds[{index}].users")),
            ));
            return None;
        }
        let username = user
            .and_then(|user| get(user, "username"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let password = user
            .and_then(|user| get(user, "password"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        if username.is_some() != password.is_some()
            || user.is_some() && username.is_none() && password.is_none()
        {
            diagnostics.push(warning(
                DiagnosticCode::InvalidField,
                DiagnosticStage::Decode,
                "An inbound user must provide both username and password; the section was retained as native data.",
                source_id,
                Some(format!("inbounds[{index}].users")),
            ));
            return None;
        }
        inbounds.push(Inbound {
            id: string(get(item, "tag")).unwrap_or_else(|| format!("inbound-{index}")),
            kind,
            listen: string(get(item, "listen")),
            port: u16_value(get(item, "listen_port")),
            username,
            password,
            extensions: unexpected_fields(item, &["type", "tag", "listen", "listen_port", "users"]),
            provenance: vec![provenance(
                Format::SingBox,
                source_id,
                Some(format!("inbounds[{index}]")),
            )],
        });
    }
    Some(inbounds)
}

fn decode_node(
    value: &Value,
    kind: &str,
    tag: &str,
    source_id: &str,
    index: usize,
    diagnostics: &mut Vec<crate::diagnostics::Diagnostic>,
) -> Option<Node> {
    let protocol_value = match kind {
        "shadowsocks" => {
            json!({"method": get(value, "method")?, "password": get(value, "password")?})
        }
        "vmess" => {
            json!({"uuid": get(value, "uuid")?, "alter_id": get(value, "alter_id").cloned().unwrap_or(Value::from(0)), "security": get(value, "security")})
        }
        "vless" => {
            json!({"uuid": get(value, "uuid")?, "encryption": get(value, "encryption"), "flow": get(value, "flow")})
        }
        "trojan" | "anytls" | "hysteria2" | "tuic" | "socks" | "http" => value.clone(),
        _ => return None,
    };
    let protocol = parse_protocol(kind, &protocol_value)?;
    let server = string(get(value, "server")).filter(|value| !value.is_empty())?;
    let port = u16_value(get(value, "server_port")).filter(|port| *port > 0)?;
    let server_name = get(value, "tls").and_then(|tls| string(get(tls, "server_name")));
    let security = if matches!(protocol, ProxyProtocol::Http { tls: true, .. }) {
        Security::Tls(Default::default())
    } else {
        parse_security(
            get(value, "tls"),
            server_name,
            source_id,
            &format!("outbounds[{index}].tls"),
            diagnostics,
            Format::SingBox,
        )
    };
    let (network, path, host, extra) = parse_singbox_transport(get(value, "transport"));
    let transport = parse_transport(network.as_deref(), path, host, extra);
    let dial = crate::model::DialOptions {
        detour: string(get(value, "detour")).map(TargetRef::Unresolved),
        tcp_fast_open: bool_value(get(value, "tcp_fast_open")),
        udp: bool_value(get(value, "udp_over_tcp")),
        interface: string(get(value, "bind_interface")),
    };
    let known = [
        "type",
        "tag",
        "server",
        "server_port",
        "method",
        "username",
        "password",
        "uuid",
        "alter_id",
        "security",
        "encryption",
        "flow",
        "tls",
        "transport",
        "detour",
        "tcp_fast_open",
        "udp_over_tcp",
        "bind_interface",
        "obfs",
        "congestion_control",
    ];
    let extensions = unexpected_fields(value, &known);
    Some(Node {
        id: node_id(Format::SingBox, source_id, index),
        name: tag.to_owned(),
        server,
        port,
        protocol,
        transport,
        security,
        dial,
        aliases: Vec::new(),
        extensions,
        provenance: vec![provenance(
            Format::SingBox,
            source_id,
            Some(format!("outbounds[{index}]")),
        )],
    })
}

fn parse_singbox_transport(
    value: Option<&Value>,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<Value>,
) {
    let Some(value) = value else {
        return (None, None, None, None);
    };
    let kind = string(get(value, "type"));
    let path = string(get(value, "path")).or_else(|| string(get(value, "service_name")));
    let host = string(get(value, "host"))
        .or_else(|| get(value, "headers").and_then(|headers| string(get(headers, "Host"))));
    (kind, path, host, Some(value.clone()))
}

fn decode_group(
    value: &Value,
    kind: &str,
    tag: &str,
    source_id: &str,
    index: usize,
) -> Option<PolicyGroup> {
    let members = strings(get(value, "outbounds"))
        .into_iter()
        .map(TargetRef::Unresolved)
        .collect();
    let group_kind = match kind {
        "selector" => PolicyGroupKind::Select,
        "urltest" => PolicyGroupKind::UrlTest {
            url: string(get(value, "url")),
            interval: string(get(value, "interval")),
            tolerance: u32_value(get(value, "tolerance")),
        },
        _ => PolicyGroupKind::Opaque {
            name: kind.to_owned(),
            data: value.clone(),
        },
    };
    Some(PolicyGroup {
        id: tag.to_owned(),
        name: tag.to_owned(),
        kind: group_kind,
        members,
        default: string(get(value, "default")).map(TargetRef::Unresolved),
        extensions: unexpected_fields(
            value,
            &[
                "type",
                "tag",
                "outbounds",
                "default",
                "url",
                "interval",
                "tolerance",
            ],
        ),
        provenance: vec![provenance(
            Format::SingBox,
            source_id,
            Some(format!("outbounds[{index}]")),
        )],
    })
}

fn decode_dns(
    value: &Value,
    source_id: &str,
    max_items: usize,
) -> Result<Section<DnsConfig>, XformError> {
    if !value.is_object() {
        return Ok(Section::Present(DnsConfig::default()));
    }
    let servers: Vec<crate::model::DnsServer> = get(value, "servers")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .enumerate()
                .filter_map(|(index, item)| {
                    Some(crate::model::DnsServer {
                        id: string(get(item, "tag")).unwrap_or_else(|| format!("dns-{index}")),
                        address: string(get(item, "address"))
                            .or_else(|| string(get(item, "server")))?,
                        detour: string(get(item, "detour")).map(TargetRef::Unresolved),
                        extensions: unexpected_fields(
                            item,
                            &["tag", "address", "server", "detour"],
                        ),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let mut rules = Vec::new();
    if let Some(value) = get(value, "rules") {
        let entries = value.as_array().ok_or(XformError::Parse)?;
        if entries.len().saturating_add(servers.len()) > max_items {
            return Err(XformError::InputLimitExceeded);
        }
        rules.reserve(entries.len());
        for (index, entry) in entries.iter().enumerate() {
            rules.push(decode_dns_rule(entry, source_id, index, max_items));
        }
    }
    let mut dns = DnsConfig {
        servers,
        rules,
        ..Default::default()
    };
    dns.final_server = string(get(value, "final"));
    dns.extensions = unexpected_fields(value, &["servers", "rules", "final"]);
    Ok(Section::Present(dns))
}

fn decode_dns_rule(value: &Value, source_id: &str, index: usize, max_items: usize) -> DnsRule {
    let raw_expression = serde_json::to_string(value).unwrap_or_default();
    let Some(object) = value.as_object() else {
        return opaque_dns_rule(value, source_id, index, raw_expression);
    };
    let mut remaining = max_items.max(1);
    let expression =
        match crate::formats::sing_box_route::decode_expression(object, 0, &mut remaining, true) {
            Ok(expression) => expression,
            Err(()) => return opaque_dns_rule(value, source_id, index, raw_expression),
        };
    let action = match object.get("action").and_then(Value::as_str) {
        Some("route") | None if object.contains_key("server") => {
            let Some(server) = object
                .get("server")
                .and_then(Value::as_str)
                .filter(|server| !server.is_empty())
            else {
                return opaque_dns_rule(value, source_id, index, raw_expression);
            };
            DnsAction::UseServer(server.to_owned())
        }
        Some("reject") => {
            if object
                .get("method")
                .is_some_and(|method| method.as_str().is_none_or(|method| method != "default"))
            {
                return opaque_dns_rule(value, source_id, index, raw_expression);
            }
            DnsAction::Reject
        }
        Some("predefined") => {
            let predefined = object
                .iter()
                .filter(|(key, _)| ["rcode", "answer", "ns", "extra"].contains(&key.as_str()))
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect();
            DnsAction::Predefined(Value::Object(predefined))
        }
        _ => return opaque_dns_rule(value, source_id, index, raw_expression),
    };
    const MODELED_FIELDS: &[&str] = &[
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
        "action",
        "server",
        "method",
        "rcode",
        "answer",
        "ns",
        "extra",
    ];
    DnsRule {
        expression,
        action,
        extensions: unexpected_fields(value, MODELED_FIELDS),
        provenance: vec![provenance(
            Format::SingBox,
            source_id,
            Some(format!("dns.rules[{index}]")),
        )],
    }
}

fn opaque_dns_rule(value: &Value, source_id: &str, index: usize, raw: String) -> DnsRule {
    DnsRule {
        expression: RuleExpr::Opaque {
            source: Format::SingBox,
            text: format!("dns.rules[{index}]:{raw}"),
        },
        action: DnsAction::Opaque {
            source: Format::SingBox,
            value: value.clone(),
        },
        extensions: Default::default(),
        provenance: vec![provenance(
            Format::SingBox,
            source_id,
            Some(format!("dns.rules[{index}]")),
        )],
    }
}

pub fn encode(config: &UnifiedConfig, context: &EncodeContext) -> Result<String, XformError> {
    if context.target.scope == crate::model::ConversionScope::Fragment {
        let output = crate::formats::sing_box_route::encode_route_fragment(config)?;
        if output.len() > context.max_output_bytes {
            return Err(XformError::InputLimitExceeded);
        }
        return Ok(output);
    }
    if !matches!(
        context.target.scope,
        crate::model::ConversionScope::Nodes
            | crate::model::ConversionScope::Outbounds
            | crate::model::ConversionScope::Profile
    ) {
        return Err(XformError::UnsupportedTarget);
    }
    let mut outbounds = Vec::new();
    for node in &config.nodes {
        outbounds.push(encode_node(node, config)?);
    }
    for group in &config.policy_groups {
        if matches!(
            context.target.scope,
            crate::model::ConversionScope::Outbounds | crate::model::ConversionScope::Profile
        ) {
            outbounds.push(encode_group(group, config)?);
        }
    }
    let mut root = Map::from_iter([("outbounds".to_owned(), Value::Array(outbounds))]);
    if context.target.scope == crate::model::ConversionScope::Profile {
        if !config.inbounds.is_empty() {
            root.insert(
                "inbounds".to_owned(),
                Value::Array(
                    config
                        .inbounds
                        .iter()
                        .map(encode_inbound)
                        .collect::<Result<Vec<_>, _>>()?,
                ),
            );
        }
        if !config.rules.rules.is_empty()
            || config.rules.default.is_some()
            || config
                .extensions
                .iter()
                .any(|field| field.format == Format::SingBox && field.scope == "route")
        {
            let route_fragment = crate::formats::shared::parse_document(
                &crate::formats::sing_box_route::encode_route_fragment(config)?,
            )?;
            if let Some(route) = route_fragment.get("route") {
                root.insert("route".to_owned(), route.clone());
            }
        }
        if let Some(dns) = &config.dns {
            root.insert("dns".to_owned(), encode_dns(dns, config)?);
        }
        if !config.extensions.iter().all(|field| {
            (field.format == Format::SingBox && field.scope == "profile")
                || (field.format == Format::SingBox && field.scope == "route")
        }) {
            return Err(XformError::UnsupportedTarget);
        }
        for field in config
            .extensions
            .iter()
            .filter(|field| field.format == Format::SingBox && field.scope == "profile")
        {
            if root
                .insert(field.path.clone(), field.value.clone())
                .is_some()
            {
                return Err(XformError::UnsupportedTarget);
            }
        }
    }
    let output =
        serde_json::to_string_pretty(&Value::Object(root)).map_err(|_| XformError::Serialize)?;
    if output.len() > context.max_output_bytes {
        return Err(XformError::InputLimitExceeded);
    }
    Ok(output)
}

fn encode_inbound(inbound: &Inbound) -> Result<Value, XformError> {
    if !matches!(inbound.kind.as_str(), "mixed" | "socks" | "http")
        || inbound.username.is_some() != inbound.password.is_some()
    {
        return Err(XformError::UnsupportedTarget);
    }
    let mut value = json!({"type": inbound.kind, "tag": inbound.id});
    if let Some(listen) = &inbound.listen {
        value["listen"] = json!(listen);
    }
    if let Some(port) = inbound.port {
        value["listen_port"] = json!(port);
    }
    if let (Some(username), Some(password)) = (&inbound.username, &inbound.password) {
        value["users"] = json!([{"username": username, "password": password}]);
    }
    let Some(object) = value.as_object_mut() else {
        return Err(XformError::Serialize);
    };
    restore_native_fields(
        object,
        &inbound.extensions,
        &inbound.provenance,
        Format::SingBox,
    )?;
    Ok(value)
}

fn encode_dns(dns: &DnsConfig, config: &UnifiedConfig) -> Result<Value, XformError> {
    let mut value = Map::new();
    let mut servers = Vec::with_capacity(dns.servers.len());
    for server in &dns.servers {
        let mut entry = json!({"tag": server.id, "address": server.address});
        if let Some(detour) = &server.detour {
            entry["detour"] = json!(target_name(detour, config)?);
        }
        for (key, extra) in &server.extensions {
            if entry
                .as_object()
                .is_some_and(|object| object.contains_key(key))
            {
                return Err(XformError::UnsupportedTarget);
            }
            entry[key] = extra.clone();
        }
        servers.push(entry);
    }
    value.insert("servers".to_owned(), Value::Array(servers));
    if !dns.rules.is_empty() {
        value.insert(
            "rules".to_owned(),
            Value::Array(
                dns.rules
                    .iter()
                    .map(encode_dns_rule)
                    .collect::<Result<Vec<_>, _>>()?,
            ),
        );
    }
    let final_server = match (&dns.default_servers, &dns.final_server) {
        (Some(default_servers), Some(final_server))
            if default_servers.len() == 1 && default_servers[0] == *final_server =>
        {
            Some(final_server)
        }
        (Some(default_servers), None) if default_servers.len() == 1 => default_servers.first(),
        (None, final_server) => final_server.as_ref(),
        _ => return Err(XformError::UnsupportedTarget),
    };
    if let Some(final_server) = final_server {
        value.insert("final".to_owned(), json!(final_server));
    }
    for (key, extra) in &dns.extensions {
        if value.contains_key(key) {
            return Err(XformError::UnsupportedTarget);
        }
        value.insert(key.clone(), extra.clone());
    }
    Ok(Value::Object(value))
}

fn encode_dns_rule(rule: &DnsRule) -> Result<Value, XformError> {
    let same_format_native = !rule.provenance.is_empty()
        && rule
            .provenance
            .iter()
            .all(|source| source.format == Format::SingBox);
    if let DnsAction::Opaque { source, value } = &rule.action {
        return if *source == Format::SingBox && same_format_native {
            Ok(value.clone())
        } else {
            Err(XformError::UnsupportedTarget)
        };
    }
    if !rule.extensions.is_empty() && !same_format_native {
        return Err(XformError::UnsupportedTarget);
    }
    let mut fields = crate::formats::sing_box_route::encode_expression_fields(&rule.expression)?;
    match &rule.action {
        DnsAction::UseServer(server) => {
            fields.insert("action".to_owned(), json!("route"));
            fields.insert("server".to_owned(), json!(server));
        }
        DnsAction::Reject => {
            fields.insert("action".to_owned(), json!("reject"));
        }
        DnsAction::Predefined(data) => {
            let Some(data) = data.as_object() else {
                return Err(XformError::UnsupportedTarget);
            };
            fields.insert("action".to_owned(), json!("predefined"));
            for (key, value) in data {
                if !["rcode", "answer", "ns", "extra"].contains(&key.as_str()) {
                    return Err(XformError::UnsupportedTarget);
                }
                fields.insert(key.clone(), value.clone());
            }
        }
        DnsAction::Opaque { .. } => return Err(XformError::UnsupportedTarget),
    }
    for (key, value) in &rule.extensions {
        if fields.insert(key.clone(), value.clone()).is_some() {
            return Err(XformError::UnsupportedTarget);
        }
    }
    Ok(Value::Object(fields))
}

pub(crate) fn dns_rule_encodable(rule: &DnsRule) -> bool {
    encode_dns_rule(rule).is_ok()
}

fn encode_node(node: &Node, config: &UnifiedConfig) -> Result<Value, XformError> {
    let mut value = Map::new();
    let (kind, username, password) = match &node.protocol {
        ProxyProtocol::Shadowsocks { method, password } => {
            value.insert("method".to_owned(), json!(method));
            ("shadowsocks", None, Some(password.as_str()))
        }
        ProxyProtocol::Vmess {
            uuid,
            alter_id,
            cipher,
        } => {
            value.insert("uuid".to_owned(), json!(uuid));
            value.insert("alter_id".to_owned(), json!(alter_id));
            if let Some(cipher) = cipher {
                value.insert("security".to_owned(), json!(cipher));
            }
            ("vmess", None, None)
        }
        ProxyProtocol::Vless {
            uuid,
            encryption,
            flow,
        } => {
            value.insert("uuid".to_owned(), json!(uuid));
            if let Presence::Value(encryption) = encryption {
                value.insert("encryption".to_owned(), json!(encryption));
            }
            if let Some(flow) = flow {
                value.insert("flow".to_owned(), json!(flow));
            }
            ("vless", None, None)
        }
        ProxyProtocol::Trojan { password } => ("trojan", None, Some(password.as_str())),
        ProxyProtocol::Socks { username, password } => {
            ("socks", username.as_deref(), password.as_deref())
        }
        ProxyProtocol::Http {
            username,
            password,
            tls,
        } => {
            if *tls {
                value.insert("tls".to_owned(), json!({"enabled": true}));
            }
            ("http", username.as_deref(), password.as_deref())
        }
        ProxyProtocol::AnyTls {
            password,
            idle_session_check_interval,
            min_idle_session,
        } => {
            if let Some(item) = idle_session_check_interval {
                value.insert("idle_session_check_interval".to_owned(), json!(item));
            }
            if let Some(item) = min_idle_session {
                value.insert("min_idle_session".to_owned(), json!(item));
            }
            ("anytls", None, Some(password.as_str()))
        }
        ProxyProtocol::Hysteria2 {
            password,
            obfs_type,
            obfs_password,
        } => {
            if let Some(kind) = obfs_type {
                value.insert(
                    "obfs".to_owned(),
                    json!({"type": kind, "password": obfs_password}),
                );
            }
            ("hysteria2", None, Some(password.as_str()))
        }
        ProxyProtocol::Tuic {
            uuid,
            password,
            congestion_control,
        } => {
            value.insert("uuid".to_owned(), json!(uuid));
            if let Some(item) = congestion_control {
                value.insert("congestion_control".to_owned(), json!(item));
            }
            ("tuic", None, Some(password.as_str()))
        }
        ProxyProtocol::Opaque { .. } => return Err(XformError::UnsupportedTarget),
    };
    value.insert("type".to_owned(), json!(kind));
    value.insert("tag".to_owned(), json!(node.name));
    value.insert("server".to_owned(), json!(node.server));
    value.insert("server_port".to_owned(), json!(node.port));
    if let Some(user) = username {
        value.insert("username".to_owned(), json!(user));
    }
    if let Some(password) = password {
        value.insert("password".to_owned(), json!(password));
    }
    if let Some(tls) = tls_value(&node.security) {
        value.insert("tls".to_owned(), tls);
    }
    match &node.transport {
        Transport::Tcp => {}
        Transport::WebSocket {
            path,
            host,
            headers,
            ..
        } => {
            let mut transport = json!({"type": "ws"});
            if let Some(path) = path {
                transport["path"] = json!(path);
            }
            if let Some(host) = host {
                transport["headers"] = json!({"Host": host});
            } else if !headers.is_empty() {
                transport["headers"] = json!(headers);
            }
            value.insert("transport".to_owned(), transport);
        }
        Transport::Grpc { service_name, .. } => {
            let mut transport = json!({"type": "grpc"});
            if let Some(name) = service_name {
                transport["service_name"] = json!(name);
            }
            value.insert("transport".to_owned(), transport);
        }
        Transport::Http { path, host, .. } => {
            let mut transport = json!({"type": "http"});
            if let Some(path) = path {
                transport["path"] = json!(path);
            }
            if !host.is_empty() {
                transport["host"] = json!(host);
            }
            value.insert("transport".to_owned(), transport);
        }
        Transport::HttpUpgrade { path, host } => {
            let mut transport = json!({"type": "httpupgrade"});
            if let Some(path) = path {
                transport["path"] = json!(path);
            }
            if let Some(host) = host {
                transport["host"] = json!(host);
            }
            value.insert("transport".to_owned(), transport);
        }
        _ => return Err(XformError::UnsupportedTarget),
    }
    if let Some(detour) = &node.dial.detour {
        value.insert("detour".to_owned(), json!(target_name(detour, config)?));
    }
    restore_native_fields(
        &mut value,
        &node.extensions,
        &node.provenance,
        Format::SingBox,
    )?;
    Ok(Value::Object(value))
}

fn encode_group(group: &PolicyGroup, config: &UnifiedConfig) -> Result<Value, XformError> {
    let kind = match group.kind {
        PolicyGroupKind::Select => "selector",
        PolicyGroupKind::UrlTest { .. } => "urltest",
        _ => return Err(XformError::UnsupportedTarget),
    };
    let mut value = json!({
        "type": kind,
        "tag": group.name,
        "outbounds": group
            .members
            .iter()
            .map(|member| target_name(member, config))
            .collect::<Result<Vec<_>, _>>()?,
    });
    if let Some(default) = &group.default {
        value["default"] = json!(target_name(default, config)?);
    }
    if let PolicyGroupKind::UrlTest {
        url,
        interval,
        tolerance,
    } = &group.kind
    {
        if let Some(url) = url {
            value["url"] = json!(url);
        }
        if let Some(interval) = interval {
            value["interval"] = json!(interval);
        }
        if let Some(tolerance) = tolerance {
            value["tolerance"] = json!(tolerance);
        }
    }
    if let Some(object) = value.as_object_mut() {
        restore_native_fields(
            object,
            &group.extensions,
            &group.provenance,
            Format::SingBox,
        )?;
    }
    Ok(value)
}

fn target_name(target: &TargetRef, config: &UnifiedConfig) -> Result<String, XformError> {
    match target {
        TargetRef::Unresolved(_) | TargetRef::External(_) => Err(XformError::UnsupportedTarget),
        TargetRef::Builtin(name) => Ok(name.clone()),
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
