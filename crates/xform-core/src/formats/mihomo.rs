use crate::diagnostics::{Diagnostic, DiagnosticCode, DiagnosticStage, Severity};
use crate::error::XformError;
use crate::formats::contract::{DecodeContext, EncodeContext};
use crate::formats::shared::*;
use crate::model::{
    DnsAction, DnsConfig, DnsRule, DnsServer, Format, Matcher, Node, PartialConfig, PolicyGroup,
    PolicyGroupKind, Presence, ProxyProtocol, Rule, RuleAction, RuleExpr, RuleModel, Section,
    Security, SourceInfo, TargetRef, TlsConfig, Transport, UnifiedConfig,
};
use serde_json::{Map, Value, json};

pub fn decode(input: &str, context: &DecodeContext) -> Result<PartialConfig, XformError> {
    let input = check_input(input, context)?;
    let value = parse_document(input)?;
    let source_id = source_id(Format::Mihomo, context);
    let mut partial = PartialConfig::empty(SourceInfo {
        id: source_id.clone(),
        format: Format::Mihomo,
        label: None,
        version: None,
    });
    let root = value.as_object().ok_or(XformError::Parse)?;
    if let Some(proxies_value) = root.get("proxies") {
        let proxies = proxies_value.as_array().ok_or(XformError::Parse)?;
        let mut nodes = Vec::new();
        for (index, proxy) in proxies.iter().enumerate() {
            if nodes.len() >= context.max_nodes {
                return Err(XformError::InputLimitExceeded);
            }
            let Some(kind) = string(get(proxy, "type")) else {
                partial.diagnostics.push(warning(
                    DiagnosticCode::InvalidField,
                    DiagnosticStage::Decode,
                    "A Mihomo proxy without a type was skipped.",
                    &source_id,
                    Some(format!("proxies[{index}].type")),
                ));
                continue;
            };
            match decode_node(proxy, &kind, &source_id, index, &mut partial.diagnostics) {
                Some(node) => nodes.push(node),
                None => partial.diagnostics.push(warning(
                    DiagnosticCode::ProtocolUnsupported, DiagnosticStage::Decode,
                    "This Mihomo proxy is not represented by the supported proxy model and was skipped.",
                    &source_id, Some(format!("proxies[{index}].type")),
                )),
            }
        }
        partial.nodes = Section::Present(nodes);
    }
    if let Some(groups_value) = root.get("proxy-groups") {
        let groups = groups_value.as_array().ok_or(XformError::Parse)?;
        let mut output = Vec::new();
        for (index, item) in groups.iter().enumerate() {
            if let Some(group) = decode_group(item, &source_id, index) {
                output.push(group);
            }
        }
        partial.policy_groups = Section::Present(output);
    }
    if let Some(rules_value) = root.get("rules") {
        let Some(rules) = rules_value.as_array() else {
            return Err(XformError::Parse);
        };
        let mut parsed_rules = Vec::new();
        for (index, item) in rules.iter().enumerate() {
            let Some(value) = item.as_str() else {
                partial.diagnostics.push(warning(
                    DiagnosticCode::InvalidField,
                    DiagnosticStage::Decode,
                    "A Mihomo rule that is not a string was skipped.",
                    &source_id,
                    Some(format!("rules[{index}]")),
                ));
                continue;
            };
            match parse_rule(value, &source_id, index) {
                Some(rule) => parsed_rules.push(rule),
                None => partial.diagnostics.push(warning(
                    DiagnosticCode::ProtocolUnsupported,
                    DiagnosticStage::Decode,
                    "This Mihomo rule is outside the supported rule subset and was skipped.",
                    &source_id,
                    Some(format!("rules[{index}]")),
                )),
            }
        }
        partial.rules = Section::Present(RuleModel {
            rules: parsed_rules,
            default: None,
        });
    }
    let known = [
        "proxies",
        "proxy-groups",
        "rules",
        "dns",
        "rule-providers",
        "proxy-providers",
        "port",
        "socks-port",
        "mixed-port",
        "redir-port",
        "tproxy-port",
        "allow-lan",
        "bind-address",
        "mode",
        "log-level",
        "ipv6",
        "tun",
        "listeners",
        "profile",
        "external-controller",
        "secret",
        "hosts",
        "sniffer",
        "ntp",
    ];
    for (key, item) in root {
        if !known.contains(&key.as_str()) {
            partial.extensions.push(crate::model::ExtensionField {
                format: Format::Mihomo,
                scope: "profile".to_owned(),
                path: key.clone(),
                value: item.clone(),
            });
        }
    }
    if let Some(dns) = root.get("dns") {
        partial.dns = decode_dns(dns, &source_id, context.max_nodes)?;
    }
    if root.contains_key("log-level") || root.contains_key("ipv6") {
        partial.global = Section::Present(crate::model::GlobalConfig {
            log_level: string(root.get("log-level")),
            ipv6: bool_value(root.get("ipv6")),
            extensions: Default::default(),
        });
    }
    for key in [
        "rule-providers",
        "proxy-providers",
        "port",
        "socks-port",
        "mixed-port",
        "redir-port",
        "tproxy-port",
        "allow-lan",
        "bind-address",
        "mode",
        "tun",
        "listeners",
        "profile",
        "external-controller",
        "secret",
        "hosts",
        "sniffer",
        "ntp",
    ] {
        if let Some(item) = root.get(key) {
            partial.extensions.push(crate::model::ExtensionField {
                format: Format::Mihomo,
                scope: "profile".to_owned(),
                path: key.to_owned(),
                value: item.clone(),
            });
        }
    }
    if root.contains_key("rules")
        || root.contains_key("dns")
        || root.contains_key("tun")
        || root.contains_key("listeners")
    {
        partial.diagnostics.push(Diagnostic::new(
            DiagnosticCode::ExcludedByScope, Severity::Info, DiagnosticStage::Decode,
            "Mihomo rules, DNS, TUN, and listeners are retained as profile data but are not emitted by the current node-scope generator.",
        ).at_source(source_id));
    }
    Ok(partial)
}

fn decode_node(
    value: &Value,
    kind: &str,
    source_id: &str,
    index: usize,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<Node> {
    let mut protocol_value = match kind {
        "ss" => json!({"method": get(value, "cipher")?, "password": get(value, "password")?}),
        "vmess" => {
            json!({"uuid": get(value, "uuid")?, "alter_id": get(value, "alterId").cloned().unwrap_or(Value::from(0)), "cipher": get(value, "cipher")})
        }
        "vless" => {
            json!({"uuid": get(value, "uuid")?, "encryption": get(value, "encryption"), "flow": get(value, "flow")})
        }
        "trojan" | "anytls" | "hysteria2" | "tuic" | "socks5" | "http" => value.clone(),
        _ => return None,
    };
    if kind == "hysteria2" {
        if let Some(obfs) = get(value, "obfs") {
            protocol_value["obfs"] = obfs.clone();
        }
        if let Some(password) = get(value, "obfs-password") {
            protocol_value["obfs-password"] = password.clone();
        }
    }
    if kind == "tuic" {
        if let Some(congestion) = get(value, "congestion-controller") {
            protocol_value["congestion-control"] = congestion.clone();
        }
    }
    let protocol = parse_protocol(kind, &protocol_value)?;
    let server = string(get(value, "server")).filter(|server| !server.is_empty())?;
    let port = u16_value(get(value, "port")).filter(|port| *port > 0)?;
    let name = string(get(value, "name")).unwrap_or_else(|| format!("{server}:{port}"));
    let tls_enabled = bool_value(get(value, "tls")) == Some(true);
    let reality = get(value, "reality-opts");
    let security = if let Some(reality) = reality {
        let public_key = string(get(reality, "public-key")).unwrap_or_default();
        if public_key.is_empty() {
            diagnostics.push(warning(DiagnosticCode::InvalidField, DiagnosticStage::Decode, "Mihomo Reality settings are missing the public key; this node was retained as opaque security.", source_id, Some(format!("proxies[{index}].reality-opts.public-key"))));
            Security::Opaque {
                name: "reality-invalid".to_owned(),
                data: reality.clone(),
            }
        } else {
            Security::Reality(crate::model::RealityConfig {
                public_key,
                short_id: string(get(reality, "short-id")).unwrap_or_default(),
                server_name: string(get(value, "servername")),
                spider_x: string(get(reality, "spider-x")),
                fingerprint: string(get(value, "client-fingerprint")),
            })
        }
    } else if tls_enabled {
        let allow_insecure = value
            .as_object()
            .and_then(|map| map.get("skip-cert-verify"))
            .and_then(|value| bool_value(Some(value)))
            .map(Presence::Value)
            .unwrap_or(Presence::Absent);
        Security::Tls(TlsConfig {
            server_name: string(get(value, "servername")),
            alpn: strings(get(value, "alpn")),
            allow_insecure,
            certificate_sha256: string(get(value, "fingerprint")),
            verify_name: string(get(value, "verify-name")),
            utls_fingerprint: string(get(value, "client-fingerprint")),
            ech: get(value, "ech").cloned(),
        })
    } else if matches!(protocol, ProxyProtocol::Http { tls: true, .. }) {
        Security::Tls(TlsConfig::default())
    } else {
        Security::None
    };
    let (network, transport_options) = parse_mihomo_transport(value);
    let path = transport_options
        .as_ref()
        .and_then(|options| string(get(options, "path")));
    let host = transport_options.as_ref().and_then(|options| {
        string(get(options, "headers").and_then(|headers| get(headers, "Host")))
            .or_else(|| string(get(options, "host")))
    });
    let transport = parse_transport(network.as_deref(), path, host, transport_options);
    let known = [
        "name",
        "type",
        "server",
        "port",
        "cipher",
        "password",
        "uuid",
        "alterId",
        "encryption",
        "flow",
        "tls",
        "skip-cert-verify",
        "servername",
        "alpn",
        "fingerprint",
        "verify-name",
        "client-fingerprint",
        "ech",
        "reality-opts",
        "network",
        "ws-opts",
        "grpc-opts",
        "h2-opts",
        "http-upgrade-opts",
        "username",
        "obfs",
        "obfs-password",
        "congestion-controller",
        "udp",
        "tfo",
        "dialer-proxy",
        "interface-name",
    ];
    let extensions = unexpected_fields(value, &known);
    Some(Node {
        id: node_id(Format::Mihomo, source_id, index),
        name,
        server,
        port,
        protocol,
        transport,
        security,
        dial: crate::model::DialOptions {
            detour: string(get(value, "dialer-proxy")).map(TargetRef::Unresolved),
            tcp_fast_open: bool_value(get(value, "tfo")),
            udp: bool_value(get(value, "udp")),
            interface: string(get(value, "interface-name")),
        },
        aliases: Vec::new(),
        extensions,
        provenance: vec![provenance(
            Format::Mihomo,
            source_id,
            Some(format!("proxies[{index}]")),
        )],
    })
}

fn parse_mihomo_transport(value: &Value) -> (Option<String>, Option<Value>) {
    let Some(network) = string(get(value, "network")) else {
        return (None, None);
    };
    let key = match network.as_str() {
        "ws" => "ws-opts",
        "grpc" => "grpc-opts",
        "http" | "h2" => "h2-opts",
        "http-upgrade" => "http-upgrade-opts",
        _ => return (Some(network), None),
    };
    (Some(network), get(value, key).cloned())
}

fn decode_group(value: &Value, source_id: &str, index: usize) -> Option<PolicyGroup> {
    let name = string(get(value, "name"))?;
    let kind_name = string(get(value, "type"))?;
    let kind = match kind_name.as_str() {
        "select" => PolicyGroupKind::Select,
        "url-test" => PolicyGroupKind::UrlTest {
            url: string(get(value, "url")),
            interval: string(get(value, "interval")),
            tolerance: u32_value(get(value, "tolerance")),
        },
        "fallback" => PolicyGroupKind::Fallback {
            url: string(get(value, "url")),
            interval: string(get(value, "interval")),
        },
        "load-balance" => PolicyGroupKind::LoadBalance {
            strategy: string(get(value, "strategy")),
        },
        other => PolicyGroupKind::Opaque {
            name: other.to_owned(),
            data: value.clone(),
        },
    };
    Some(PolicyGroup {
        id: name.clone(),
        name,
        kind,
        members: strings(get(value, "proxies"))
            .into_iter()
            .map(TargetRef::Unresolved)
            .collect(),
        default: string(get(value, "now")).map(TargetRef::Unresolved),
        extensions: unexpected_fields(
            value,
            &[
                "name",
                "type",
                "proxies",
                "url",
                "interval",
                "tolerance",
                "now",
            ],
        ),
        provenance: vec![provenance(
            Format::Mihomo,
            source_id,
            Some(format!("proxy-groups[{index}]")),
        )],
    })
}

fn parse_rule(value: &str, source_id: &str, index: usize) -> Option<Rule> {
    let fields = split_rule_fields(value)?;
    if fields.len() < 2 {
        return None;
    }
    let mut field_end = fields.len();
    let mut no_resolve = false;
    let mut source_ip = false;
    while field_end > 1 {
        let option = fields[field_end - 1].trim();
        if option.eq_ignore_ascii_case("no-resolve") && !no_resolve {
            no_resolve = true;
            field_end -= 1;
        } else if option.eq_ignore_ascii_case("src") && !source_ip {
            source_ip = true;
            field_end -= 1;
        } else {
            break;
        }
    }
    let action_index = field_end.checked_sub(1)?;
    let action_value = fields.get(action_index)?.trim();
    if !safe_rule_token(action_value) {
        return None;
    }
    let expression_text = fields[..action_index].join(",");
    let mut expression = parse_rule_expression(&expression_text, 0)?;
    if source_ip {
        if no_resolve {
            return None;
        }
        expression = target_ip_expression_to_source_ip(expression)?;
    }
    if no_resolve && !no_resolve_applies_to_target_ip(&expression) {
        return None;
    }
    let action = parse_rule_action(action_value)?;
    Some(Rule {
        id: format!("mihomo:{source_id}:{index}"),
        expression,
        action,
        no_resolve,
        continue_matching: false,
        extensions: Map::new().into_iter().collect(),
        provenance: vec![provenance(
            Format::Mihomo,
            source_id,
            Some(format!("rules[{index}]")),
        )],
    })
}

fn target_ip_expression_to_source_ip(expression: RuleExpr) -> Option<RuleExpr> {
    match expression {
        RuleExpr::Match(Matcher::IpCidr(values)) => {
            Some(RuleExpr::Match(Matcher::SourceIp(values)))
        }
        RuleExpr::Match(Matcher::GeoIp(values)) => {
            Some(RuleExpr::Match(Matcher::SourceGeoIp(values)))
        }
        _ => None,
    }
}

fn split_rule_fields(value: &str) -> Option<Vec<&str>> {
    let mut fields = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (index, character) in value.char_indices() {
        match character {
            '(' => depth = depth.checked_add(1)?,
            ')' => {
                depth = depth.checked_sub(1)?;
            }
            ',' if depth == 0 => {
                fields.push(value[start..index].trim());
                start = index + character.len_utf8();
            }
            _ => {}
        }
    }
    if depth != 0 {
        return None;
    }
    fields.push(value[start..].trim());
    Some(fields)
}

fn parse_rule_expression(value: &str, depth: usize) -> Option<RuleExpr> {
    if depth >= 32 {
        return None;
    }
    let fields = split_rule_fields(value)?;
    let kind = fields.first()?.to_ascii_uppercase();
    match kind.as_str() {
        "AND" | "OR" | "NOT" if fields.len() == 2 => {
            let children = parse_rule_group(fields[1], depth + 1)?;
            match kind.as_str() {
                "AND" if children.len() >= 2 => Some(RuleExpr::All(children)),
                "OR" if children.len() >= 2 => Some(RuleExpr::Any(children)),
                "NOT" if children.len() == 1 => {
                    Some(RuleExpr::Not(Box::new(children.into_iter().next()?)))
                }
                _ => None,
            }
        }
        "MATCH" if fields.len() == 1 => Some(RuleExpr::Match(Matcher::MatchAll)),
        _ if fields.len() == 2 && safe_rule_token(fields[1]) => {
            Some(RuleExpr::Match(parse_rule_matcher(&kind, fields[1])?))
        }
        _ => None,
    }
}

fn parse_rule_group(value: &str, depth: usize) -> Option<Vec<RuleExpr>> {
    let inner = strip_rule_parentheses(value)?;
    let children = split_rule_fields(inner)?;
    if children.is_empty() {
        return None;
    }
    children
        .into_iter()
        .map(|child| parse_rule_expression(strip_rule_parentheses(child)?, depth))
        .collect()
}

fn strip_rule_parentheses(value: &str) -> Option<&str> {
    let value = value.trim();
    if !value.starts_with('(') || !value.ends_with(')') {
        return None;
    }
    let mut depth = 0usize;
    let last_index = value.len() - 1;
    for (index, character) in value.char_indices() {
        match character {
            '(' => depth = depth.checked_add(1)?,
            ')' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 && index != last_index {
                    return None;
                }
            }
            _ => {}
        }
    }
    (depth == 0).then_some(&value[1..last_index])
}

fn parse_rule_matcher(kind: &str, value: &str) -> Option<Matcher> {
    let values = vec![value.to_owned()];
    match kind {
        "DOMAIN" => Some(Matcher::DomainExact(values)),
        "DOMAIN-SUFFIX" => Some(Matcher::DomainSuffix(values)),
        "DOMAIN-KEYWORD" => Some(Matcher::DomainKeyword(values)),
        "DOMAIN-REGEX" => Some(Matcher::DomainRegex(values)),
        "IP-CIDR" | "IP-CIDR6" => Some(Matcher::IpCidr(values)),
        "SRC-IP-CIDR" => Some(Matcher::SourceIp(values)),
        "GEOIP" => Some(Matcher::GeoIp(values)),
        "SRC-GEOIP" => Some(Matcher::SourceGeoIp(values)),
        "GEOSITE" => Some(Matcher::GeoSite(values)),
        "RULE-SET" => Some(Matcher::RuleSet(values)),
        "DST-PORT" => Some(Matcher::Port(values)),
        "SRC-PORT" => Some(Matcher::SourcePort(values)),
        "NETWORK" => Some(Matcher::Network(values)),
        "IN-NAME" => Some(Matcher::Inbound(values)),
        _ => None,
    }
}

fn parse_rule_action(value: &str) -> Option<RuleAction> {
    if value.eq_ignore_ascii_case("REJECT") {
        Some(RuleAction::Reject { method: None })
    } else if safe_rule_token(value) {
        Some(RuleAction::Route(TargetRef::Unresolved(value.to_owned())))
    } else {
        None
    }
}

fn decode_dns(
    value: &Value,
    source_id: &str,
    max_items: usize,
) -> Result<Section<DnsConfig>, XformError> {
    let Some(map) = value.as_object() else {
        return Ok(Section::Present(DnsConfig::default()));
    };
    let mut dns = DnsConfig::default();
    dns.extensions = unexpected_fields(value, &["nameserver", "nameserver-policy"]);
    if let Some(nameservers) = map.get("nameserver") {
        if let Some(nameservers) = nameservers.as_array() {
            if nameservers.len() > max_items {
                return Err(XformError::InputLimitExceeded);
            }
            if nameservers
                .iter()
                .all(|value| value.as_str().is_some_and(|address| !address.is_empty()))
            {
                dns.default_servers = Some(Vec::with_capacity(nameservers.len()));
                for (index, value) in nameservers.iter().enumerate() {
                    let address = value.as_str().expect("validated nameserver").to_owned();
                    let id = format!("dns-{index}");
                    dns.default_servers
                        .as_mut()
                        .expect("explicit default-server list")
                        .push(id.clone());
                    dns.servers.push(DnsServer {
                        id,
                        address,
                        detour: None,
                        extensions: Default::default(),
                    });
                }
            } else {
                dns.extensions
                    .insert("nameserver".to_owned(), nameservers.clone().into());
            }
        } else {
            dns.extensions
                .insert("nameserver".to_owned(), nameservers.clone());
        }
    }
    if let Some(policy) = map.get("nameserver-policy") {
        if policy
            .as_object()
            .is_some_and(|entries| entries.len().saturating_add(dns.servers.len()) > max_items)
        {
            return Err(XformError::InputLimitExceeded);
        }
        let parsed = policy.as_object().and_then(|entries| {
            entries
                .iter()
                .map(|(pattern, server)| {
                    let (matcher, canonical_pattern) = mihomo_dns_pattern(pattern)?;
                    let address = server.as_str()?.to_owned();
                    if address.is_empty() {
                        return None;
                    }
                    Some((matcher, canonical_pattern, address))
                })
                .collect::<Option<Vec<_>>>()
        });
        if let Some(entries) = parsed {
            for (index, (matcher, _, address)) in entries.into_iter().enumerate() {
                let server_id = dns
                    .servers
                    .iter()
                    .find(|server| server.address == address)
                    .map(|server| server.id.clone())
                    .unwrap_or_else(|| {
                        let id = format!("dns-policy-{index}");
                        dns.servers.push(DnsServer {
                            id: id.clone(),
                            address,
                            detour: None,
                            extensions: Default::default(),
                        });
                        id
                    });
                dns.rules.push(DnsRule {
                    expression: RuleExpr::Match(matcher),
                    action: DnsAction::UseServer(server_id),
                    extensions: Default::default(),
                    provenance: vec![provenance(
                        Format::Mihomo,
                        source_id,
                        Some(format!("dns.nameserver-policy[{index}]")),
                    )],
                });
            }
        } else {
            // Keep the entire policy map if any entry uses a Mihomo pattern or value
            // outside the deliberately narrow domain-to-single-server mapping.
            dns.extensions
                .insert("nameserver-policy".to_owned(), policy.clone());
        }
    }
    Ok(Section::Present(dns))
}

fn mihomo_dns_pattern(value: &str) -> Option<(Matcher, String)> {
    if let Some(suffix) = value.strip_prefix("+.") {
        if !valid_dns_domain(suffix) {
            return None;
        }
        return Some((
            Matcher::DomainSuffix(vec![suffix.to_owned()]),
            format!("+.{suffix}"),
        ));
    }
    if !valid_dns_domain(value) {
        return None;
    }
    Some((
        Matcher::DomainExact(vec![value.to_owned()]),
        value.to_owned(),
    ))
}

fn valid_dns_domain(value: &str) -> bool {
    !value.is_empty()
        && value == value.trim()
        && !value.chars().any(|character| {
            character.is_whitespace()
                || character.is_control()
                || matches!(character, '*' | '/' | ':' | '\\')
        })
        && !value.starts_with('.')
        && !value.ends_with('.')
}

pub fn encode(config: &UnifiedConfig, context: &EncodeContext) -> Result<String, XformError> {
    if !matches!(
        context.target.scope,
        crate::model::ConversionScope::Nodes
            | crate::model::ConversionScope::Outbounds
            | crate::model::ConversionScope::Profile
            | crate::model::ConversionScope::Fragment
    ) {
        return Err(XformError::UnsupportedTarget);
    }
    let mut root = Map::new();
    if context.target.scope == crate::model::ConversionScope::Fragment {
        let rules = encode_rules(&config.rules, config)?;
        root.insert("rules".to_owned(), Value::Array(rules));
        let output =
            serde_yaml_ng::to_string(&Value::Object(root)).map_err(|_| XformError::Serialize)?;
        if output.len() > context.max_output_bytes {
            return Err(XformError::InputLimitExceeded);
        }
        return Ok(output);
    }
    let mut proxies = Vec::new();
    for node in &config.nodes {
        proxies.push(encode_node(node, config)?);
    }
    root.insert("proxies".to_owned(), Value::Array(proxies));
    if matches!(
        context.target.scope,
        crate::model::ConversionScope::Outbounds | crate::model::ConversionScope::Profile
    ) && !config.policy_groups.is_empty()
    {
        root.insert(
            "proxy-groups".to_owned(),
            Value::Array(
                config
                    .policy_groups
                    .iter()
                    .map(|group| encode_group(group, config))
                    .collect::<Result<Vec<_>, _>>()?,
            ),
        );
    }
    if context.target.scope == crate::model::ConversionScope::Profile {
        root.insert(
            "rules".to_owned(),
            Value::Array(encode_rules(&config.rules, config)?),
        );
        if let Some(dns) = &config.dns {
            root.insert("dns".to_owned(), encode_dns(dns)?);
        }
        if let Some(level) = &config.global.log_level {
            root.insert("log-level".to_owned(), json!(level));
        }
        if let Some(ipv6) = config.global.ipv6 {
            root.insert("ipv6".to_owned(), json!(ipv6));
        }
        if !config.global.extensions.is_empty() {
            return Err(XformError::UnsupportedTarget);
        }
        if !config
            .extensions
            .iter()
            .all(|field| field.format == Format::Mihomo && field.scope == "profile")
        {
            return Err(XformError::UnsupportedTarget);
        }
        for field in config
            .extensions
            .iter()
            .filter(|field| field.format == Format::Mihomo && field.scope == "profile")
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
        serde_yaml_ng::to_string(&Value::Object(root)).map_err(|_| XformError::Serialize)?;
    if output.len() > context.max_output_bytes {
        return Err(XformError::InputLimitExceeded);
    }
    Ok(output)
}

fn encode_dns(dns: &DnsConfig) -> Result<Value, XformError> {
    let mut value = Map::new();
    let default_servers = match &dns.default_servers {
        Some(server_ids) => Some(
            server_ids
                .iter()
                .map(|server_id| {
                    dns.servers
                        .iter()
                        .find(|server| &server.id == server_id)
                        .map(|server| Value::String(server.address.clone()))
                        .ok_or(XformError::UnsupportedTarget)
                })
                .collect::<Result<Vec<_>, _>>()?,
        ),
        None => dns
            .final_server
            .as_ref()
            .map(|server_id| {
                dns.servers
                    .iter()
                    .find(|server| &server.id == server_id)
                    .map(|server| vec![Value::String(server.address.clone())])
                    .ok_or(XformError::UnsupportedTarget)
            })
            .transpose()?,
    };
    if let Some(default_servers) = default_servers {
        value.insert("nameserver".to_owned(), Value::Array(default_servers));
    }
    let mut policies = Map::new();
    for rule in &dns.rules {
        for (pattern, address) in mihomo_dns_rule_policy_entries(rule, dns)? {
            if policies
                .get(&pattern)
                .is_some_and(|existing| existing.as_str() != Some(address.as_str()))
            {
                return Err(XformError::UnsupportedTarget);
            }
            policies.insert(pattern, Value::String(address));
        }
    }
    if !policies.is_empty() {
        value.insert("nameserver-policy".to_owned(), Value::Object(policies));
    }
    for (key, extra) in &dns.extensions {
        if value.contains_key(key) {
            return Err(XformError::UnsupportedTarget);
        }
        value.insert(key.clone(), extra.clone());
    }
    Ok(Value::Object(value))
}

fn mihomo_dns_rule_patterns(rule: &DnsRule) -> Result<Vec<String>, XformError> {
    if !rule.extensions.is_empty() {
        return Err(XformError::UnsupportedTarget);
    }
    let values = match &rule.expression {
        RuleExpr::Match(Matcher::DomainExact(values)) => values
            .iter()
            .map(|value| {
                if valid_dns_domain(value) {
                    Ok(value.clone())
                } else {
                    Err(XformError::UnsupportedTarget)
                }
            })
            .collect::<Result<Vec<_>, _>>()?,
        RuleExpr::Match(Matcher::DomainSuffix(values)) => values
            .iter()
            .map(|value| {
                if !valid_dns_domain(value) {
                    return Err(XformError::UnsupportedTarget);
                }
                Ok(format!("+.{value}"))
            })
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err(XformError::UnsupportedTarget),
    };
    if values.is_empty() || !matches!(&rule.action, DnsAction::UseServer(_)) {
        return Err(XformError::UnsupportedTarget);
    }
    Ok(values)
}

fn mihomo_dns_rule_policy_entries(
    rule: &DnsRule,
    dns: &DnsConfig,
) -> Result<Vec<(String, String)>, XformError> {
    let DnsAction::UseServer(server_id) = &rule.action else {
        return Err(XformError::UnsupportedTarget);
    };
    let address = dns
        .servers
        .iter()
        .find(|server| &server.id == server_id)
        .map(|server| server.address.clone())
        .ok_or(XformError::UnsupportedTarget)?;
    Ok(mihomo_dns_rule_patterns(rule)?
        .into_iter()
        .map(|pattern| (pattern, address.clone()))
        .collect())
}

pub(crate) fn dns_rule_encodable(rule: &DnsRule) -> bool {
    mihomo_dns_rule_patterns(rule).is_ok()
        && rule.extensions.is_empty()
        && matches!(&rule.action, DnsAction::UseServer(_))
}

pub(crate) fn dns_rule_policy_entries(
    rule: &DnsRule,
    dns: &DnsConfig,
) -> Option<Vec<(String, String)>> {
    mihomo_dns_rule_policy_entries(rule, dns).ok()
}

fn encode_node(node: &Node, config: &UnifiedConfig) -> Result<Value, XformError> {
    let mut value = Map::new();
    let kind = match &node.protocol {
        ProxyProtocol::Shadowsocks { method, password } => {
            value.insert("cipher".to_owned(), json!(method));
            value.insert("password".to_owned(), json!(password));
            "ss"
        }
        ProxyProtocol::Vmess {
            uuid,
            alter_id,
            cipher,
        } => {
            value.insert("uuid".to_owned(), json!(uuid));
            value.insert("alterId".to_owned(), json!(alter_id));
            value.insert(
                "cipher".to_owned(),
                json!(cipher.as_deref().unwrap_or("auto")),
            );
            "vmess"
        }
        ProxyProtocol::Vless {
            uuid,
            encryption,
            flow,
        } => {
            value.insert("uuid".to_owned(), json!(uuid));
            if let Presence::Value(encryption_value) = encryption {
                value.insert("encryption".to_owned(), json!(encryption_value));
            }
            if let Some(flow) = flow {
                value.insert("flow".to_owned(), json!(flow));
            }
            "vless"
        }
        ProxyProtocol::Trojan { password } => {
            value.insert("password".to_owned(), json!(password));
            "trojan"
        }
        ProxyProtocol::Socks { username, password } => {
            if let Some(username) = username {
                value.insert("username".to_owned(), json!(username));
            }
            if let Some(password) = password {
                value.insert("password".to_owned(), json!(password));
            }
            "socks5"
        }
        ProxyProtocol::Http {
            username,
            password,
            tls,
        } => {
            if let Some(username) = username {
                value.insert("username".to_owned(), json!(username));
            }
            if let Some(password) = password {
                value.insert("password".to_owned(), json!(password));
            }
            if *tls {
                value.insert("tls".to_owned(), json!(true));
            }
            "http"
        }
        ProxyProtocol::AnyTls {
            password,
            idle_session_check_interval,
            min_idle_session,
        } => {
            value.insert("password".to_owned(), json!(password));
            if let Some(item) = idle_session_check_interval {
                value.insert("idle-session-check-interval".to_owned(), json!(item));
            }
            if let Some(item) = min_idle_session {
                value.insert("min-idle-session".to_owned(), json!(item));
            }
            "anytls"
        }
        ProxyProtocol::Hysteria2 {
            password,
            obfs_type,
            obfs_password,
        } => {
            value.insert("password".to_owned(), json!(password));
            if let Some(item) = obfs_type {
                value.insert("obfs".to_owned(), json!(item));
            }
            if let Some(item) = obfs_password {
                value.insert("obfs-password".to_owned(), json!(item));
            }
            "hysteria2"
        }
        ProxyProtocol::Tuic {
            uuid,
            password,
            congestion_control,
        } => {
            value.insert("uuid".to_owned(), json!(uuid));
            value.insert("password".to_owned(), json!(password));
            if let Some(item) = congestion_control {
                value.insert("congestion-controller".to_owned(), json!(item));
            }
            "tuic"
        }
        ProxyProtocol::Opaque { .. } => return Err(XformError::UnsupportedTarget),
    };
    value.insert("type".to_owned(), json!(kind));
    value.insert("name".to_owned(), json!(node.name));
    value.insert("server".to_owned(), json!(node.server));
    value.insert("port".to_owned(), json!(node.port));
    match &node.security {
        Security::None => {}
        Security::Tls(tls) => {
            value.insert("tls".to_owned(), json!(true));
            if let Some(name) = &tls.server_name {
                value.insert("servername".to_owned(), json!(name));
            }
            if let Presence::Value(insecure) = tls.allow_insecure {
                value.insert("skip-cert-verify".to_owned(), json!(insecure));
            }
            if !tls.alpn.is_empty() {
                value.insert("alpn".to_owned(), json!(tls.alpn));
            }
            if let Some(fp) = &tls.utls_fingerprint {
                value.insert("client-fingerprint".to_owned(), json!(fp));
            }
            if let Some(pin) = &tls.certificate_sha256 {
                value.insert("fingerprint".to_owned(), json!(pin));
            }
            if let Some(ech) = &tls.ech {
                value.insert("ech".to_owned(), ech.clone());
            }
        }
        Security::Reality(reality) => {
            value.insert("tls".to_owned(), json!(true));
            value.insert("servername".to_owned(), json!(reality.server_name));
            value.insert("reality-opts".to_owned(), json!({"public-key": reality.public_key, "short-id": reality.short_id, "spider-x": reality.spider_x}));
            if let Some(fp) = &reality.fingerprint {
                value.insert("client-fingerprint".to_owned(), json!(fp));
            }
        }
        Security::Opaque { .. } => return Err(XformError::UnsupportedTarget),
    }
    encode_transport(&node.transport, &mut value)?;
    if let Some(detour) = &node.dial.detour {
        value.insert(
            "dialer-proxy".to_owned(),
            json!(target_name(detour, config)?),
        );
    }
    if let Some(tfo) = node.dial.tcp_fast_open {
        value.insert("tfo".to_owned(), json!(tfo));
    }
    if let Some(udp) = node.dial.udp {
        value.insert("udp".to_owned(), json!(udp));
    }
    if let Some(interface) = &node.dial.interface {
        value.insert("interface-name".to_owned(), json!(interface));
    }
    restore_native_fields(
        &mut value,
        &node.extensions,
        &node.provenance,
        Format::Mihomo,
    )?;
    Ok(Value::Object(value))
}

fn encode_transport(
    transport: &Transport,
    proxy: &mut Map<String, Value>,
) -> Result<(), XformError> {
    match transport {
        Transport::Tcp => {}
        Transport::WebSocket {
            path,
            host,
            early_data,
            headers,
        } => {
            proxy.insert("network".to_owned(), json!("ws"));
            let mut options = json!({});
            if let Some(path) = path {
                options["path"] = json!(path);
            }
            let mut headers = headers.clone();
            if let Some(host) = host {
                headers.insert("Host".to_owned(), host.clone());
            }
            if !headers.is_empty() {
                options["headers"] = json!(headers);
            }
            if let Some(early) = early_data {
                options["max-early-data"] = json!(early);
            }
            proxy.insert("ws-opts".to_owned(), options);
        }
        Transport::Grpc {
            service_name,
            authority,
            mode,
        } => {
            proxy.insert("network".to_owned(), json!("grpc"));
            let mut options = json!({});
            if let Some(name) = service_name {
                options["grpc-service-name"] = json!(name);
            }
            if let Some(authority) = authority {
                options["authority"] = json!(authority);
            }
            if let Some(mode) = mode {
                options["mode"] = json!(mode);
            }
            proxy.insert("grpc-opts".to_owned(), options);
        }
        Transport::Http {
            path,
            host,
            mode,
            extra,
        } => {
            proxy.insert("network".to_owned(), json!("xhttp"));
            let mut options = extra.clone().unwrap_or_else(|| json!({}));
            if let Some(path) = path {
                options["path"] = json!(path);
            }
            if !host.is_empty() {
                options["host"] = json!(host);
            }
            if let Some(mode) = mode {
                options["mode"] = json!(mode);
            }
            proxy.insert("xhttp-opts".to_owned(), options);
        }
        Transport::HttpUpgrade { path, host } => {
            proxy.insert("network".to_owned(), json!("http-upgrade"));
            let mut options = json!({});
            if let Some(path) = path {
                options["path"] = json!(path);
            }
            if let Some(host) = host {
                options["host"] = json!(host);
            }
            proxy.insert("http-upgrade-opts".to_owned(), options);
        }
        _ => return Err(XformError::UnsupportedTarget),
    }
    Ok(())
}

fn encode_group(group: &PolicyGroup, config: &UnifiedConfig) -> Result<Value, XformError> {
    let mut value = match &group.kind {
        PolicyGroupKind::Select => json!({"type": "select"}),
        PolicyGroupKind::UrlTest {
            url,
            interval,
            tolerance,
        } => {
            let mut value = json!({"type": "url-test"});
            if let Some(url) = url {
                value["url"] = json!(url);
            }
            if let Some(interval) = interval {
                value["interval"] = json!(interval);
            }
            if let Some(tolerance) = tolerance {
                value["tolerance"] = json!(tolerance);
            }
            value
        }
        PolicyGroupKind::Fallback { url, interval } => {
            let mut value = json!({"type": "fallback"});
            if let Some(url) = url {
                value["url"] = json!(url);
            }
            if let Some(interval) = interval {
                value["interval"] = json!(interval);
            }
            value
        }
        PolicyGroupKind::LoadBalance { strategy } => {
            let mut value = json!({"type": "load-balance"});
            if let Some(strategy) = strategy {
                value["strategy"] = json!(strategy);
            }
            value
        }
        PolicyGroupKind::Opaque { .. } => return Err(XformError::UnsupportedTarget),
    };
    value["name"] = json!(group.name);
    value["proxies"] = json!(
        group
            .members
            .iter()
            .map(|target| target_name(target, config))
            .collect::<Result<Vec<_>, _>>()?
    );
    if let Some(default) = &group.default {
        value["now"] = json!(target_name(default, config)?);
    }
    if let Some(object) = value.as_object_mut() {
        restore_native_fields(object, &group.extensions, &group.provenance, Format::Mihomo)?;
    }
    Ok(value)
}

fn encode_rules(model: &RuleModel, config: &UnifiedConfig) -> Result<Vec<Value>, XformError> {
    let mut output = Vec::with_capacity(model.rules.len() + usize::from(model.default.is_some()));
    for rule in &model.rules {
        output.push(json!(encode_rule(rule, config)?));
    }
    if let Some(action) = &model.default {
        output.push(json!(format!(
            "MATCH,{}",
            encode_rule_action(action, config)?
        )));
    }
    Ok(output)
}

pub(crate) fn rule_is_encodable(rule: &Rule, config: &UnifiedConfig) -> bool {
    encode_rule(rule, config).is_ok()
}

pub(crate) fn rule_action_is_encodable(action: &RuleAction, config: &UnifiedConfig) -> bool {
    encode_rule_action(action, config).is_ok()
}

fn encode_rule(rule: &Rule, config: &UnifiedConfig) -> Result<String, XformError> {
    if rule.continue_matching || !rule.extensions.is_empty() {
        return Err(XformError::UnsupportedTarget);
    }
    let expression = encode_rule_expression(&rule.expression, 0)?;
    let action = encode_rule_action(&rule.action, config)?;
    if rule.no_resolve && !no_resolve_applies_to_target_ip(&rule.expression) {
        return Err(XformError::UnsupportedTarget);
    }
    Ok(format!(
        "{expression},{action}{}",
        if rule.no_resolve { ",no-resolve" } else { "" }
    ))
}

fn no_resolve_applies_to_target_ip(expression: &RuleExpr) -> bool {
    matches!(
        expression,
        RuleExpr::Match(Matcher::IpCidr(_) | Matcher::GeoIp(_))
    )
}

fn encode_rule_expression(expression: &RuleExpr, depth: usize) -> Result<String, XformError> {
    if depth >= 32 {
        return Err(XformError::UnsupportedTarget);
    }
    match expression {
        RuleExpr::Match(matcher) => encode_rule_matcher(matcher),
        RuleExpr::All(children) if children.len() >= 2 => {
            Ok(format!("AND,({})", encode_rule_group(children, depth + 1)?))
        }
        RuleExpr::Any(children) if children.len() >= 2 => {
            Ok(format!("OR,({})", encode_rule_group(children, depth + 1)?))
        }
        RuleExpr::Not(child) => Ok(format!(
            "NOT,(({}))",
            encode_rule_expression(child, depth + 1)?
        )),
        _ => Err(XformError::UnsupportedTarget),
    }
}

fn encode_rule_group(children: &[RuleExpr], depth: usize) -> Result<String, XformError> {
    children
        .iter()
        .map(|child| {
            encode_rule_expression(child, depth).map(|expression| format!("({expression})"))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(|items| items.join(","))
}

fn encode_rule_matcher(matcher: &Matcher) -> Result<String, XformError> {
    let (kind, value) = match matcher {
        Matcher::DomainExact(values) => ("DOMAIN", one_rule_value(values)?),
        Matcher::DomainSuffix(values) => ("DOMAIN-SUFFIX", one_rule_value(values)?),
        Matcher::DomainKeyword(values) => ("DOMAIN-KEYWORD", one_rule_value(values)?),
        Matcher::DomainRegex(values) => ("DOMAIN-REGEX", one_rule_value(values)?),
        Matcher::IpCidr(values) => ("IP-CIDR", one_rule_value(values)?),
        Matcher::SourceIp(values) => ("SRC-IP-CIDR", one_rule_value(values)?),
        Matcher::GeoIp(values) => ("GEOIP", one_rule_value(values)?),
        Matcher::SourceGeoIp(values) => ("SRC-GEOIP", one_rule_value(values)?),
        Matcher::GeoSite(values) => ("GEOSITE", one_rule_value(values)?),
        Matcher::RuleSet(values) => ("RULE-SET", one_rule_value(values)?),
        Matcher::Port(values) => ("DST-PORT", one_port_rule_value(values)?),
        Matcher::SourcePort(values) => ("SRC-PORT", one_port_rule_value(values)?),
        Matcher::Network(values) => ("NETWORK", one_network_rule_value(values)?),
        Matcher::Protocol(_) => return Err(XformError::UnsupportedTarget),
        Matcher::Inbound(values) => ("IN-NAME", one_rule_value(values)?),
        Matcher::MatchAll => ("MATCH", ""),
    };
    Ok(if kind == "MATCH" {
        "MATCH".to_owned()
    } else {
        format!("{kind},{value}")
    })
}

fn one_rule_value(values: &[String]) -> Result<&str, XformError> {
    match values {
        [value] if safe_rule_token(value) => Ok(value),
        _ => Err(XformError::UnsupportedTarget),
    }
}

fn one_port_rule_value(values: &[String]) -> Result<&str, XformError> {
    let value = one_rule_value(values)?;
    if value.contains(':') {
        return Err(XformError::UnsupportedTarget);
    }
    Ok(value)
}

fn one_network_rule_value(values: &[String]) -> Result<&str, XformError> {
    let value = one_rule_value(values)?;
    if !matches!(value, "tcp" | "udp") {
        return Err(XformError::UnsupportedTarget);
    }
    Ok(value)
}

fn safe_rule_token(value: &str) -> bool {
    !value.is_empty()
        && value.trim() == value
        && !value
            .chars()
            .any(|character| matches!(character, ',' | '\n' | '\r'))
}

fn encode_rule_action(action: &RuleAction, config: &UnifiedConfig) -> Result<String, XformError> {
    let name = match action {
        RuleAction::Route(TargetRef::Unresolved(name) | TargetRef::External(name)) => name.clone(),
        RuleAction::Route(reference) => target_name(reference, config)?,
        RuleAction::Reject { method: None } => "REJECT".to_owned(),
        _ => return Err(XformError::UnsupportedTarget),
    };
    if safe_rule_token(&name) {
        Ok(name)
    } else {
        Err(XformError::UnsupportedTarget)
    }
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
