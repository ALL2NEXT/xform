use crate::diagnostics::{Diagnostic, DiagnosticCode, DiagnosticStage};
use crate::error::XformError;
use crate::formats::contract::{DecodeContext, EncodeContext};
use crate::formats::shared::*;
use crate::model::{
    Format, Inbound, Node, PartialConfig, Presence, ProxyProtocol, RealityConfig, Section,
    Security, SourceInfo, TlsConfig, Transport, UnifiedConfig,
};
use serde_json::{Map, Value, json};

pub fn decode(input: &str, context: &DecodeContext) -> Result<PartialConfig, XformError> {
    let input = check_input(input, context)?;
    let value = parse_document(input)?;
    let source_id = source_id(Format::Xray, context);
    let mut partial = PartialConfig::empty(SourceInfo {
        id: source_id.clone(),
        format: Format::Xray,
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
    if let Some(outbounds) = root.get("outbounds") {
        let outbounds = outbounds.as_array().ok_or(XformError::Parse)?;
        let mut nodes = Vec::new();
        for (index, outbound) in outbounds.iter().enumerate() {
            if nodes.len() >= context.max_nodes {
                return Err(XformError::InputLimitExceeded);
            }
            let Some(protocol) = string(get(outbound, "protocol")) else {
                partial.diagnostics.push(warning(
                    DiagnosticCode::InvalidField,
                    DiagnosticStage::Decode,
                    "An outbound without a protocol was skipped.",
                    &source_id,
                    Some(format!("outbounds[{index}].protocol")),
                ));
                continue;
            };
            match decode_node(outbound, &protocol, &source_id, index, &mut partial.diagnostics) {
                Some(node) => nodes.push(node),
                None => partial.diagnostics.push(warning(
                    DiagnosticCode::ProtocolUnsupported, DiagnosticStage::Decode,
                    "This Xray outbound is not represented by the supported proxy model and was skipped.",
                    &source_id, Some(format!("outbounds[{index}].protocol")),
                )),
            }
        }
        partial.nodes = Section::Present(nodes);
    }
    if let Some(routing) = root.get("routing") {
        let (rules, extensions) = crate::formats::xray_routing::decode_routing(
            routing,
            &source_id,
            context.max_nodes,
            &mut partial.diagnostics,
        )?;
        if let Some(rules) = rules {
            partial.rules = Section::Present(rules);
        }
        partial.extensions.extend(extensions);
    }
    let known = [
        "outbounds",
        "inbounds",
        "routing",
        "dns",
        "log",
        "policy",
        "stats",
        "api",
        "transport",
        "remarks",
    ];
    for (key, item) in root {
        if !known.contains(&key.as_str()) {
            partial.extensions.push(crate::model::ExtensionField {
                format: Format::Xray,
                scope: "profile".to_owned(),
                path: key.clone(),
                value: item.clone(),
            });
        }
    }
    for key in [
        "inbounds",
        "dns",
        "log",
        "policy",
        "stats",
        "api",
        "transport",
        "remarks",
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
                format: Format::Xray,
                scope: "profile".to_owned(),
                path: key.to_owned(),
                value: item.clone(),
            });
        }
    }
    if root.contains_key("routing")
        || root.contains_key("dns")
        || root.contains_key("policy")
        || root.contains_key("inbounds") && decoded_inbounds == Some(None)
    {
        partial.diagnostics.push(Diagnostic::new(
            DiagnosticCode::ExcludedByScope,
            crate::diagnostics::Severity::Info,
            DiagnosticStage::Decode,
            "Xray routing rules are available as a separate fragment; DNS, inbounds, and policy remain outside the current node-scope generator.",
        ).at_source(source_id));
    }
    Ok(partial)
}

fn decode_inbounds(
    value: &Value,
    source_id: &str,
    max_items: usize,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<Vec<Inbound>> {
    let entries = value.as_array().or_else(|| {
        diagnostics.push(warning(
            DiagnosticCode::InvalidField,
            DiagnosticStage::Decode,
            "The Xray inbounds section must be an array and was retained as a native profile section.",
            source_id,
            Some("inbounds".to_owned()),
        ));
        None
    })?;
    if entries.len() > max_items {
        diagnostics.push(warning(
            DiagnosticCode::DecodeLimitExceeded,
            DiagnosticStage::Decode,
            "The Xray inbounds section exceeds the configured item limit and was retained as a native profile section.",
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
                "A non-object Xray inbound was retained as a native profile section.",
                source_id,
                Some(format!("inbounds[{index}]")),
            ));
            return None;
        }
        let Some(kind) = string(get(item, "protocol")) else {
            diagnostics.push(warning(
                DiagnosticCode::InvalidField,
                DiagnosticStage::Decode,
                "An Xray inbound without a protocol was retained as a native profile section.",
                source_id,
                Some(format!("inbounds[{index}].protocol")),
            ));
            return None;
        };
        if !matches!(kind.as_str(), "socks" | "http") {
            diagnostics.push(warning(
                DiagnosticCode::ProtocolUnsupported,
                DiagnosticStage::Decode,
                "This Xray inbound protocol is retained as a native profile section.",
                source_id,
                Some(format!("inbounds[{index}].protocol")),
            ));
            return None;
        }
        if get(item, "listen").is_some_and(|value| !value.is_string())
            || get(item, "port").is_some_and(|value| u16_value(Some(value)).is_none())
            || get(item, "tag").is_some_and(|value| !value.is_string())
            || get(item, "settings").is_some_and(|value| !value.is_object())
        {
            diagnostics.push(warning(
                DiagnosticCode::InvalidField,
                DiagnosticStage::Decode,
                "An inbound listen address, port, tag, or settings object has an unsupported value; the section was retained as native data.",
                source_id,
                Some(format!("inbounds[{index}]")),
            ));
            return None;
        }
        let settings = get(item, "settings").unwrap_or(&Value::Null);
        if get(settings, "accounts").is_some_and(|value| !value.is_array()) {
            diagnostics.push(warning(
                DiagnosticCode::InvalidField,
                DiagnosticStage::Decode,
                "The Xray inbound accounts value is not an array and was retained as native data.",
                source_id,
                Some(format!("inbounds[{index}].settings.accounts")),
            ));
            return None;
        }
        let accounts = get(settings, "accounts").and_then(Value::as_array);
        if accounts.is_some_and(|accounts| accounts.len() > 1) {
            diagnostics.push(warning(
                DiagnosticCode::FieldUnrepresentable,
                DiagnosticStage::Decode,
                "Multiple Xray inbound accounts cannot be represented by the current inbound model; the section was retained as native data.",
                source_id,
                Some(format!("inbounds[{index}].settings.accounts")),
            ));
            return None;
        }
        if kind == "socks"
            && string(get(settings, "auth"))
                .is_some_and(|auth| auth != "noauth" && auth != "password")
        {
            diagnostics.push(warning(
                DiagnosticCode::FieldUnrepresentable,
                DiagnosticStage::Decode,
                "This Xray SOCKS authentication mode is retained as native data.",
                source_id,
                Some(format!("inbounds[{index}].settings.auth")),
            ));
            return None;
        }
        let account = accounts.and_then(|accounts| accounts.first());
        if account.is_some_and(|account| {
            !account.is_object()
                || get(account, "user").is_some_and(|value| !value.is_string())
                || get(account, "pass").is_some_and(|value| !value.is_string())
        }) {
            diagnostics.push(warning(
                DiagnosticCode::InvalidField,
                DiagnosticStage::Decode,
                "An Xray inbound account has unsupported fields and was retained as native data.",
                source_id,
                Some(format!("inbounds[{index}].settings.accounts")),
            ));
            return None;
        }
        let username = account
            .and_then(|account| get(account, "user"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let password = account
            .and_then(|account| get(account, "pass"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        if username.is_some() != password.is_some()
            || account.is_some() && username.is_none() && password.is_none()
        {
            diagnostics.push(warning(
                DiagnosticCode::InvalidField,
                DiagnosticStage::Decode,
                "An Xray inbound account must provide both user and pass; the section was retained as native data.",
                source_id,
                Some(format!("inbounds[{index}].settings.accounts")),
            ));
            return None;
        }
        if kind == "socks" {
            let auth = string(get(settings, "auth"));
            let valid_auth = matches!(
                (auth.as_deref(), account.is_some()),
                (Some("password"), true) | (Some("noauth"), false) | (None, false)
            );
            if !valid_auth {
                diagnostics.push(warning(
                    DiagnosticCode::FieldUnrepresentable,
                    DiagnosticStage::Decode,
                    "The Xray SOCKS authentication mode and accounts cannot be represented together; the section was retained as native data.",
                    source_id,
                    Some(format!("inbounds[{index}].settings")),
                ));
                return None;
            }
        }
        let mut extensions =
            unexpected_fields(item, &["tag", "protocol", "listen", "port", "settings"]);
        let setting_extensions = unexpected_fields(settings, &["auth", "accounts"]);
        if !setting_extensions.is_empty() {
            extensions.insert(
                "settings".to_owned(),
                Value::Object(setting_extensions.into_iter().collect()),
            );
        }
        if let Some(stream_settings) = get(item, "streamSettings") {
            extensions.insert("streamSettings".to_owned(), stream_settings.clone());
        }
        inbounds.push(Inbound {
            id: string(get(item, "tag")).unwrap_or_else(|| format!("inbound-{index}")),
            kind,
            listen: string(get(item, "listen")),
            port: u16_value(get(item, "port")),
            username,
            password,
            extensions,
            provenance: vec![crate::formats::shared::provenance(
                Format::Xray,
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
    source_id: &str,
    index: usize,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<Node> {
    let settings = get(value, "settings")?;
    let (server_value, auth_value) = match kind {
        "shadowsocks" => {
            let servers = get(settings, "servers")?.as_array()?;
            if servers.len() != 1 {
                diagnostics.push(warning(
                    DiagnosticCode::FieldUnrepresentable,
                    DiagnosticStage::Decode,
                    "Only one Xray Shadowsocks server can be represented by one node.",
                    source_id,
                    Some(format!("outbounds[{index}].settings.servers")),
                ));
            }
            let server = servers.first()?;
            (server, server)
        }
        "vmess" | "vless" => {
            let servers = get(settings, "vnext")?.as_array()?;
            if servers.len() != 1 {
                diagnostics.push(warning(
                    DiagnosticCode::FieldUnrepresentable,
                    DiagnosticStage::Decode,
                    "Only one Xray vnext server can be represented by one node.",
                    source_id,
                    Some(format!("outbounds[{index}].settings.vnext")),
                ));
            }
            let server = servers.first()?;
            let users = get(server, "users")?.as_array()?;
            if users.len() != 1 {
                diagnostics.push(warning(
                    DiagnosticCode::FieldUnrepresentable,
                    DiagnosticStage::Decode,
                    "Only one Xray user can be represented by one node.",
                    source_id,
                    Some(format!("outbounds[{index}].settings.vnext[0].users")),
                ));
            }
            (server, users.first()?)
        }
        "trojan" | "socks" | "http" => {
            let servers = get(settings, "servers")?.as_array()?;
            if servers.len() != 1 {
                diagnostics.push(warning(
                    DiagnosticCode::FieldUnrepresentable,
                    DiagnosticStage::Decode,
                    "Only one Xray server can be represented by one node.",
                    source_id,
                    Some(format!("outbounds[{index}].settings.servers")),
                ));
            }
            let server = servers.first()?;
            (server, server)
        }
        _ => return None,
    };
    let server = string(get(server_value, "address"))?.trim().to_owned();
    let port = u16_value(get(server_value, "port")).filter(|port| *port > 0)?;
    let protocol = match kind {
        "shadowsocks" => ProxyProtocol::Shadowsocks {
            method: string(get(auth_value, "method"))?,
            password: string(get(auth_value, "password"))?,
        },
        "vmess" => ProxyProtocol::Vmess {
            uuid: string(get(auth_value, "id"))?,
            alter_id: u16_value(get(auth_value, "alterId")).unwrap_or(0),
            cipher: string(get(auth_value, "security")),
        },
        "vless" => ProxyProtocol::Vless {
            uuid: string(get(auth_value, "id"))?,
            encryption: string(get(auth_value, "encryption"))
                .map(Presence::Value)
                .unwrap_or(Presence::Absent),
            flow: string(get(auth_value, "flow")),
        },
        "trojan" => ProxyProtocol::Trojan {
            password: string(get(auth_value, "password"))?,
        },
        "socks" => ProxyProtocol::Socks {
            username: get(auth_value, "users")
                .and_then(Value::as_array)
                .and_then(|users| users.first())
                .and_then(|user| string(get(user, "user"))),
            password: get(auth_value, "users")
                .and_then(Value::as_array)
                .and_then(|users| users.first())
                .and_then(|user| string(get(user, "pass"))),
        },
        "http" => ProxyProtocol::Http {
            username: get(auth_value, "users")
                .and_then(Value::as_array)
                .and_then(|users| users.first())
                .and_then(|user| string(get(user, "user"))),
            password: get(auth_value, "users")
                .and_then(Value::as_array)
                .and_then(|users| users.first())
                .and_then(|user| string(get(user, "pass"))),
            tls: false,
        },
        _ => return None,
    };
    let name = string(get(value, "tag")).unwrap_or_else(|| format!("{server}:{port}"));
    let stream = get(value, "streamSettings");
    let network = stream
        .and_then(|stream| string(get(stream, "network")))
        .unwrap_or_else(|| "tcp".to_owned());
    let (path, host, extra) = match network.as_str() {
        "ws" => {
            let ws = stream.and_then(|stream| get(stream, "wsSettings"));
            let headers = ws
                .and_then(|ws| get(ws, "headers"))
                .cloned()
                .unwrap_or(Value::Null);
            let host = string(get(&headers, "Host"));
            let mut extra = Map::new();
            if let Some(early) = u32_value(ws.and_then(|ws| get(ws, "maxEarlyData"))) {
                extra.insert("max_early_data".to_owned(), Value::Number(early.into()));
            }
            (
                string(ws.and_then(|ws| get(ws, "path"))),
                host,
                Some(Value::Object(extra)),
            )
        }
        "grpc" => {
            let grpc = stream.and_then(|stream| get(stream, "grpcSettings"));
            let mut extra = Map::new();
            if let Some(mode) = string(grpc.and_then(|grpc| get(grpc, "mode"))) {
                extra.insert("mode".to_owned(), json!(mode));
            }
            (
                string(grpc.and_then(|grpc| get(grpc, "serviceName"))),
                string(grpc.and_then(|grpc| get(grpc, "authority"))),
                Some(Value::Object(extra)),
            )
        }
        "xhttp" | "http" => {
            let http = stream.and_then(|stream| {
                get(stream, "xhttpSettings").or_else(|| get(stream, "httpSettings"))
            });
            (
                string(http.and_then(|http| get(http, "path"))),
                string(http.and_then(|http| get(http, "host"))),
                http.cloned(),
            )
        }
        "httpupgrade" => {
            let transport = stream.and_then(|stream| get(stream, "httpupgradeSettings"));
            (
                string(transport.and_then(|transport| get(transport, "path"))),
                string(transport.and_then(|transport| get(transport, "host"))),
                transport.cloned(),
            )
        }
        _ => (None, None, None),
    };
    let transport = parse_transport(Some(&network), path, host, extra);
    let security_kind = stream
        .and_then(|stream| string(get(stream, "security")))
        .unwrap_or_default();
    let security = match security_kind.as_str() {
        "tls" => {
            let tls = stream.and_then(|stream| get(stream, "tlsSettings"));
            let allow_insecure = tls
                .and_then(|tls| bool_value(get(tls, "allowInsecure")))
                .map(Presence::Value)
                .unwrap_or(Presence::Absent);
            Security::Tls(TlsConfig {
                server_name: string(tls.and_then(|tls| get(tls, "serverName"))),
                alpn: strings(tls.and_then(|tls| get(tls, "alpn"))),
                allow_insecure,
                certificate_sha256: string(
                    tls.and_then(|tls| get(tls, "pinnedPeerCertificateChainSha256")),
                ),
                verify_name: string(tls.and_then(|tls| get(tls, "verifyName"))),
                utls_fingerprint: string(tls.and_then(|tls| get(tls, "fingerprint"))),
                ech: tls.and_then(|tls| get(tls, "echConfigList")).cloned(),
            })
        }
        "reality" => {
            let reality = stream.and_then(|stream| get(stream, "realitySettings"));
            Security::Reality(RealityConfig {
                public_key: string(reality.and_then(|value| get(value, "publicKey")))
                    .unwrap_or_default(),
                short_id: string(reality.and_then(|value| get(value, "shortId")))
                    .unwrap_or_default(),
                server_name: string(reality.and_then(|value| get(value, "serverName"))),
                spider_x: string(reality.and_then(|value| get(value, "spiderX"))),
                fingerprint: string(reality.and_then(|value| get(value, "fingerprint"))),
            })
        }
        _ => Security::None,
    };
    Some(Node {
        id: node_id(Format::Xray, source_id, index),
        name,
        server,
        port,
        protocol,
        transport,
        security,
        dial: Default::default(),
        aliases: Vec::new(),
        extensions: unexpected_fields(value, &["tag", "protocol", "settings", "streamSettings"]),
        provenance: vec![provenance(
            Format::Xray,
            source_id,
            Some(format!("outbounds[{index}]")),
        )],
    })
}

pub fn encode(config: &UnifiedConfig, context: &EncodeContext) -> Result<String, XformError> {
    if context.target.scope == crate::model::ConversionScope::Fragment {
        let output = crate::formats::xray_routing::encode_routing_fragment(config)?;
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
        outbounds.push(encode_node(node)?);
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
        if !config.policy_groups.is_empty() {
            return Err(XformError::UnsupportedTarget);
        }
        if !config.rules.rules.is_empty()
            || config.rules.default.is_some()
            || config
                .extensions
                .iter()
                .any(|field| field.format == Format::Xray && field.scope == "routing")
        {
            let fragment = crate::formats::shared::parse_document(
                &crate::formats::xray_routing::encode_routing_fragment(config)?,
            )?;
            if let Some(routing) = fragment.get("routing") {
                root.insert("routing".to_owned(), routing.clone());
            }
        }
        if !config.extensions.iter().all(|field| {
            (field.format == Format::Xray && field.scope == "profile")
                || (field.format == Format::Xray && field.scope == "routing")
        }) {
            return Err(XformError::UnsupportedTarget);
        }
        for field in config
            .extensions
            .iter()
            .filter(|field| field.format == Format::Xray && field.scope == "profile")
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
    if !matches!(inbound.kind.as_str(), "socks" | "http")
        || inbound.username.is_some() != inbound.password.is_some()
    {
        return Err(XformError::UnsupportedTarget);
    }
    if !inbound.extensions.is_empty()
        && (inbound.provenance.is_empty()
            || inbound
                .provenance
                .iter()
                .any(|source| source.format != Format::Xray))
    {
        return Err(XformError::UnsupportedTarget);
    }
    let mut settings = Map::new();
    if inbound.kind == "socks" {
        if let (Some(username), Some(password)) = (&inbound.username, &inbound.password) {
            settings.insert("auth".to_owned(), json!("password"));
            settings.insert(
                "accounts".to_owned(),
                json!([{"user": username, "pass": password}]),
            );
        } else {
            settings.insert("auth".to_owned(), json!("noauth"));
        }
    } else if let (Some(username), Some(password)) = (&inbound.username, &inbound.password) {
        settings.insert(
            "accounts".to_owned(),
            json!([{"user": username, "pass": password}]),
        );
    }
    if let Some(native_settings) = inbound.extensions.get("settings") {
        let Some(native_settings) = native_settings.as_object() else {
            return Err(XformError::UnsupportedTarget);
        };
        for (key, value) in native_settings {
            if settings.insert(key.clone(), value.clone()).is_some() {
                return Err(XformError::UnsupportedTarget);
            }
        }
    }
    let mut value = json!({
        "tag": inbound.id,
        "protocol": inbound.kind,
        "settings": Value::Object(settings),
    });
    if let Some(listen) = &inbound.listen {
        value["listen"] = json!(listen);
    }
    if let Some(port) = inbound.port {
        value["port"] = json!(port);
    }
    let Some(object) = value.as_object_mut() else {
        return Err(XformError::Serialize);
    };
    let root_extensions = inbound
        .extensions
        .iter()
        .filter(|(key, _)| key.as_str() != "settings")
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    restore_native_fields(object, &root_extensions, &inbound.provenance, Format::Xray)?;
    Ok(value)
}

fn encode_node(node: &Node) -> Result<Value, XformError> {
    let (protocol, settings) = match &node.protocol {
        ProxyProtocol::Shadowsocks { method, password } => (
            "shadowsocks",
            json!({"servers": [{"address": node.server, "port": node.port, "method": method, "password": password}]}),
        ),
        ProxyProtocol::Vmess {
            uuid,
            alter_id,
            cipher,
        } => (
            "vmess",
            json!({"vnext": [{"address": node.server, "port": node.port, "users": [{"id": uuid, "alterId": alter_id, "security": cipher.as_deref().unwrap_or("auto")}]}]}),
        ),
        ProxyProtocol::Vless {
            uuid,
            encryption,
            flow,
        } => {
            let mut user = json!({"id": uuid});
            if let Presence::Value(value) = encryption {
                user["encryption"] = json!(value);
            }
            if let Some(flow) = flow {
                user["flow"] = json!(flow);
            }
            (
                "vless",
                json!({"vnext": [{"address": node.server, "port": node.port, "users": [user]}]}),
            )
        }
        ProxyProtocol::Trojan { password } => (
            "trojan",
            json!({"servers": [{"address": node.server, "port": node.port, "password": password}]}),
        ),
        ProxyProtocol::Socks { username, password } => {
            let mut server = json!({"address": node.server, "port": node.port});
            if let Some(username) = username {
                server["users"] = json!([{"user": username, "pass": password}]);
            }
            ("socks", json!({"servers": [server]}))
        }
        ProxyProtocol::Http {
            username, password, ..
        } => {
            let mut server = json!({"address": node.server, "port": node.port});
            if let Some(username) = username {
                server["users"] = json!([{"user": username, "pass": password}]);
            }
            ("http", json!({"servers": [server]}))
        }
        _ => return Err(XformError::UnsupportedTarget),
    };
    let mut outbound = json!({"tag": node.name, "protocol": protocol, "settings": settings});
    if !matches!(node.transport, Transport::Tcp)
        || !matches!(node.security, Security::None)
        || matches!(node.protocol, ProxyProtocol::Http { tls: true, .. })
    {
        let (network, settings) = encode_transport(&node.transport)?;
        let mut stream = json!({"network": network, "security": "none"});
        if let Some(settings) = settings {
            let key = match network {
                "ws" => "wsSettings",
                "grpc" => "grpcSettings",
                "xhttp" => "xhttpSettings",
                "httpupgrade" => "httpupgradeSettings",
                _ => "tcpSettings",
            };
            stream[key] = settings;
        }
        match (&node.security, &node.protocol) {
            (Security::None, ProxyProtocol::Http { tls: true, .. }) => {
                stream["security"] = json!("tls");
                stream["tlsSettings"] = json!({});
            }
            (Security::None, _) => {}
            (Security::Tls(tls), _) => {
                if tls.ech.is_some() {
                    return Err(XformError::UnsupportedTarget);
                }
                let mut value = json!({});
                if let Some(name) = &tls.server_name {
                    value["serverName"] = json!(name);
                }
                if !tls.alpn.is_empty() {
                    value["alpn"] = json!(tls.alpn);
                }
                if let Presence::Value(insecure) = tls.allow_insecure {
                    value["allowInsecure"] = json!(insecure);
                }
                if let Some(pin) = &tls.certificate_sha256 {
                    value["pinnedPeerCertificateChainSha256"] = json!(pin);
                }
                if let Some(name) = &tls.verify_name {
                    value["verifyName"] = json!(name);
                }
                if let Some(fp) = &tls.utls_fingerprint {
                    value["fingerprint"] = json!(fp);
                }
                stream["security"] = json!("tls");
                stream["tlsSettings"] = value;
            }
            (Security::Reality(reality), _) => {
                stream["security"] = json!("reality");
                stream["realitySettings"] = json!({
                    "serverName": reality.server_name, "publicKey": reality.public_key,
                    "shortId": reality.short_id, "spiderX": reality.spider_x, "fingerprint": reality.fingerprint,
                });
            }
            (Security::Opaque { .. }, _) => return Err(XformError::UnsupportedTarget),
        }
        outbound["streamSettings"] = stream;
    }
    let Some(object) = outbound.as_object_mut() else {
        return Err(XformError::UnsupportedTarget);
    };
    restore_native_fields(object, &node.extensions, &node.provenance, Format::Xray)?;
    Ok(outbound)
}

fn encode_transport(transport: &Transport) -> Result<(&'static str, Option<Value>), XformError> {
    match transport {
        Transport::Tcp => Ok(("tcp", None)),
        Transport::WebSocket {
            path,
            host,
            early_data,
            headers,
        } => {
            let mut settings = json!({});
            if let Some(path) = path {
                settings["path"] = json!(path);
            }
            let mut all_headers = headers.clone();
            if let Some(host) = host {
                all_headers.insert("Host".to_owned(), host.clone());
            }
            if !all_headers.is_empty() {
                settings["headers"] = json!(all_headers);
            }
            if let Some(early_data) = early_data {
                settings["maxEarlyData"] = json!(early_data);
            }
            Ok(("ws", Some(settings)))
        }
        Transport::Grpc {
            service_name,
            authority,
            mode,
        } => {
            let mut settings = json!({});
            if let Some(service_name) = service_name {
                settings["serviceName"] = json!(service_name);
            }
            if let Some(authority) = authority {
                settings["authority"] = json!(authority);
            }
            if let Some(mode) = mode {
                settings["mode"] = json!(mode);
            }
            Ok(("grpc", Some(settings)))
        }
        Transport::Http {
            path,
            host,
            mode,
            extra,
        } => {
            let mut settings = extra.clone().unwrap_or_else(|| json!({}));
            if let Some(path) = path {
                settings["path"] = json!(path);
            }
            if let Some(host) = host.first() {
                settings["host"] = json!(host);
            }
            if let Some(mode) = mode {
                settings["mode"] = json!(mode);
            }
            Ok(("xhttp", Some(settings)))
        }
        Transport::HttpUpgrade { path, host } => {
            let mut settings = json!({});
            if let Some(path) = path {
                settings["path"] = json!(path);
            }
            if let Some(host) = host {
                settings["host"] = json!(host);
            }
            Ok(("httpupgrade", Some(settings)))
        }
        _ => Err(XformError::UnsupportedTarget),
    }
}
