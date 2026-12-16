use crate::diagnostics::{DiagnosticCode, DiagnosticStage};
use crate::error::XformError;
use crate::formats::contract::{DecodeContext, EncodeContext};
use crate::formats::shared::{
    check_input, node_id, parse_protocol, parse_transport, provenance, source_id, warning,
};
use crate::model::{
    Format, Node, PartialConfig, Presence, ProxyProtocol, RealityConfig, Section, Security,
    SourceInfo, TlsConfig, Transport, UnifiedConfig,
};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde_json::Value;
use std::collections::BTreeMap;
use url::Url;
use url::form_urlencoded;

pub fn decode(input: &str, context: &DecodeContext) -> Result<PartialConfig, XformError> {
    let input = check_input(input, context)?;
    let source_id = source_id(Format::Uri, context);
    let mut partial = PartialConfig::empty(SourceInfo {
        id: source_id.clone(),
        format: Format::Uri,
        label: None,
        version: None,
    });
    let mut decoded_storage = None;
    let body = if !input.lines().any(|line| line.trim_start().contains("://")) {
        if let Some(decoded) = decode_base64(input.trim()) {
            if let Ok(decoded_text) = String::from_utf8(decoded) {
                if decoded_text.lines().any(|line| line.trim().contains("://")) {
                    decoded_storage = Some(decoded_text);
                }
            }
            if decoded_storage.is_some() {
                decoded_storage.as_deref().unwrap_or(input)
            } else {
                input
            }
        } else {
            input
        }
    } else {
        input
    };
    let mut nodes = Vec::new();
    let mut supported = 0usize;
    let mut candidate = 0usize;
    for (line_index, line) in body.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        candidate += 1;
        match parse_uri_node(line, nodes.len(), &source_id, context.max_nodes) {
            Ok(Some(mut node)) => {
                supported += 1;
                if nodes.len() >= context.max_nodes {
                    return Err(XformError::InputLimitExceeded);
                }
                node.provenance.push(provenance(
                    Format::Uri,
                    &source_id,
                    Some(format!("line:{}", line_index + 1)),
                ));
                nodes.push(node);
            }
            Ok(None) => partial.diagnostics.push(warning(
                DiagnosticCode::ProtocolUnsupported,
                DiagnosticStage::Decode,
                "This URI scheme is not supported by the Rust adapter yet.",
                &source_id,
                Some(format!("line:{}", line_index + 1)),
            )),
            Err(code) => partial.diagnostics.push(warning(
                code,
                DiagnosticStage::Decode,
                "The URI is malformed or is missing a required field; its value was not retained in diagnostics.",
                &source_id,
                Some(format!("line:{}", line_index + 1)),
            )),
        }
    }
    if candidate == 0 || supported == 0 {
        return Err(XformError::Parse);
    }
    partial.nodes = Section::Present(nodes);
    Ok(partial)
}

fn parse_uri_node(
    input: &str,
    index: usize,
    source_id: &str,
    _max_nodes: usize,
) -> Result<Option<Node>, DiagnosticCode> {
    let scheme = input
        .split_once("://")
        .map(|(scheme, _)| scheme.to_ascii_lowercase())
        .ok_or(DiagnosticCode::ParseError)?;
    if scheme == "vmess" {
        return parse_vmess(input, index, source_id).map(Some);
    }
    if scheme == "ss" {
        return parse_shadowsocks(input, index, source_id).map(Some);
    }
    if !matches!(
        scheme.as_str(),
        "vless"
            | "trojan"
            | "socks"
            | "socks5"
            | "http"
            | "https"
            | "anytls"
            | "hysteria2"
            | "hy2"
            | "tuic"
    ) {
        return Ok(None);
    }
    let url = Url::parse(input).map_err(|_| DiagnosticCode::ParseError)?;
    let server = url
        .host_str()
        .filter(|host| !host.is_empty())
        .ok_or(DiagnosticCode::InvalidField)?
        .to_owned();
    let port = url.port().ok_or(DiagnosticCode::InvalidField)?;
    let username = decode_percent(url.username()).ok_or(DiagnosticCode::InvalidField)?;
    let password = match url.password() {
        Some(password) => Some(decode_percent(password).ok_or(DiagnosticCode::InvalidField)?),
        None => None,
    };
    let mut fields = BTreeMap::new();
    for (key, value) in url.query_pairs() {
        fields.insert(key.to_string(), Value::String(value.to_string()));
    }
    let mut auth = serde_json::Map::new();
    match scheme.as_str() {
        "trojan" | "anytls" | "hysteria2" | "hy2" => {
            auth.insert("password".to_owned(), Value::String(username.clone()));
        }
        "vless" | "tuic" => {
            auth.insert("uuid".to_owned(), Value::String(username.clone()));
        }
        _ => {
            auth.insert("username".to_owned(), Value::String(username.clone()));
        }
    };
    if let Some(password) = &password {
        auth.insert("password".to_owned(), Value::String(password.clone()));
    }
    for (key, value) in &fields {
        auth.insert(key.clone(), value.clone());
    }
    if scheme == "http" || scheme == "https" {
        auth.insert("tls".to_owned(), Value::Bool(scheme == "https"));
    }
    let protocol =
        parse_protocol(&scheme, &Value::Object(auth)).ok_or(DiagnosticCode::InvalidField)?;
    let name = url
        .fragment()
        .and_then(decode_percent)
        .unwrap_or_else(|| format!("{server}:{port}"));
    let security_type = fields.get("security").and_then(Value::as_str).unwrap_or("");
    let security = match security_type.to_ascii_lowercase().as_str() {
        "tls" | "reality" => {
            if security_type.eq_ignore_ascii_case("reality") {
                let public_key = field_alias(&fields, &["pbk", "publicKey", "public-key"])
                    .ok_or(DiagnosticCode::InvalidField)?;
                Security::Reality(RealityConfig {
                    public_key,
                    short_id: field_alias(&fields, &["sid", "shortId", "short-id"])
                        .unwrap_or_default(),
                    server_name: field_alias(&fields, &["sni", "serverName"]),
                    spider_x: field_alias(&fields, &["spx", "spiderX"]),
                    fingerprint: field_alias(&fields, &["fp", "fingerprint"]),
                })
            } else {
                Security::Tls(TlsConfig {
                    server_name: field_alias(&fields, &["sni", "serverName"]),
                    alpn: field_alias(&fields, &["alpn"])
                        .map(|item| item.split(',').map(str::to_owned).collect())
                        .unwrap_or_default(),
                    allow_insecure: field_alias(&fields, &["allowInsecure", "insecure"])
                        .and_then(|value| parse_bool(&value))
                        .map(Presence::Value)
                        .unwrap_or(Presence::Absent),
                    certificate_sha256: field_alias(&fields, &["pinnedPeerCertificateChainSha256"]),
                    verify_name: field_alias(&fields, &["verifyName"]),
                    utls_fingerprint: field_alias(&fields, &["fp", "fingerprint"]),
                    ech: field_alias(&fields, &["echConfigList"]).map(Value::String),
                })
            }
        }
        _ => Security::None,
    };
    let network = field_alias(&fields, &["type", "network"]);
    let mut extra = serde_json::Map::new();
    if let Some(mode) = field_alias(&fields, &["mode"]) {
        extra.insert("mode".to_owned(), Value::String(mode));
    }
    if let Some(early_data) =
        field_alias(&fields, &["ed", "earlyData"]).and_then(|x| x.parse::<u32>().ok())
    {
        extra.insert(
            "max_early_data".to_owned(),
            Value::Number(early_data.into()),
        );
    }
    let transport = parse_transport(
        network.as_deref(),
        field_alias(&fields, &["path", "serviceName"]),
        field_alias(&fields, &["host", "authority"]),
        (!extra.is_empty()).then_some(Value::Object(extra)),
    );
    let known = [
        "security",
        "sni",
        "serverName",
        "alpn",
        "allowInsecure",
        "insecure",
        "pinnedPeerCertificateChainSha256",
        "verifyName",
        "fp",
        "fingerprint",
        "echConfigList",
        "pbk",
        "publicKey",
        "public-key",
        "sid",
        "shortId",
        "short-id",
        "spx",
        "spiderX",
        "type",
        "network",
        "mode",
        "ed",
        "earlyData",
        "path",
        "serviceName",
        "host",
        "authority",
        "encryption",
        "flow",
        "obfs",
        "obfs-password",
        "congestion_control",
        "udp-relay-mode",
    ];
    let extensions = fields
        .into_iter()
        .filter(|(key, _)| !known.contains(&key.as_str()))
        .map(|(key, value)| (format!("uri.query.{key}"), value))
        .collect();
    Ok(Some(Node {
        id: node_id(Format::Uri, source_id, index),
        name,
        server,
        port,
        protocol,
        transport,
        security,
        dial: Default::default(),
        aliases: Vec::new(),
        extensions,
        provenance: Vec::new(),
    }))
}

fn parse_vmess(input: &str, index: usize, source_id: &str) -> Result<Node, DiagnosticCode> {
    let (scheme, payload) = input.split_once("://").ok_or(DiagnosticCode::ParseError)?;
    if scheme != "vmess" {
        return Err(DiagnosticCode::ParseError);
    }
    let payload = payload.split('#').next().unwrap_or(payload);
    let bytes = decode_base64(payload).ok_or(DiagnosticCode::ParseError)?;
    let value: Value = serde_json::from_slice(&bytes).map_err(|_| DiagnosticCode::ParseError)?;
    let server = crate::formats::shared::string(crate::formats::shared::get(&value, "add"))
        .filter(|value| !value.is_empty())
        .ok_or(DiagnosticCode::InvalidField)?;
    let port = crate::formats::shared::u16_value(crate::formats::shared::get(&value, "port"))
        .ok_or(DiagnosticCode::InvalidField)?;
    let uuid = crate::formats::shared::string(crate::formats::shared::get(&value, "id"))
        .ok_or(DiagnosticCode::InvalidField)?;
    let alter_id =
        crate::formats::shared::u16_value(crate::formats::shared::get(&value, "aid")).unwrap_or(0);
    let cipher = crate::formats::shared::string(crate::formats::shared::get(&value, "scy"));
    let name = crate::formats::shared::string(crate::formats::shared::get(&value, "ps"))
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| format!("{server}:{port}"));
    let net = crate::formats::shared::string(crate::formats::shared::get(&value, "net"));
    let path = crate::formats::shared::string(crate::formats::shared::get(&value, "path"));
    let host = crate::formats::shared::string(crate::formats::shared::get(&value, "host"));
    let tls_name = crate::formats::shared::string(crate::formats::shared::get(&value, "sni"))
        .or_else(|| host.clone());
    let security = match crate::formats::shared::string(crate::formats::shared::get(&value, "tls"))
        .as_deref()
    {
        Some("tls") | Some("1") => Security::Tls(TlsConfig {
            server_name: tls_name,
            ..Default::default()
        }),
        _ => Security::None,
    };
    Ok(Node {
        id: node_id(Format::Uri, source_id, index),
        name,
        server,
        port,
        protocol: ProxyProtocol::Vmess {
            uuid,
            alter_id,
            cipher,
        },
        transport: parse_transport(net.as_deref(), path, host, None),
        security,
        dial: Default::default(),
        aliases: Vec::new(),
        extensions: BTreeMap::new(),
        provenance: Vec::new(),
    })
}

fn parse_shadowsocks(input: &str, index: usize, source_id: &str) -> Result<Node, DiagnosticCode> {
    let payload = input
        .strip_prefix("ss://")
        .ok_or(DiagnosticCode::ParseError)?;
    let no_fragment = payload.split('#').next().unwrap_or(payload);
    let no_query = no_fragment.split('?').next().unwrap_or(no_fragment);
    let (auth, address) = if let Some((auth, address)) = no_query.rsplit_once('@') {
        (auth.to_owned(), address.to_owned())
    } else {
        let decoded = String::from_utf8(decode_base64(no_query).ok_or(DiagnosticCode::ParseError)?)
            .map_err(|_| DiagnosticCode::ParseError)?;
        let (auth, address) = decoded.rsplit_once('@').ok_or(DiagnosticCode::ParseError)?;
        (auth.to_owned(), address.to_owned())
    };
    let credentials = decode_percent(&auth).ok_or(DiagnosticCode::InvalidField)?;
    let (method, password) = if let Some((method, password)) = credentials.split_once(':') {
        (method.to_owned(), password.to_owned())
    } else {
        let decoded =
            String::from_utf8(decode_base64(&credentials).ok_or(DiagnosticCode::InvalidField)?)
                .map_err(|_| DiagnosticCode::InvalidField)?;
        let (method, password) = decoded
            .split_once(':')
            .ok_or(DiagnosticCode::InvalidField)?;
        (method.to_owned(), password.to_owned())
    };
    let url = Url::parse(&format!("xform://{address}")).map_err(|_| DiagnosticCode::ParseError)?;
    let server = url
        .host_str()
        .ok_or(DiagnosticCode::InvalidField)?
        .to_owned();
    let port = url.port().ok_or(DiagnosticCode::InvalidField)?;
    let name = input
        .split_once('#')
        .and_then(|(_, value)| decode_percent(value))
        .unwrap_or_else(|| format!("{server}:{port}"));
    Ok(Node {
        id: node_id(Format::Uri, source_id, index),
        name,
        server,
        port,
        protocol: ProxyProtocol::Shadowsocks { method, password },
        transport: Transport::Tcp,
        security: Security::None,
        dial: Default::default(),
        aliases: Vec::new(),
        extensions: BTreeMap::new(),
        provenance: Vec::new(),
    })
}

pub(crate) fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let input = input.trim();
    [
        STANDARD.decode(input),
        STANDARD_NO_PAD.decode(input),
        URL_SAFE.decode(input),
        URL_SAFE_NO_PAD.decode(input),
    ]
    .into_iter()
    .find_map(Result::ok)
}

pub(crate) fn detect_wrapped_uri(input: &str) -> bool {
    let input = input.trim();
    if input.len() > 2 * 1024 * 1024 || input.contains("://") {
        return false;
    }
    let Some(decoded) = decode_base64(input).and_then(|bytes| String::from_utf8(bytes).ok()) else {
        return false;
    };
    super::detect_uri(&decoded).is_some()
}

fn decode_percent(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let high = *bytes.get(index + 1)?;
            let low = *bytes.get(index + 2)?;
            output.push(hex(high)?.checked_mul(16)?.checked_add(hex(low)?)?);
            index += 3;
        } else {
            output.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(output).ok()
}

fn hex(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn field_alias(fields: &BTreeMap<String, Value>, aliases: &[&str]) -> Option<String> {
    aliases
        .iter()
        .find_map(|key| fields.get(*key).and_then(Value::as_str).map(str::to_owned))
}

fn parse_bool(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" => Some(true),
        "0" | "false" => Some(false),
        _ => None,
    }
}

pub fn encode(config: &UnifiedConfig, context: &EncodeContext) -> Result<String, XformError> {
    if !matches!(
        context.target.scope,
        crate::model::ConversionScope::Nodes
            | crate::model::ConversionScope::Outbounds
            | crate::model::ConversionScope::Profile
    ) {
        return Err(XformError::UnsupportedTarget);
    }
    let mut lines = Vec::with_capacity(config.nodes.len());
    for node in &config.nodes {
        if !node.extensions.is_empty()
            || matches!(node.security, Security::Opaque { .. })
            || matches!(node.transport, Transport::Opaque { .. })
        {
            return Err(XformError::UnsupportedTarget);
        }
        let line = encode_node(node)?;
        lines.push(line);
    }
    let output = lines.join("\n");
    if output.len() > context.max_output_bytes {
        return Err(XformError::InputLimitExceeded);
    }
    Ok(output)
}

fn encode_node(node: &Node) -> Result<String, XformError> {
    let mut params = Vec::<(String, String)>::new();
    let scheme = match &node.protocol {
        ProxyProtocol::Shadowsocks { method, password } => {
            let credentials = STANDARD_NO_PAD.encode(format!("{method}:{password}"));
            return Ok(format!(
                "ss://{credentials}@{}:{}#{}",
                display_host(&node.server),
                node.port,
                uri_component(&node.name)
            ));
        }
        ProxyProtocol::Vmess {
            uuid,
            alter_id,
            cipher,
        } => {
            let mut data = serde_json::Map::new();
            data.insert("v".to_owned(), Value::String("2".to_owned()));
            data.insert("ps".to_owned(), Value::String(node.name.clone()));
            data.insert("add".to_owned(), Value::String(node.server.clone()));
            data.insert("port".to_owned(), Value::Number(node.port.into()));
            data.insert("id".to_owned(), Value::String(uuid.clone()));
            data.insert("aid".to_owned(), Value::Number((*alter_id).into()));
            data.insert(
                "net".to_owned(),
                Value::String(transport_name(&node.transport).to_owned()),
            );
            if let Some(cipher) = cipher {
                data.insert("scy".to_owned(), Value::String(cipher.clone()));
            }
            append_transport_json(&node.transport, &mut data)?;
            append_security_vmess(&node.security, &mut data)?;
            let json =
                serde_json::to_vec(&Value::Object(data)).map_err(|_| XformError::Serialize)?;
            return Ok(format!("vmess://{}", STANDARD_NO_PAD.encode(json)));
        }
        ProxyProtocol::Vless {
            uuid,
            encryption,
            flow,
        } => {
            params.push((
                "encryption".to_owned(),
                match encryption {
                    Presence::Value(value) => value.clone(),
                    _ => "none".to_owned(),
                },
            ));
            if let Some(flow) = flow {
                params.push(("flow".to_owned(), flow.clone()));
            }
            let user = format!("{}@", uri_component(uuid));
            format!("vless://{user}")
        }
        ProxyProtocol::Trojan { password } => format!("trojan://{}@", uri_component(password)),
        ProxyProtocol::Socks { username, password } => {
            let auth = username
                .as_ref()
                .map(|user| {
                    let secret = password.as_deref().unwrap_or_default();
                    format!("{}:{}@", uri_component(user), uri_component(secret))
                })
                .unwrap_or_default();
            format!("socks5://{auth}")
        }
        ProxyProtocol::Http {
            username,
            password,
            tls,
        } => {
            let auth = username
                .as_ref()
                .map(|user| {
                    let secret = password.as_deref().unwrap_or_default();
                    format!("{}:{}@", uri_component(user), uri_component(secret))
                })
                .unwrap_or_default();
            if *tls {
                params.push(("tls".to_owned(), "1".to_owned()));
            }
            format!("http://{auth}")
        }
        ProxyProtocol::AnyTls {
            password,
            idle_session_check_interval,
            min_idle_session,
        } => {
            if let Some(value) = idle_session_check_interval {
                params.push(("idle_session_check_interval".to_owned(), value.clone()));
            }
            if let Some(value) = min_idle_session {
                params.push(("min_idle_session".to_owned(), value.to_string()));
            }
            format!("anytls://{}@", uri_component(password))
        }
        ProxyProtocol::Hysteria2 {
            password,
            obfs_type,
            obfs_password,
        } => {
            if let Some(value) = obfs_type {
                params.push(("obfs".to_owned(), value.clone()));
            }
            if let Some(value) = obfs_password {
                params.push(("obfs-password".to_owned(), value.clone()));
            }
            format!("hysteria2://{}@", uri_component(password))
        }
        ProxyProtocol::Tuic {
            uuid,
            password,
            congestion_control,
        } => {
            if let Some(value) = congestion_control {
                params.push(("congestion_control".to_owned(), value.clone()));
            }
            format!(
                "tuic://{}:{}@",
                uri_component(uuid),
                uri_component(password)
            )
        }
        ProxyProtocol::Opaque { .. } => return Err(XformError::UnsupportedTarget),
    };
    append_transport_params(&node.transport, &mut params)?;
    append_security_params(&node.security, &mut params)?;
    let mut result = format!("{scheme}{}:{}", display_host(&node.server), node.port);
    if !params.is_empty() {
        result.push('?');
        result.push_str(
            &form_urlencoded::Serializer::new(String::new())
                .extend_pairs(params.iter())
                .finish(),
        );
    }
    result.push('#');
    result.push_str(&uri_component(&node.name));
    Ok(result)
}

fn append_transport_params(
    transport: &Transport,
    params: &mut Vec<(String, String)>,
) -> Result<(), XformError> {
    let (kind, path, host) = match transport {
        Transport::Tcp => return Ok(()),
        Transport::WebSocket {
            path,
            host,
            early_data,
            headers,
        } => {
            params.push(("type".to_owned(), "ws".to_owned()));
            if let Some(path) = path {
                params.push(("path".to_owned(), path.clone()));
            }
            if let Some(host) = host.as_ref().or_else(|| {
                headers
                    .iter()
                    .find(|(key, _)| key.eq_ignore_ascii_case("host"))
                    .map(|(_, value)| value)
            }) {
                params.push(("host".to_owned(), host.clone()));
            }
            if let Some(early_data) = early_data {
                params.push(("ed".to_owned(), early_data.to_string()));
            }
            return Ok(());
        }
        Transport::Grpc {
            service_name,
            authority,
            ..
        } => ("grpc", service_name.as_deref(), authority.as_deref()),
        Transport::Http {
            path,
            host,
            mode,
            extra,
            ..
        } => {
            if let Some(mode) = mode {
                params.push(("mode".to_owned(), mode.clone()));
            }
            if let Some(early_data) = extra.as_ref().and_then(|value| {
                crate::formats::shared::u32_value(crate::formats::shared::get(
                    value,
                    "max_early_data",
                ))
            }) {
                params.push(("ed".to_owned(), early_data.to_string()));
            }
            ("xhttp", path.as_deref(), host.first().map(String::as_str))
        }
        Transport::HttpUpgrade { path, host } => ("httpupgrade", path.as_deref(), host.as_deref()),
        _ => return Err(XformError::UnsupportedTarget),
    };
    params.push(("type".to_owned(), kind.to_owned()));
    if let Some(path) = path {
        params.push(("path".to_owned(), path.to_owned()));
    }
    if let Some(host) = host {
        params.push(("host".to_owned(), host.to_owned()));
    }
    Ok(())
}

fn append_security_params(
    security: &Security,
    params: &mut Vec<(String, String)>,
) -> Result<(), XformError> {
    match security {
        Security::None => {}
        Security::Tls(config) => {
            params.push(("security".to_owned(), "tls".to_owned()));
            if let Some(value) = &config.server_name {
                params.push(("sni".to_owned(), value.clone()));
            }
            if !config.alpn.is_empty() {
                params.push(("alpn".to_owned(), config.alpn.join(",")));
            }
            if let Presence::Value(value) = config.allow_insecure {
                params.push(("allowInsecure".to_owned(), value.to_string()));
            }
            if let Some(value) = &config.utls_fingerprint {
                params.push(("fp".to_owned(), value.clone()));
            }
            if let Some(value) = &config.certificate_sha256 {
                params.push(("pinnedPeerCertificateChainSha256".to_owned(), value.clone()));
            }
            if let Some(value) = &config.verify_name {
                params.push(("verifyName".to_owned(), value.clone()));
            }
            if let Some(value) = &config.ech {
                params.push(("echConfigList".to_owned(), value.to_string()));
            }
        }
        Security::Reality(config) => {
            params.extend([
                ("security".to_owned(), "reality".to_owned()),
                ("pbk".to_owned(), config.public_key.clone()),
                ("sid".to_owned(), config.short_id.clone()),
            ]);
            if let Some(value) = &config.server_name {
                params.push(("sni".to_owned(), value.clone()));
            }
            if let Some(value) = &config.spider_x {
                params.push(("spx".to_owned(), value.clone()));
            }
            if let Some(value) = &config.fingerprint {
                params.push(("fp".to_owned(), value.clone()));
            }
        }
        Security::Opaque { .. } => return Err(XformError::UnsupportedTarget),
    }
    Ok(())
}

fn append_transport_json(
    transport: &Transport,
    data: &mut serde_json::Map<String, Value>,
) -> Result<(), XformError> {
    match transport {
        Transport::Tcp => {}
        Transport::WebSocket { path, host, .. } => {
            if let Some(value) = path {
                data.insert("path".to_owned(), Value::String(value.clone()));
            }
            if let Some(value) = host {
                data.insert("host".to_owned(), Value::String(value.clone()));
            }
        }
        Transport::Grpc {
            service_name,
            authority,
            ..
        } => {
            if let Some(value) = service_name {
                data.insert("path".to_owned(), Value::String(value.clone()));
            }
            if let Some(value) = authority {
                data.insert("host".to_owned(), Value::String(value.clone()));
            }
        }
        Transport::Http {
            path, host, extra, ..
        } => {
            if let Some(value) = path {
                data.insert("path".to_owned(), Value::String(value.clone()));
            }
            if let Some(value) = host.first() {
                data.insert("host".to_owned(), Value::String(value.clone()));
            }
            if let Some(value) = extra.as_ref().and_then(|value| {
                crate::formats::shared::string(crate::formats::shared::get(value, "mode"))
            }) {
                data.insert("mode".to_owned(), Value::String(value));
            }
        }
        Transport::HttpUpgrade { path, host } => {
            if let Some(value) = path {
                data.insert("path".to_owned(), Value::String(value.clone()));
            }
            if let Some(value) = host {
                data.insert("host".to_owned(), Value::String(value.clone()));
            }
        }
        _ => return Err(XformError::UnsupportedTarget),
    }
    Ok(())
}

fn append_security_vmess(
    security: &Security,
    data: &mut serde_json::Map<String, Value>,
) -> Result<(), XformError> {
    match security {
        Security::None => {}
        Security::Tls(config) => {
            data.insert("tls".to_owned(), Value::String("tls".to_owned()));
            if let Some(value) = &config.server_name {
                data.insert("sni".to_owned(), Value::String(value.clone()));
            }
        }
        _ => return Err(XformError::UnsupportedTarget),
    }
    Ok(())
}

fn transport_name(transport: &Transport) -> &str {
    match transport {
        Transport::Tcp => "tcp",
        Transport::WebSocket { .. } => "ws",
        Transport::Grpc { .. } => "grpc",
        Transport::Http { .. } => "xhttp",
        Transport::HttpUpgrade { .. } => "httpupgrade",
        Transport::Kcp { .. } => "kcp",
        Transport::Quic { .. } => "quic",
        Transport::Opaque { name, .. } => name,
    }
}

fn display_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

fn uri_component(value: &str) -> String {
    value
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                (byte as char).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}
