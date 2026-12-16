use crate::diagnostics::{Diagnostic, DiagnosticCode, DiagnosticStage, Severity};
use crate::error::XformError;
use crate::formats::contract::DecodeContext;
use crate::model::{
    Format, NodeId, Presence, Provenance, ProxyProtocol, RealityConfig, Security, TlsConfig,
    Transport,
};
use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;

const MAX_VALUE_NODES: usize = 50_000;
const MAX_STRUCTURE_DEPTH: usize = 64;
use std::collections::BTreeMap;

pub fn check_input<'a>(input: &'a str, context: &DecodeContext) -> Result<&'a str, XformError> {
    if input.len() > context.max_input_bytes {
        return Err(XformError::InputLimitExceeded);
    }
    Ok(input.trim_start_matches('\u{feff}'))
}

pub fn parse_document(input: &str) -> Result<Value, XformError> {
    let mut remaining = MAX_VALUE_NODES;
    let json_result = {
        let mut deserializer = serde_json::Deserializer::from_str(input);
        BoundedSeed {
            remaining: &mut remaining,
            depth: 0,
        }
        .deserialize(&mut deserializer)
        .and_then(|value| deserializer.end().map(|()| value))
    };
    if let Ok(value) = json_result {
        return Ok(value);
    }

    remaining = MAX_VALUE_NODES;
    let yaml = serde_yaml_ng::Deserializer::from_str(input);
    BoundedSeed {
        remaining: &mut remaining,
        depth: 0,
    }
    .deserialize(yaml)
    .map_err(|_| XformError::Parse)
}

struct BoundedSeed<'a> {
    remaining: &'a mut usize,
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for BoundedSeed<'_> {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        if self.depth > MAX_STRUCTURE_DEPTH || *self.remaining == 0 {
            return Err(serde::de::Error::custom(
                "configuration structure budget exceeded",
            ));
        }
        *self.remaining -= 1;
        deserializer.deserialize_any(BoundedVisitor {
            remaining: self.remaining,
            depth: self.depth,
        })
    }
}

struct BoundedVisitor<'a> {
    remaining: &'a mut usize,
    depth: usize,
}

impl<'de> Visitor<'de> for BoundedVisitor<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON-compatible value within the configured decode budget")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_i128<E>(self, value: i128) -> Result<Value, E>
    where
        E: serde::de::Error,
    {
        i64::try_from(value)
            .map(|value| Value::Number(value.into()))
            .map_err(|_| E::custom("integer is outside the supported range"))
    }

    fn visit_u128<E>(self, value: u128) -> Result<Value, E>
    where
        E: serde::de::Error,
    {
        u64::try_from(value)
            .map(|value| Value::Number(value.into()))
            .map_err(|_| E::custom("integer is outside the supported range"))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E>
    where
        E: serde::de::Error,
    {
        serde_json::Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite number is not supported"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_borrowed_str<E>(self, value: &'de str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        BoundedSeed {
            remaining: self.remaining,
            depth: self.depth + 1,
        }
        .deserialize(deserializer)
    }

    fn visit_newtype_struct<D>(self, deserializer: D) -> Result<Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        BoundedSeed {
            remaining: self.remaining,
            depth: self.depth + 1,
        }
        .deserialize(deserializer)
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element_seed(BoundedSeed {
            remaining: &mut *self.remaining,
            depth: self.depth + 1,
        })? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut values = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value_seed(BoundedSeed {
                remaining: &mut *self.remaining,
                depth: self.depth + 1,
            })?;
            values.insert(key, value);
        }
        Ok(Value::Object(values))
    }
}

pub fn source_id(format: Format, context: &DecodeContext) -> String {
    context
        .source_id
        .clone()
        .unwrap_or_else(|| format!("{}-input", super::format_name(format)))
}

pub fn provenance(format: Format, source_id: &str, source_path: Option<String>) -> Provenance {
    Provenance {
        source_id: source_id.to_owned(),
        format,
        source_path,
    }
}

pub fn node_id(format: Format, source_id: &str, index: usize) -> NodeId {
    NodeId(format!(
        "{}:{source_id}:{index}",
        super::format_name(format)
    ))
}

pub fn warning(
    code: DiagnosticCode,
    stage: DiagnosticStage,
    message: impl Into<String>,
    source_id: &str,
    path: Option<String>,
) -> Diagnostic {
    let mut result = Diagnostic::new(code, Severity::Warning, stage, message).at_source(source_id);
    result.field_path = path;
    result
}

pub fn get<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value.as_object()?.get(key)
}

pub fn string(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(value) => Some(value.to_string()),
        _ => None,
    }
}

pub fn bool_value(value: Option<&Value>) -> Option<bool> {
    match value? {
        Value::Bool(boolean) => Some(*boolean),
        Value::String(text) if text.eq_ignore_ascii_case("true") => Some(true),
        Value::String(text) if text.eq_ignore_ascii_case("false") => Some(false),
        Value::Number(number) if number.as_i64() == Some(1) => Some(true),
        Value::Number(number) if number.as_i64() == Some(0) => Some(false),
        _ => None,
    }
}

pub fn u16_value(value: Option<&Value>) -> Option<u16> {
    match value? {
        Value::Number(number) => number
            .as_u64()
            .and_then(|number| u16::try_from(number).ok()),
        Value::String(text) => text.parse().ok(),
        _ => None,
    }
}

pub fn u32_value(value: Option<&Value>) -> Option<u32> {
    match value? {
        Value::Number(number) => number
            .as_u64()
            .and_then(|number| u32::try_from(number).ok()),
        Value::String(text) => text.parse().ok(),
        _ => None,
    }
}

pub fn strings(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(|item| string(Some(item))).collect())
        .unwrap_or_default()
}

pub fn map(value: &Value) -> Option<&Map<String, Value>> {
    value.as_object()
}

pub fn unexpected_fields(value: &Value, known: &[&str]) -> BTreeMap<String, Value> {
    value
        .as_object()
        .map(|fields| {
            fields
                .iter()
                .filter(|(name, _)| !known.contains(&name.as_str()))
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect()
        })
        .unwrap_or_default()
}

pub fn restore_native_fields(
    object: &mut Map<String, Value>,
    fields: &BTreeMap<String, Value>,
    provenance: &[Provenance],
    format: Format,
) -> Result<(), XformError> {
    if fields.is_empty() {
        return Ok(());
    }
    if provenance.is_empty() || provenance.iter().any(|source| source.format != format) {
        return Err(XformError::UnsupportedTarget);
    }
    for (key, value) in fields {
        if object.insert(key.clone(), value.clone()).is_some() {
            return Err(XformError::UnsupportedTarget);
        }
    }
    Ok(())
}

pub fn parse_security(
    value: Option<&Value>,
    server_name: Option<String>,
    source_id: &str,
    path: &str,
    diagnostics: &mut Vec<Diagnostic>,
    format: Format,
) -> Security {
    let Some(value) = value else {
        return Security::None;
    };
    if bool_value(Some(value)) == Some(false) {
        return Security::None;
    }
    let Some(map) = value.as_object() else {
        return Security::None;
    };
    let enabled = bool_value(map.get("enabled")) != Some(false);
    if !enabled {
        return Security::None;
    }
    let reality = map.get("reality").and_then(Value::as_object);
    if let Some(reality) = reality {
        let public_key = string(
            reality
                .get("public_key")
                .or_else(|| reality.get("publicKey")),
        )
        .unwrap_or_default();
        let short_id =
            string(reality.get("short_id").or_else(|| reality.get("shortId"))).unwrap_or_default();
        if public_key.is_empty() {
            diagnostics.push(warning(
                DiagnosticCode::InvalidField,
                DiagnosticStage::Decode,
                "Reality security settings are missing a public key; the node was skipped.",
                source_id,
                Some(format!("{path}.reality.public_key")),
            ));
            return Security::Opaque {
                name: "reality-invalid".to_owned(),
                data: Value::Object(reality.clone()),
            };
        }
        return Security::Reality(RealityConfig {
            public_key,
            short_id,
            server_name: string(
                reality
                    .get("server_name")
                    .or_else(|| reality.get("serverName")),
            )
            .or(server_name),
            spider_x: string(reality.get("spider_x").or_else(|| reality.get("spiderX"))),
            fingerprint: string(reality.get("fingerprint")),
        });
    }
    let alpn = strings(map.get("alpn"));
    let allow_insecure = map
        .get("insecure")
        .or_else(|| map.get("allowInsecure"))
        .and_then(|value| bool_value(Some(value)))
        .map(Presence::Value)
        .unwrap_or(Presence::Absent);
    let tls = TlsConfig {
        server_name: string(map.get("server_name").or_else(|| map.get("serverName")))
            .or(server_name),
        alpn,
        allow_insecure,
        certificate_sha256: string(
            map.get("certificate_sha256")
                .or_else(|| map.get("pinned_peer_certificate_chain_sha256")),
        ),
        verify_name: string(
            map.get("verify_name")
                .or_else(|| map.get("certificate_public_key_sha256")),
        ),
        utls_fingerprint: map
            .get("utls")
            .and_then(|utls| string(get(utls, "fingerprint")))
            .or_else(|| string(map.get("fingerprint"))),
        ech: map.get("ech").cloned(),
    };
    let _ = (format, diagnostics);
    Security::Tls(tls)
}

pub fn parse_transport(
    kind: Option<&str>,
    path: Option<String>,
    host: Option<String>,
    extra: Option<Value>,
) -> Transport {
    match kind.unwrap_or("tcp").to_ascii_lowercase().as_str() {
        "tcp" | "raw" | "none" | "" => Transport::Tcp,
        "ws" | "websocket" => Transport::WebSocket {
            path,
            host,
            early_data: extra
                .as_ref()
                .and_then(|value| u32_value(get(value, "max_early_data"))),
            headers: extra
                .as_ref()
                .and_then(|value| get(value, "headers"))
                .and_then(Value::as_object)
                .map(|headers| {
                    headers
                        .iter()
                        .filter_map(|(key, value)| {
                            string(Some(value)).map(|value| (key.clone(), value))
                        })
                        .collect()
                })
                .unwrap_or_default(),
        },
        "grpc" => Transport::Grpc {
            service_name: path,
            authority: host,
            mode: extra.as_ref().and_then(|value| string(get(value, "mode"))),
        },
        "http" | "h2" | "xhttp" | "splithttp" => Transport::Http {
            path,
            host: host.into_iter().collect(),
            mode: extra.as_ref().and_then(|value| string(get(value, "mode"))),
            extra,
        },
        "httpupgrade" | "http-upgrade" => Transport::HttpUpgrade { path, host },
        "kcp" | "mkcp" => Transport::Kcp {
            header_type: extra
                .as_ref()
                .and_then(|value| string(get(value, "header"))),
            seed: extra.as_ref().and_then(|value| string(get(value, "seed"))),
        },
        "quic" => Transport::Quic {
            security: extra
                .as_ref()
                .and_then(|value| string(get(value, "security"))),
            key: extra.as_ref().and_then(|value| string(get(value, "key"))),
            header_type: extra
                .as_ref()
                .and_then(|value| string(get(value, "header"))),
        },
        name => Transport::Opaque {
            name: name.to_owned(),
            data: extra.unwrap_or(Value::Null),
        },
    }
}

pub fn parse_protocol(kind: &str, value: &Value) -> Option<ProxyProtocol> {
    match kind.to_ascii_lowercase().as_str() {
        "ss" | "shadowsocks" => Some(ProxyProtocol::Shadowsocks {
            method: string(get(value, "method"))?,
            password: string(get(value, "password"))?,
        }),
        "vmess" => Some(ProxyProtocol::Vmess {
            uuid: string(get(value, "uuid").or_else(|| get(value, "id")))?,
            alter_id: u16_value(get(value, "alter_id").or_else(|| get(value, "alterId")))
                .unwrap_or(0),
            cipher: string(get(value, "security").or_else(|| get(value, "cipher"))),
        }),
        "vless" => Some(ProxyProtocol::Vless {
            uuid: string(get(value, "uuid").or_else(|| get(value, "id")))?,
            encryption: string(get(value, "encryption"))
                .map(Presence::Value)
                .unwrap_or(Presence::Absent),
            flow: string(get(value, "flow")),
        }),
        "trojan" => Some(ProxyProtocol::Trojan {
            password: string(get(value, "password"))?,
        }),
        "socks" | "socks5" => Some(ProxyProtocol::Socks {
            username: string(get(value, "username")),
            password: string(get(value, "password")),
        }),
        "http" | "https" => Some(ProxyProtocol::Http {
            username: string(get(value, "username")),
            password: string(get(value, "password")),
            tls: kind.eq_ignore_ascii_case("https") || bool_value(get(value, "tls")) == Some(true),
        }),
        "anytls" => Some(ProxyProtocol::AnyTls {
            password: string(get(value, "password"))?,
            idle_session_check_interval: string(
                get(value, "idle_session_check_interval")
                    .or_else(|| get(value, "idle-session-check-interval")),
            ),
            min_idle_session: u32_value(
                get(value, "min_idle_session").or_else(|| get(value, "min-idle-session")),
            ),
        }),
        "hysteria2" | "hy2" => Some(ProxyProtocol::Hysteria2 {
            password: string(get(value, "password"))?,
            obfs_type: get(value, "obfs")
                .and_then(|obfs| string(Some(obfs)).or_else(|| string(get(obfs, "type")))),
            obfs_password: get(value, "obfs")
                .and_then(|obfs| string(get(obfs, "password")))
                .or_else(|| string(get(value, "obfs-password"))),
        }),
        "tuic" => Some(ProxyProtocol::Tuic {
            uuid: string(get(value, "uuid"))?,
            password: string(get(value, "password"))?,
            congestion_control: string(
                get(value, "congestion_control").or_else(|| get(value, "congestion-controller")),
            ),
        }),
        _ => None,
    }
}

pub fn tls_value(security: &Security) -> Option<Value> {
    match security {
        Security::Tls(config) => {
            let mut value = serde_json::Map::new();
            value.insert("enabled".to_owned(), Value::Bool(true));
            if let Some(name) = &config.server_name {
                value.insert("server_name".to_owned(), Value::String(name.clone()));
            }
            if !config.alpn.is_empty() {
                value.insert("alpn".to_owned(), serde_json::to_value(&config.alpn).ok()?);
            }
            if let Presence::Value(insecure) = config.allow_insecure {
                value.insert("insecure".to_owned(), Value::Bool(insecure));
            }
            if let Some(fingerprint) = &config.utls_fingerprint {
                value.insert(
                    "utls".to_owned(),
                    serde_json::json!({"enabled": true, "fingerprint": fingerprint}),
                );
            }
            if let Some(ech) = &config.ech {
                value.insert("ech".to_owned(), ech.clone());
            }
            Some(Value::Object(value))
        }
        Security::Reality(config) => Some(serde_json::json!({
            "enabled": true,
            "server_name": config.server_name,
            "reality": {
                "enabled": true,
                "public_key": config.public_key,
                "short_id": config.short_id,
            },
            "utls": config.fingerprint.as_ref().map(|value| serde_json::json!({"enabled": true, "fingerprint": value}))
        })),
        _ => None,
    }
}

pub fn json_string(value: &Value, key: &str, output: &mut Map<String, Value>, target_key: &str) {
    if let Some(value) = string(get(value, key)) {
        output.insert(target_key.to_owned(), Value::String(value));
    }
}

pub fn value_string(value: impl Into<String>) -> Value {
    Value::String(value.into())
}
