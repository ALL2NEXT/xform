use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Format {
    Uri,
    Xray,
    SingBox,
    Mihomo,
}

impl Format {
    pub const ALL: [Self; 4] = [Self::Uri, Self::Xray, Self::SingBox, Self::Mihomo];
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct NodeId(pub String);

impl From<String> for NodeId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for NodeId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", content = "value", rename_all = "snake_case")]
pub enum Section<T> {
    #[default]
    Absent,
    Present(T),
    ExplicitNull,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SourceInfo {
    pub id: String,
    pub format: Format,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Provenance {
    pub source_id: String,
    pub format: Format,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_path: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExtensionField {
    pub format: Format,
    pub scope: String,
    pub path: String,
    pub value: Value,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Extensions(pub BTreeMap<String, Value>);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PartialConfig {
    pub schema_version: u32,
    pub source: SourceInfo,
    #[serde(default)]
    pub nodes: Section<Vec<Node>>,
    #[serde(default)]
    pub policy_groups: Section<Vec<PolicyGroup>>,
    #[serde(default)]
    pub rules: Section<RuleModel>,
    #[serde(default)]
    pub rule_sets: Section<Vec<RuleSet>>,
    #[serde(default)]
    pub dns: Section<DnsConfig>,
    #[serde(default)]
    pub inbounds: Section<Vec<Inbound>>,
    #[serde(default)]
    pub global: Section<GlobalConfig>,
    #[serde(default)]
    pub extensions: Vec<ExtensionField>,
    #[serde(default)]
    pub diagnostics: Vec<crate::diagnostics::Diagnostic>,
}

impl PartialConfig {
    pub fn empty(source: SourceInfo) -> Self {
        Self {
            schema_version: 1,
            source,
            nodes: Section::Absent,
            policy_groups: Section::Absent,
            rules: Section::Absent,
            rule_sets: Section::Absent,
            dns: Section::Absent,
            inbounds: Section::Absent,
            global: Section::Absent,
            extensions: Vec::new(),
            diagnostics: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UnifiedConfig {
    pub schema_version: u32,
    pub nodes: Vec<Node>,
    pub policy_groups: Vec<PolicyGroup>,
    pub rules: RuleModel,
    pub rule_sets: Vec<RuleSet>,
    pub dns: Option<DnsConfig>,
    pub inbounds: Vec<Inbound>,
    pub global: GlobalConfig,
    pub extensions: Vec<ExtensionField>,
    pub provenance: Vec<Provenance>,
}

impl Default for UnifiedConfig {
    fn default() -> Self {
        Self {
            schema_version: 1,
            nodes: Vec::new(),
            policy_groups: Vec::new(),
            rules: RuleModel::default(),
            rule_sets: Vec::new(),
            dns: None,
            inbounds: Vec::new(),
            global: GlobalConfig::default(),
            extensions: Vec::new(),
            provenance: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Node {
    pub id: NodeId,
    pub name: String,
    pub server: String,
    pub port: u16,
    pub protocol: ProxyProtocol,
    #[serde(default)]
    pub transport: Transport,
    #[serde(default)]
    pub security: Security,
    #[serde(default)]
    pub dial: DialOptions,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub extensions: BTreeMap<String, Value>,
    #[serde(default)]
    pub provenance: Vec<Provenance>,
}

impl Node {
    pub fn semantic_eq(&self, other: &Self) -> bool {
        self.server == other.server
            && self.port == other.port
            && self.protocol == other.protocol
            && self.transport == other.transport
            && self.security == other.security
            && self.dial == other.dial
            && self.extensions == other.extensions
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum ProxyProtocol {
    Shadowsocks {
        method: String,
        password: String,
    },
    Vmess {
        uuid: String,
        alter_id: u16,
        cipher: Option<String>,
    },
    Vless {
        uuid: String,
        encryption: Presence<String>,
        flow: Option<String>,
    },
    Trojan {
        password: String,
    },
    Socks {
        username: Option<String>,
        password: Option<String>,
    },
    Http {
        username: Option<String>,
        password: Option<String>,
        tls: bool,
    },
    AnyTls {
        password: String,
        idle_session_check_interval: Option<String>,
        min_idle_session: Option<u32>,
    },
    Hysteria2 {
        password: String,
        obfs_type: Option<String>,
        obfs_password: Option<String>,
    },
    Tuic {
        uuid: String,
        password: String,
        congestion_control: Option<String>,
    },
    Opaque {
        protocol: String,
        data: Value,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", content = "value", rename_all = "snake_case")]
pub enum Presence<T> {
    #[default]
    Absent,
    Null,
    Value(T),
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "options", rename_all = "kebab-case")]
pub enum Transport {
    #[default]
    Tcp,
    WebSocket {
        path: Option<String>,
        host: Option<String>,
        early_data: Option<u32>,
        headers: BTreeMap<String, String>,
    },
    Grpc {
        service_name: Option<String>,
        authority: Option<String>,
        mode: Option<String>,
    },
    Http {
        path: Option<String>,
        host: Vec<String>,
        mode: Option<String>,
        extra: Option<Value>,
    },
    HttpUpgrade {
        path: Option<String>,
        host: Option<String>,
    },
    Kcp {
        header_type: Option<String>,
        seed: Option<String>,
    },
    Quic {
        security: Option<String>,
        key: Option<String>,
        header_type: Option<String>,
    },
    Opaque {
        name: String,
        data: Value,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "options", rename_all = "kebab-case")]
pub enum Security {
    #[default]
    None,
    Tls(TlsConfig),
    Reality(RealityConfig),
    Opaque {
        name: String,
        data: Value,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TlsConfig {
    pub server_name: Option<String>,
    pub alpn: Vec<String>,
    pub allow_insecure: Presence<bool>,
    pub certificate_sha256: Option<String>,
    pub verify_name: Option<String>,
    pub utls_fingerprint: Option<String>,
    pub ech: Option<Value>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RealityConfig {
    pub public_key: String,
    pub short_id: String,
    pub server_name: Option<String>,
    pub spider_x: Option<String>,
    pub fingerprint: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DialOptions {
    pub detour: Option<TargetRef>,
    pub tcp_fast_open: Option<bool>,
    pub udp: Option<bool>,
    pub interface: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum TargetRef {
    Node(NodeId),
    Group(String),
    Builtin(String),
    Unresolved(String),
    External(String),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PolicyGroup {
    pub id: String,
    pub name: String,
    pub kind: PolicyGroupKind,
    pub members: Vec<TargetRef>,
    pub default: Option<TargetRef>,
    pub extensions: BTreeMap<String, Value>,
    pub provenance: Vec<Provenance>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "options", rename_all = "kebab-case")]
pub enum PolicyGroupKind {
    Select,
    UrlTest {
        url: Option<String>,
        interval: Option<String>,
        tolerance: Option<u32>,
    },
    Fallback {
        url: Option<String>,
        interval: Option<String>,
    },
    LoadBalance {
        strategy: Option<String>,
    },
    Opaque {
        name: String,
        data: Value,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RuleModel {
    pub rules: Vec<Rule>,
    pub default: Option<RuleAction>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub expression: RuleExpr,
    pub action: RuleAction,
    #[serde(default)]
    pub no_resolve: bool,
    pub continue_matching: bool,
    pub extensions: BTreeMap<String, Value>,
    pub provenance: Vec<Provenance>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "expr", content = "value", rename_all = "snake_case")]
pub enum RuleExpr {
    Match(Matcher),
    All(Vec<RuleExpr>),
    Any(Vec<RuleExpr>),
    Not(Box<RuleExpr>),
    Opaque { source: Format, text: String },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "matcher", content = "values", rename_all = "snake_case")]
pub enum Matcher {
    DomainExact(Vec<String>),
    DomainSuffix(Vec<String>),
    DomainKeyword(Vec<String>),
    DomainRegex(Vec<String>),
    IpCidr(Vec<String>),
    SourceIp(Vec<String>),
    GeoIp(Vec<String>),
    SourceGeoIp(Vec<String>),
    GeoSite(Vec<String>),
    RuleSet(Vec<String>),
    Port(Vec<String>),
    SourcePort(Vec<String>),
    Network(Vec<String>),
    Protocol(Vec<String>),
    Inbound(Vec<String>),
    MatchAll,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", content = "value", rename_all = "snake_case")]
pub enum RuleAction {
    Route(TargetRef),
    Reject { method: Option<String> },
    Sniff { protocols: Vec<String> },
    HijackDns,
    Resolve { server: Option<String> },
    Opaque { source: Format, value: Value },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RuleSet {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub source: Option<String>,
    pub extensions: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DnsConfig {
    pub servers: Vec<DnsServer>,
    pub rules: Vec<DnsRule>,
    #[serde(default)]
    pub default_servers: Option<Vec<String>>,
    pub final_server: Option<String>,
    pub extensions: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DnsServer {
    pub id: String,
    pub address: String,
    pub detour: Option<TargetRef>,
    pub extensions: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DnsRule {
    pub expression: RuleExpr,
    pub action: DnsAction,
    #[serde(default)]
    pub extensions: BTreeMap<String, Value>,
    #[serde(default)]
    pub provenance: Vec<Provenance>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", content = "value", rename_all = "snake_case")]
pub enum DnsAction {
    UseServer(String),
    Reject,
    Predefined(Value),
    Opaque { source: Format, value: Value },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Inbound {
    pub id: String,
    pub kind: String,
    pub listen: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub extensions: BTreeMap<String, Value>,
    #[serde(default)]
    pub provenance: Vec<Provenance>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct GlobalConfig {
    pub log_level: Option<String>,
    pub ipv6: Option<bool>,
    pub extensions: BTreeMap<String, Value>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConversionScope {
    #[default]
    Nodes,
    Outbounds,
    Profile,
    Fragment,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CoreVersion {
    pub core: String,
    pub version: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClientSpec {
    pub name: String,
    pub version: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TargetSpec {
    pub format: Format,
    #[serde(default)]
    pub scope: ConversionScope,
    #[serde(default)]
    pub version: Option<CoreVersion>,
    #[serde(default)]
    pub client: Option<ClientSpec>,
    #[serde(default)]
    pub build_features: Vec<String>,
}
