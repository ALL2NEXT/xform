import type { NodeIR } from "../../model/node.js";
const aliases: Record<string, string> = {
  idle_session_check_interval: "checkSeconds",
  "idle-session-check-interval": "checkSeconds",
  idle_session_timeout: "timeoutSeconds",
  "idle-session-timeout": "timeoutSeconds",
  min_idle_session: "minIdle",
  "min-idle-session": "minIdle",
  "skip-cert-verify": "security.insecure",
  insecure: "security.insecure",
  allowInsecure: "security.insecure",
  allow_insecure: "security.insecure",
  sni: "security.sni",
  servername: "security.sni",
  server_name: "security.sni",
  serverName: "security.sni",
  alpn: "security.alpn",
  fp: "security.fingerprint",
  "client-fingerprint": "security.fingerprint",
  sid: "security.shortId",
  short_id: "security.shortId",
  "short-id": "security.shortId",
  shortId: "security.shortId",
  spiderX: "security.spiderX",
  spx: "security.spiderX",
  pbk: "security.publicKey",
  public_key: "security.publicKey",
  "public-key": "security.publicKey",
  publicKey: "security.publicKey",
  add: "server",
  address: "server",
  server_port: "port",
  ps: "name",
  tag: "name",
  id: "uuid",
  aid: "alterId",
  alter_id: "alterId",
  scy: "cipher",
  net: "transport.kind",
  network: "transport.kind",
  path: "transport.path",
  mode: "transport.mode",
  extra: "transport.extra",
  headers: "transport.headers",
  service_name: "transport.serviceName",
  serviceName: "transport.serviceName",
  "grpc-service-name": "transport.serviceName",
  authority: "transport.authority",
  detour: "dependencies",
  "dialer-proxy": "dependencies",
  dialerProxy: "dependencies",
  certificate: "security.certificates",
  config: "security.ech.config",
  server_ports: "ports",
  scheme: "protocol",
  "tls-name": "security.sni",
  "tls-host": "security.sni",
  "tls-verification": "security.insecure",
  "max-early-data": "transport.earlyData",
  max_early_data: "transport.earlyData",
  early_data_header_name: "transport.earlyHeader",
  "early-data-header-name": "transport.earlyHeader",
  plugin_opts: "pluginOptions",
  up_mbps: "upMbps",
  down_mbps: "downMbps",
  hop_interval: "hopSeconds",
};
export function mapOrigins(n: NodeIR) {
  for (const o of n.origins) {
    const k = o.path.split(".").pop() ?? "";
    let field = Object.prototype.hasOwnProperty.call(aliases, k)
      ? aliases[k]
      : o.field;
    if (k === "enabled" && o.path === "tls.ech.enabled")
      field = "security.ech.enabled";
    if (k === "multiMode") field = "transport.mode";
    if (k === "xhttpOptions") field = "transport";
    if (k === "type")
      field =
        o.format === "uri" || o.path.startsWith("transport.")
          ? "transport.kind"
          : "protocol";
    if (k === "fingerprint")
      field = o.format === "mihomo" ? "security.pin" : "security.fingerprint";
    if (k === "host")
      field =
        n.kind === "proxy" && n.transport.kind === "ws" && o.format === "uri"
          ? "transport.headers.Host"
          : "transport.host";
    if (k === "security")
      field =
        o.format === "uri"
          ? "security.kind"
          : n.protocol === "vmess" && !o.path.startsWith("streamSettings")
            ? "cipher"
            : "security.kind";
    if ((k === "enabled" && o.path === "tls.enabled") || k === "tls")
      field = "security.kind";
    if (o.format === "wireguard" || n.protocol === "wireguard") field = o.field;
    o.field = field;
    o.alias = k !== field;
    o.rawType = Array.isArray(o.raw) ? "array" : typeof o.raw;
    o.protocol = n.protocol;
  }
}
