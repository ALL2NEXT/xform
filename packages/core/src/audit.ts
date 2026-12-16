import { readWG } from "./formats/wireguard.js";
import {
  type Base,
  clean,
  type Diagnostic,
  type FieldReport,
  type FormatId,
  issue,
  type NodeIR,
  type Obj,
  type Origin,
} from "./ir.js";
import { adapters } from "./registry.js";
import { canonical, connection } from "./semantic.js";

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
export function leaves(
  v: unknown,
  path = "",
  result = new Map<string, unknown>(),
) {
  if (v === undefined) return result;
  if (v !== null && typeof v === "object" && Object.keys(v).length) {
    for (const [key, value] of Object.entries(v))
      leaves(
        value,
        Array.isArray(v)
          ? path + "[" + key + "]"
          : path
            ? path + "." + key
            : key,
        result,
      );
  } else result.set(path, v);
  return result;
}
function origin(index: Map<string, Origin>, field: string) {
  let key = field;
  while (key) {
    const o = index.get(key);
    if (o) return { o, path: o.path + field.slice(key.length) };
    const next = key.replace(/(\.[^.[]+|\[\d+\])$/, "");
    if (next === key) break;
    key = next;
  }
  if (
    ["uuid", "password", "username", "method"].includes(field) &&
    index.has("userinfo")
  )
    return { o: index.get("userinfo"), path: "userinfo" };
  return undefined;
}
function index(n: NodeIR) {
  return new Map(n.origins.map((o) => [o.field, o]));
}
export function auditRow(
  n: NodeIR,
  row: string | Obj,
  f: FormatId,
  names: Map<string, string>,
) {
  const b: Base = {
    id: n.id,
    name: n.id,
    sourceId: n.sourceId,
    raw: row,
    origins: [],
    extensions: Object.create(null),
    dependencies: [],
  };
  const data = clean(row);
  const after =
    n.protocol === "wireguard" ? readWG(data, b) : adapters[f]?.decode(data, b);
  if (!after) throw Error("INVALID_FIELD");
  mapOrigins(after);
  const source = index(n),
    dest = index(after);
  function view(v: NodeIR, original: boolean) {
    const fields = connection(v);
    delete fields.kind;
    if (v.protocol !== "wireguard" || f !== "wireguard") fields.name = v.name;
    if (v.dependencies.length)
      fields.dependencies = original
        ? v.dependencies.map((id) => names.get(id))
        : v.dependencies;
    return leaves(fields);
  }
  const before = view(n, true),
    actual = view(after, false),
    reports: FieldReport[] = [],
    errors: Diagnostic[] = [];
  // A generated security setting which was absent in the input is not equivalent.
  for (const key of actual.keys())
    if (!before.has(key) && key.startsWith("security."))
      errors.push(
        issue("SECURITY_SEMANTIC_LOSS", n, key, "unsupported", "encode"),
      );
  const equality = new Map<Origin, boolean>();
  for (const [key, value] of before) {
    const input = origin(source, key),
      output = origin(dest, key);
    const equivalent = canonical(actual.get(key)) === canonical(value);
    const implicit =
      key === "encryption" &&
      n.protocol === "vless" &&
      value === "none" &&
      !actual.has(key) &&
      f === "sing-box";
    const same =
      !!input &&
      !!output &&
      input.path === output.path &&
      (input.o && equality.has(input.o)
        ? equality.get(input.o)
        : canonical(input.o?.raw) === canonical(output.o?.raw));
    if (input?.o && input.path === output?.path) equality.set(input.o, !!same);
    const status = implicit
      ? "unknown"
      : !equivalent
        ? "lossy"
        : same
          ? "preserved"
          : output
            ? "normalized"
            : "unknown";
    if (!implicit && !equivalent)
      errors.push(
        issue(
          key.startsWith("security.")
            ? "SECURITY_SEMANTIC_LOSS"
            : "FIELD_UNREPRESENTABLE",
          n,
          key,
          "unsupported",
          "encode",
        ),
      );
    reports.push({
      nodeId: n.id,
      sourceId: n.sourceId,
      fieldPath: key,
      sourcePath: input?.path,
      mapping:
        input?.path && output?.path
          ? input.path + " -> " + output.path
          : undefined,
      outputPath: output?.path,
      status,
      rule: implicit
        ? "sing-box.vless.no-encryption"
        : (input?.o?.rule ?? "readback." + f),
    });
  }
  return { reports, errors };
}
