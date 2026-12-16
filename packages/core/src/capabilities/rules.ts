import { formats, targetOK } from "../boundary.js";
import {
  type FormatId,
  issue,
  type ProxyNodeIR,
  type Target,
  type TargetSpec,
} from "../ir.js";
import { adapters } from "../registry.js";
export type Evidence =
  | "runtime-verified"
  | "source-confirmed"
  | "documentation-confirmed"
  | "inferred"
  | "unknown";
export interface CoreCapability {
  core: string;
  feature: string;
  since: string;
  until?: string;
  deprecated?: string;
  removed?: string;
  requires?: string;
  fieldType?: string;
  defaultValue?: unknown;
  aliases?: string[];
  evidence: Evidence;
  reference: string;
}
export interface ClientCapability {
  version: string;
  reference: string;
  evidence: Evidence;
  protocols: string[];
  keys: string[];
}
export const coreCapabilities: Record<string, readonly string[]> = {
  "sing-box": ["1.10.0", "1.11.0", "1.12.0"],
  mihomo: ["1.19.10"],
  xray: ["25.6.8", "25.9.5"],
};
export const rules: CoreCapability[] = [
  {
    core: "sing-box",
    feature: "wireguard.outbound",
    since: "1.10.0",
    deprecated: "1.11.0",
    removed: "1.13.0",
    evidence: "documentation-confirmed",
    reference: "sing-box/migration",
  },
  {
    core: "sing-box",
    feature: "wireguard.endpoint",
    since: "1.11.0",
    until: "1.13.0",
    evidence: "source-confirmed",
    reference: "v1.11.0/option/wireguard.go",
  },
  {
    core: "sing-box",
    feature: "anytls",
    since: "1.12.0",
    until: "1.13.0",
    fieldType: "duration",
    aliases: ["idle_session_timeout", "idle_session_check_interval"],
    evidence: "source-confirmed",
    reference: "v1.12.0/option/anytls.go",
  },
  {
    core: "sing-box",
    feature: "hysteria2.server_ports",
    since: "1.12.0",
    until: "1.13.0",
    fieldType: "string[]",
    evidence: "source-confirmed",
    reference: "v1.12.0/option/hysteria2.go",
  },
  {
    core: "sing-box",
    feature: "openvpn.endpoint",
    since: "1.14.0",
    requires: "with_openvpn",
    evidence: "documentation-confirmed",
    reference: "configuration/endpoint/openvpn-client",
  },
  {
    core: "xray",
    feature: "vless.encryption",
    since: "25.9.5",
    until: "25.9.6",
    fieldType: "string",
    defaultValue: "none",
    evidence: "source-confirmed",
    reference: "v25.9.5/infra/conf/vless.go",
  },
  {
    core: "mihomo",
    feature: "anytls",
    since: "1.19.10",
    until: "1.19.11",
    fieldType: "seconds",
    aliases: ["idle-session-check-interval", "idle-session-timeout"],
    evidence: "documentation-confirmed",
    reference: "config/proxies/anytls",
  },
];
const common = [
  "encryption",
  "flow",
  "sni",
  "pbk",
  "sid",
  "mode",
  "extra",
  "authority",
  "serviceName",
  "path",
  "host",
  "alpn",
  "fp",
];
export const clientCapabilities: Record<string, ClientCapability> = {
  v2rayNG: {
    version: "2.3.15",
    reference: "2dust/v2rayNG@57907cf354d9769200ed4717b4430d605abe0952",
    evidence: "source-confirmed",
    protocols: ["vless"],
    keys: [...common, "allowInsecure", "insecure", "allow_insecure"],
  },
  v2rayN: {
    version: "7.25.6",
    reference: "2dust/v2rayN@1883178b5f1e222b6c6db2782e7a3d989b7cc18f",
    evidence: "source-confirmed",
    protocols: ["vless", "anytls"],
    keys: [...common, "insecure"],
  },
  NekoBox: {
    version: "1.4.2",
    reference:
      "MatsuriDayo/NekoBoxForAndroid@5768494d8ae3c74a057bb6d46c0f8dc071b0d821",
    evidence: "source-confirmed",
    protocols: ["anytls"],
    keys: ["sni", "insecure"],
  },
};
export function compareVersion(a: string, b: string) {
  function parts(s: string) {
    if (
      typeof s !== "string" ||
      !/^v?(?:0|[1-9]\d{0,6})\.(?:0|[1-9]\d{0,6})\.(?:0|[1-9]\d{0,6})$/.test(s)
    )
      return;
    return s.replace(/^v/, "").split(".").map(Number);
  }
  const x = parts(a),
    y = parts(b);
  if (!x || !y) return undefined;
  return Math.sign(x[0] - y[0] || x[1] - y[1] || x[2] - y[2]);
}
export function resolveRule(
  rule: CoreCapability,
  version: string,
  features?: string[],
) {
  const start = compareVersion(version, rule.since);
  if (start === undefined) return "unknown";
  if (start < 0) return "unsupported";
  if (rule.removed && Number(compareVersion(version, rule.removed)) >= 0)
    return "removed";
  if (rule.until && Number(compareVersion(version, rule.until)) >= 0)
    return "unknown";
  if (rule.requires) {
    if (!features) return "unknown";
    if (!features.includes(rule.requires)) return "build-feature-required";
  }
  if (rule.deprecated && Number(compareVersion(version, rule.deprecated)) >= 0)
    return "deprecated";
  return rule.evidence;
}
export function getSupportedFormats() {
  return formats.map((format) => ({
    format,
    input: true,
    output: format !== "openvpn",
    profile: ["mihomo", "sing-box", "xray"].includes(format)
      ? "partial"
      : "unsupported",
    protocols: getSupportedProtocols(format),
    versions: coreCapabilities[format] ?? [],
    limitations:
      format === "openvpn"
        ? "extract only"
        : format === "wireguard"
          ? "one interface"
          : "field and combination checks required",
  }));
}
export function getSupportedProtocols(f?: FormatId): string[] {
  if (f === undefined)
    return [
      ...new Set(formats.flatMap((k) => getSupportedProtocols(k as FormatId))),
    ];
  if (!formats.includes(f)) return [];
  return [
    ...(adapters[f]?.capabilities.protocols ?? []),
    ...(["sing-box", "wireguard"].includes(f)
      ? ["wireguard"]
      : f === "openvpn"
        ? ["openvpn"]
        : []),
  ];
}
export function clientRule(t: TargetSpec) {
  const name = Object.keys(clientCapabilities).find(
    (k) => k.toLowerCase() === t.client?.name.toLowerCase(),
  );
  const c = name ? clientCapabilities[name] : undefined;
  return c &&
    compareVersion(t.client?.version ?? "", c.version) === 0 &&
    t.format === "uri"
    ? c
    : undefined;
}
export function getCapabilities(target?: Target) {
  try {
    const t = target === undefined ? undefined : targetOK(target),
      c = t && clientRule(t);
    return {
      formats: getSupportedFormats().filter((f) => !t || f.format === t.format),
      cores: coreCapabilities,
      clients: clientCapabilities,
      client: c ?? { evidence: "unknown" },
      rules: rules
        .filter((r) => !t?.core || r.core === t.core.name)
        .map((r) => ({
          ...r,
          state: t?.core
            ? resolveRule(r, t.core.version, t.core.features)
            : "unknown",
        })),
      diagnostics: [],
    };
  } catch {
    return { diagnostics: [issue("INVALID_FIELD")] };
  }
}
export function clientKnown(n: ProxyNodeIR, target: TargetSpec) {
  const c = clientRule(target);
  if (
    !c ||
    !c.protocols.includes(n.protocol) ||
    n.dependencies.length ||
    Object.keys(n.extensions).length
  )
    return false;
  const s = n.security,
    t = n.transport;
  if (
    s.ech ||
    s.certificates ||
    s.pin ||
    s.spiderX !== undefined ||
    t.earlyData !== undefined ||
    t.earlyHeader !== undefined
  )
    return false;
  if (n.protocol === "anytls")
    return (
      !s.alpn &&
      !s.fingerprint &&
      n.checkSeconds === undefined &&
      n.timeoutSeconds === undefined &&
      n.minIdle === undefined &&
      s.insecure !== false
    );
  return (
    n.protocol === "vless" &&
    ["tcp", "ws", "xhttp", "grpc"].includes(t.kind) &&
    (!n.encryption || n.encryption === "none") &&
    (s.insecure === undefined || c === clientCapabilities.v2rayNG)
  );
}
export function encryptionKnown(target: TargetSpec, value: string) {
  const core = target.core;
  return (
    core?.name === "xray" &&
    rules.some(
      (rule) =>
        rule.core === "xray" &&
        rule.feature === "vless.encryption" &&
        resolveRule(rule, core.version) === "source-confirmed",
    ) &&
    ["uri", "base64", "xray"].includes(target.format) &&
    /^mlkem768x25519plus\.(?:native|xorpub|random)\.(?:0rtt|1rtt)\.(?:[\w-]{43}|[\w-]{1579})$/.test(
      value,
    )
  );
}
