import { type Diagnostic, issue } from "../diagnostics/diagnostic.js";
import type { ProxyNodeIR } from "../model/node.js";
import type { TargetSpec } from "../model/target.js";
import { formatCapabilities } from "./formats/registry.js";
import { rules } from "./registry.js";
import { resolveRule } from "./resolver.js";
import {
  compareVersion,
  defaultVersions,
  effectiveCore,
  isCore,
  knownVersion,
} from "./cores/versions.js";

// Only configuration shapes exercised by scripts/verify.js qualify here.
function supportedShape(
  n: ProxyNodeIR,
  target: NonNullable<TargetSpec["core"]>,
) {
  const core = target.name;
  const t = n.transport,
    s = n.security;
  if (
    n.dependencies.length ||
    n.udp !== undefined ||
    s.insecure !== undefined ||
    s.pin ||
    s.ech ||
    s.certificates ||
    s.certificateSha256 ||
    s.verifyNames ||
    s.fingerprint ||
    s.kind === "reality" ||
    t.extra ||
    t.earlyData !== undefined ||
    t.earlyHeader !== undefined ||
    t.host !== undefined
  )
    return false;
  if (
    core === "xray" &&
    n.protocol === "vless" &&
    s.kind === "none" &&
    !n.flow &&
    t.kind === "grpc"
  )
    return !!t.serviceName && t.mode === "multi" && !!t.authority;
  if (t.kind === "ws")
    return (
      n.protocol === "vless" &&
      !n.flow &&
      s.kind === "tls" &&
      !s.alpn &&
      !!t.headers &&
      Object.keys(t.headers).join() === "Host" &&
      typeof t.headers.Host === "string"
    );
  if (
    t.kind !== "tcp" ||
    (s.alpn && !(n.protocol === "tuic" && s.alpn.join() === "h3"))
  )
    return false;
  switch (n.protocol) {
    case "vless":
      return s.kind === "none" && !n.flow;
    case "ss":
      return n.method === "aes-128-gcm" && !n.plugin;
    case "vmess":
      return n.alterId === 0 && n.cipher === "auto" && s.kind === "none";
    case "trojan":
      return s.kind === "tls";
    case "naive":
      return (
        core === "sing-box" &&
        compareVersion(target.version, defaultVersions["sing-box"]) === 0 &&
        s.kind === "tls" &&
        n.quic === false &&
        !!n.username &&
        !!n.password &&
        !!target.features?.includes("with_naive_outbound")
      );
    case "anytls":
      return core === "sing-box" || core === "mihomo";
    case "hysteria2":
      return (
        !n.ports &&
        !n.obfs &&
        n.upMbps === undefined &&
        n.downMbps === undefined &&
        n.hopSeconds === undefined
      );
    case "tuic":
      return !n.congestion && s.alpn?.join() === "h3";
    case "http":
    case "socks":
      return s.kind === "none" && !!n.username && !!n.password;
    default:
      return false;
  }
}

export function checkCore(n: ProxyNodeIR, target: TargetSpec) {
  const errors: Diagnostic[] = [],
    p = n.protocol,
    t = n.transport,
    f = target.format,
    link = f === "uri" || f === "base64";
  const fail = (field: string, code: string) =>
    errors.push({ ...issue(code, n, field, "unsupported", "analyze"), target });
  const core = effectiveCore(target);
  if (core) {
    const version = core.version;
    if (
      !isCore(core.name) ||
      (!knownVersion(core.name, version) &&
        !(
          core.name === "sing-box" && /^v?1\.(10|11|12)\.\d+$/.test(version)
        )) ||
      (!link && core.name !== f)
    )
      errors.push({
        ...issue("CORE_CAPABILITY_UNKNOWN", n, "core", "unknown", "analyze"),
        target,
      });
    else if (
      rules.some(
        (rule) =>
          rule.core === core.name &&
          (rule.feature === p ||
            (rule.feature === "hysteria2.server_ports" &&
              p === "hysteria2" &&
              (n.ports || n.hopSeconds !== undefined))) &&
          ["unsupported", "removed"].includes(
            resolveRule(rule, version, core.features),
          ),
      )
    )
      fail("protocol", "VERSION_UNSUPPORTED");
    else if (
      !formatCapabilities[core.name].protocols.includes(p) ||
      !formatCapabilities[core.name].transports.includes(t.kind)
    )
      fail("protocol", "VERSION_UNSUPPORTED");
    else if (
      target.core &&
      (link ||
        (core.features?.length && n.protocol !== "naive") ||
        !knownVersion(core.name, version) ||
        !supportedShape(n, core))
    )
      errors.push({
        ...issue("CORE_CAPABILITY_UNKNOWN", n, "core", "unknown", "analyze"),
        target,
      });
  }
  return errors;
}
