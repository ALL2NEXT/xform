import {
  type Diagnostic,
  issue,
  type ProxyNodeIR,
  type TargetSpec,
} from "../ir.js";
import { adapters } from "../registry.js";
import {
  compareVersion,
  coreCapabilities,
  resolveRule,
  rules,
} from "./rules.js";

// Only configuration shapes exercised by scripts/verify.js qualify here.
function supportedShape(n: ProxyNodeIR, core: string) {
  const t = n.transport,
    s = n.security;
  if (
    n.dependencies.length ||
    n.udp !== undefined ||
    s.insecure !== undefined ||
    s.pin ||
    s.ech ||
    s.certificates ||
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
  const core = target.core;
  if (core) {
    const version = core.version;
    if (
      !Array.isArray(coreCapabilities[core.name]) ||
      (!coreCapabilities[core.name].some(
        (v) => compareVersion(version, v) === 0,
      ) &&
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
      !adapters[
        core.name as TargetSpec["format"]
      ]?.capabilities.protocols.includes(p) ||
      !adapters[
        core.name as TargetSpec["format"]
      ]?.capabilities.transports.includes(t.kind)
    )
      fail("protocol", "VERSION_UNSUPPORTED");
    else if (
      link ||
      core.features?.length ||
      !coreCapabilities[core.name].includes(version) ||
      !supportedShape(n, core.name)
    )
      errors.push({
        ...issue("CORE_CAPABILITY_UNKNOWN", n, "core", "unknown", "analyze"),
        target,
      });
  }
  return errors;
}
