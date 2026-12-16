import { isIni } from "./formats/ini.js";
import {
  type Diagnostic,
  type DocumentIR,
  issue,
  type ProxyNodeIR,
  type Target,
  type TargetSpec,
} from "./ir.js";
import { adapters } from "./registry.js";
export const coreCapabilities: Record<string, readonly string[]> = {
  "sing-box": ["1.10.0", "1.11.0", "1.12.0"],
  mihomo: ["1.19.10"],
  xray: ["25.6.8"],
};
export const clientCapabilities: Readonly<Record<string, string[]>> = {};
export function targetSpec(target: Target): TargetSpec {
  return typeof target === "string"
    ? { format: target, scope: "nodes" }
    : target;
}
export function validate(d: DocumentIR, _options?: unknown): Diagnostic[] {
  const errors: Diagnostic[] = [];
  const graph = new Map<string, string[]>();
  for (const n of d.nodes) {
    graph.set(n.id, n.dependencies);
    if (n.kind !== "proxy") continue;
    const bad = (path: string, code = "INVALID_FIELD") =>
      errors.push(issue(code, n, path, "unsupported", "validate"));
    if (
      !n.server ||
      /[\s[\]@/?#\\]/.test(n.server) ||
      (n.server.includes(":") && !/^[\da-f:.]+$/i.test(n.server))
    )
      bad("server");
    if (
      !Number.isInteger(n.port) ||
      n.port > 65535 ||
      (n.port < 1 && !(n.protocol === "hysteria2" && n.ports?.length))
    )
      bad("port");
    if ("uuid" in n && !n.uuid) bad("uuid");
    if ("password" in n && !("username" in n) && n.password === "")
      bad("password");
    if (
      n.protocol === "hysteria" &&
      (!n.upMbps ||
        !n.downMbps ||
        (n.auth !== undefined && n.authString !== undefined))
    )
      bad("hysteria");
    if (n.protocol === "ss" && !n.method) bad("method");
    if (
      (n.protocol === "http" || n.protocol === "socks") &&
      n.password !== undefined &&
      n.username === undefined
    )
      bad("username");
    if (n.protocol === "hysteria2") {
      if (n.obfsPassword !== undefined && !n.obfs) bad("obfs");
      for (const range of n.ports ?? []) {
        const [a, b = a] = range.split(":").map(Number);
        if (!/^\d+(:\d+)?$/.test(range) || a < 1 || b < a || b > 65535)
          bad("ports");
      }
    }
    const t = n.transport,
      s = n.security;
    if (t.kind !== "tcp" && !["vmess", "vless", "trojan"].includes(n.protocol))
      bad("transport", "TRANSPORT_UNSUPPORTED");
    if (
      (t.kind === "tcp" &&
        Object.values({ ...t, kind: undefined }).some(
          (x) => x !== undefined,
        )) ||
      (t.kind !== "grpc" && t.serviceName !== undefined) ||
      (t.kind !== "xhttp" && (t.mode !== undefined || t.extra !== undefined)) ||
      (t.kind === "grpc" && (t.path !== undefined || t.headers || t.host))
    )
      bad("transport", "TRANSPORT_UNSUPPORTED");
    if (
      (["trojan", "anytls", "hysteria", "hysteria2", "tuic"].includes(
        n.protocol,
      ) &&
        s.kind === "none") ||
      ((n.protocol === "ss" || n.protocol === "ssr") && s.kind !== "none")
    )
      bad("security", "SECURITY_SEMANTIC_LOSS");
    if (
      (s.kind === "none" &&
        Object.values({ ...s, kind: undefined }).some(
          (v) => v !== undefined,
        )) ||
      (s.kind !== "reality" &&
        (s.publicKey !== undefined ||
          s.shortId !== undefined ||
          s.spiderX !== undefined))
    )
      bad("security", "SECURITY_SEMANTIC_LOSS");
    if (
      s.kind === "reality" &&
      (!s.publicKey ||
        n.protocol !== "vless" ||
        s.insecure !== undefined ||
        (s.shortId !== undefined && !/^(?:[0-9a-f]{2}){0,8}$/i.test(s.shortId)))
    )
      bad("security.reality");
    if (n.protocol === "vless" && n.flow && t.kind !== "tcp")
      bad("flow", "TRANSPORT_UNSUPPORTED");
    if (
      t.kind !== "ws" &&
      (t.earlyData !== undefined || t.earlyHeader !== undefined)
    )
      bad("transport.earlyData");
    if (n.dependencies.length > 1) bad("dependencies");
  }
  for (const p of d.profiles)
    for (const g of p.groups) {
      graph.set(g.id, g.members);
      if (!g.members.length)
        errors.push(
          issue(
            "GROUP_EMPTY",
            { id: g.id, sourceId: p.sourceId },
            "members",
            "unsupported",
            "validate",
          ),
        );
    }
  const done = new Set<string>(),
    active = new Set<string>();
  function visit(id: string, depth: number) {
    if (done.has(id) || id === "@DIRECT" || id === "@REJECT") return;
    if (depth > 128 || active.has(id) || !graph.has(id)) {
      errors.push(
        issue(
          depth > 128
            ? "DECODE_LIMIT_EXCEEDED"
            : active.has(id)
              ? "DEPENDENCY_CYCLE"
              : "REFERENCE_DANGLING",
          { id, sourceId: id.split(/[np]/)[0] },
          "dependencies",
          "unsupported",
          "validate",
        ),
      );
      return;
    }
    active.add(id);
    for (const dep of graph.get(id) ?? []) visit(dep, depth + 1);
    active.delete(id);
    done.add(id);
  }
  for (const id of graph.keys()) visit(id, 0);
  return errors;
}
// Only configuration shapes exercised by scripts/verify.js qualify here.
function verifiedBasic(n: ProxyNodeIR) {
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
      return (
        n.checkSeconds === undefined &&
        n.timeoutSeconds === undefined &&
        n.minIdle === undefined
      );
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
export function check(n: ProxyNodeIR, target: TargetSpec) {
  const errors: Diagnostic[] = [],
    f = target.format,
    c = adapters[f]?.capabilities,
    t = n.transport,
    s = n.security,
    p = n.protocol,
    link = f === "uri" || f === "base64";
  const fail = (field: string, code = "FIELD_UNREPRESENTABLE") =>
    errors.push({ ...issue(code, n, field, "unsupported", "encode"), target });
  const secure = (field: string) =>
    fail("security." + field, "SECURITY_SEMANTIC_LOSS");
  if (f === "mihomo" && ["DIRECT", "REJECT", "GLOBAL"].includes(n.name))
    fail("name", "FIELD_CONFLICT");
  if (p === "ss" && n.pluginOptions !== undefined && !n.plugin)
    fail("pluginOptions", "INVALID_FIELD");
  if (!link && f === "xray" && s.kind === "reality" && s.alpn !== undefined)
    secure("alpn");
  if (
    f === "mihomo" &&
    t.headers &&
    Object.values(t.headers).some(Array.isArray)
  )
    fail("transport.headers");
  if (
    f === "xray" &&
    t.headers &&
    (t.kind === "xhttp" || Object.values(t.headers).some(Array.isArray))
  )
    fail("transport.headers");
  if (p === "socks" && f === "sing-box" && s.kind !== "none") secure("tls");
  if (
    p === "ss" &&
    n.plugin !== undefined &&
    f === "sing-box" &&
    !["obfs-local", "v2ray-plugin"].includes(n.plugin)
  )
    fail("plugin");
  if (!c?.protocols.includes(p)) fail("protocol", "PROTOCOL_UNSUPPORTED");
  if (!c?.transports.includes(t.kind))
    fail("transport.kind", "TRANSPORT_UNSUPPORTED");
  if (n.dependencies.length && !c?.dependencies)
    fail("dependencies", "REFERENCE_DANGLING");
  const fromUri = n.origins.some((o) => o.format === "uri");
  for (const [i, key] of Object.keys(n.extensions).entries()) {
    const path =
      /^[\w.[\]-]{1,48}$/.test(key) && !/[0-9a-f]{8}/i.test(key)
        ? key
        : "#" + i;
    if (
      link &&
      fromUri &&
      !/tls|security|insecure|pin|cert|verify|ech|auth|key|finger|sni|password|proxy|detour|flow|obfs|plugin|encrypt/i.test(
        key,
      ) &&
      typeof n.raw === "string"
    )
      errors.push({
        ...issue(
          "FIELD_UNREPRESENTABLE",
          n,
          "extensions." + path,
          "lossy",
          "encode",
        ),
        target,
      });
    else
      fail(
        "extensions." + path,
        /tls|security|insecure|pin|cert|verify|ech/i.test(key)
          ? "SECURITY_SEMANTIC_LOSS"
          : "FIELD_UNREPRESENTABLE",
      );
  }
  if (n.fastOpen !== undefined && !isIni(f)) fail("fastOpen");
  if (isIni(f)) {
    if (p === "ss" && n.plugin !== undefined) fail("plugin");
    if (
      s.fingerprint !== undefined ||
      s.alpn !== undefined ||
      (f !== "quantumult-x" &&
        (s.insecure !== undefined || s.sni !== undefined))
    )
      secure("tls");
    if (f === "surge" && n.fastOpen !== undefined) fail("fastOpen");
    if (f === "loon" && s.kind === "tls") secure("tls");
  }
  if (n.udp !== undefined && f !== "mihomo" && !isIni(f)) fail("udp");
  if (s.pin !== undefined && f !== "mihomo") secure("pin");
  if (s.ech !== undefined && f !== "sing-box") secure("ech");
  if (s.certificates !== undefined && f !== "sing-box") secure("certificates");
  if (s.spiderX !== undefined && !link && f !== "xray") secure("spiderX");
  if (p === "vless" && n.encryption !== undefined && n.encryption !== "none")
    secure("encryption");
  if (
    p === "ss" &&
    n.plugin !== undefined &&
    (f === "xray" ||
      (f === "mihomo" &&
        (n.plugin !== "obfs-local" ||
          !/^obfs=(http|tls)(;obfs-host=[^;\\]+)?$/.test(
            n.pluginOptions ?? "",
          ))))
  )
    fail("plugin");
  if (
    p === "socks" &&
    n.version !== undefined &&
    n.version !== "5" &&
    f !== "sing-box"
  )
    fail("version");
  if (t.host !== undefined && !link && f !== "xray") fail("transport.host");
  if (
    (t.earlyData !== undefined || t.earlyHeader !== undefined) &&
    (link || f === "xray")
  )
    fail("transport.earlyData");
  if (link) {
    if (!n.port) fail("port");
    if (
      t.headers &&
      (Object.keys(t.headers).length !== 1 ||
        typeof (t.headers.Host ?? t.headers.host) !== "string" ||
        t.host !== undefined ||
        t.kind !== "ws")
    )
      fail("transport.headers");
    if (s.alpn?.some((a) => a.includes(",")) || s.alpn?.length === 0)
      secure("alpn");
    if (
      (p === "http" || p === "socks") &&
      ((p === "socks" && s.kind !== "none") ||
        s.sni !== undefined ||
        s.insecure !== undefined ||
        s.alpn !== undefined ||
        s.fingerprint !== undefined)
    )
      secure("tls");
    if (
      !["vmess", "vless", "trojan"].includes(p) &&
      s.fingerprint !== undefined
    )
      secure("fingerprint");
    if (p === "vmess" && !["tcp", "ws", "grpc"].includes(t.kind))
      fail("transport");
    if (
      p === "anytls" &&
      (n.checkSeconds !== undefined ||
        n.timeoutSeconds !== undefined ||
        n.minIdle !== undefined)
    )
      fail("idleSession");
    if (
      p === "hysteria2" &&
      (n.upMbps !== undefined ||
        n.downMbps !== undefined ||
        n.hopSeconds !== undefined)
    )
      fail("bandwidth");
  }
  const core = target.core;
  if (core) {
    const version = core.version;
    if (
      !Array.isArray(coreCapabilities[core.name]) ||
      !coreCapabilities[core.name].includes(version) ||
      (!link && core.name !== f)
    )
      errors.push({
        ...issue("CORE_CAPABILITY_UNKNOWN", n, "core", "unknown", "analyze"),
        target,
      });
    else if (
      core.name === "sing-box" &&
      version !== "1.12.0" &&
      (p === "anytls" ||
        (p === "hysteria2" && (n.ports || n.hopSeconds !== undefined)))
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
    else if (link || core.features?.length || !verifiedBasic(n))
      errors.push({
        ...issue("CORE_CAPABILITY_UNKNOWN", n, "core", "unknown", "analyze"),
        target,
      });
  }
  if (target.client)
    errors.push({
      ...issue("CLIENT_CAPABILITY_UNKNOWN", n, "client", "unknown", "analyze"),
      target,
    });
  return errors;
}
