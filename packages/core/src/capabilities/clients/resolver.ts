import type { ProxyNodeIR } from "../../model/node.js";
import type { TargetSpec } from "../../model/target.js";
import { compareVersion } from "../cores/versions.js";
import { clientCapabilities } from "./registry.js";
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
    s.certificateSha256 ||
    s.verifyNames ||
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
