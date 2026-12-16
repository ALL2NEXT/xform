import { effectiveCore } from "../../capabilities/cores/versions.js";
import {
  resolveFeature,
  supportsFeature,
} from "../../capabilities/resolver.js";
import { ipv4Words, ipv6Words } from "../../codecs/network.js";
import { list, str } from "../../codecs/values.js";
import type { ProxyNodeIR, Security } from "../../model/node.js";
import type { TargetSpec } from "../../model/target.js";
import type { Reader } from "../shared/reader.js";

export function decodeSecurity(stream: Reader): Security {
  const kind = stream.text("security") ?? "none";
  if (!["none", "tls", "reality"].includes(kind))
    throw Error("SECURITY_SEMANTIC_LOSS");
  const r = stream.child(kind + "Settings");
  const alpn = r.take("alpn");
  const fields = {
    kind,
    sni: r.text("serverName"),
    insecure: r.flag("allowInsecure"),
    fingerprint: r.text("fingerprint"),
    alpn: alpn === undefined ? undefined : list(alpn).map(str),
    publicKey: r.text("publicKey"),
    shortId: r.text("shortId"),
    spiderX: r.text("spiderX"),
  } as Security;
  if (kind === "reality") {
    const password = r.text("password", "security.publicKey");
    if (fields.publicKey && password && fields.publicKey !== password)
      throw Error("FIELD_CONFLICT");
    if (password !== undefined) fields.publicKey = password;
  }
  if (kind === "tls") {
    fields.certificateSha256 = r
      .text("pinnedPeerCertSha256", "security.certificateSha256")
      ?.split(",")
      .map((hash) => hash.trim().replace(/:/g, "").toLowerCase())
      .filter(Boolean);
    fields.verifyNames = r
      .text("verifyPeerCertByName", "security.verifyNames")
      ?.split(",")
      .map((v) => v.trim())
      .filter(Boolean);
  }
  r.finish();
  return fields;
}

export function encodeSecurity(s: Security, target?: TargetSpec) {
  if (s.kind === "none") return;
  const core = target && effectiveCore(target);
  if (s.kind === "reality") {
    const key = supportsFeature(core, "reality.password")
      ? "password"
      : "publicKey";
    return {
      serverName: s.sni,
      fingerprint: s.fingerprint,
      [key]: s.publicKey,
      shortId: s.shortId,
      spiderX: s.spiderX,
    };
  }
  return {
    serverName: s.sni,
    allowInsecure: s.insecure,
    alpn: s.alpn,
    fingerprint: s.fingerprint,
    pinnedPeerCertSha256: s.certificateSha256?.join(","),
    verifyPeerCertByName: s.verifyNames?.join(","),
  };
}

function privateIpv4([a, b]: number[]) {
  return (
    a === 10 ||
    a === 127 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 169 && b === 254)
  );
}

function privateHost(server: string) {
  const ipv4 = ipv4Words(server);
  if (ipv4) return privateIpv4(ipv4);
  const ipv6 = ipv6Words(server);
  if (ipv6) {
    if (ipv6.slice(0, 7).every((v) => v === 0) && ipv6[7] === 1) return true;
    if (ipv6.slice(0, 5).every((v) => v === 0) && ipv6[5] === 0xffff)
      return privateIpv4([ipv6[6] >> 8, ipv6[6] & 255]);
    return (ipv6[0] & 0xfe00) === 0xfc00 || (ipv6[0] & 0xffc0) === 0xfe80;
  }
  const domain = server.replace(/\.$/, "").toLowerCase();
  return (
    /^[a-z0-9_-]+$/.test(domain) ||
    /\.(?:local|lan|localhost|home\.arpa)$/.test(domain)
  );
}

export function checkSecurity(
  n: ProxyNodeIR,
  target: TargetSpec,
  fail: (path: string, code?: string) => void,
) {
  const s = n.security,
    core = effectiveCore(target);
  const reject = (path: string) =>
    fail("security." + path, "SECURITY_SEMANTIC_LOSS");
  if (s.kind === "reality" && s.alpn !== undefined) reject("alpn");
  if (
    s.insecure &&
    ["removed", "deprecated"].includes(
      resolveFeature(core, "tls.allowInsecure"),
    )
  )
    reject("insecure");
  if (
    s.certificateSha256 !== undefined &&
    (!supportsFeature(core, "tls.certificateSha256") ||
      !s.certificateSha256.length ||
      !s.certificateSha256.every((hash) => /^[\da-f]{64}$/.test(hash)))
  )
    reject("certificateSha256");
  if (
    s.verifyNames !== undefined &&
    (!supportsFeature(core, "tls.verifyNames") ||
      !s.verifyNames.length ||
      s.verifyNames.some((name) => !/^[\w.*-]+$/.test(name)))
  )
    reject("verifyNames");
  if (
    n.protocol === "vless" &&
    s.kind === "none" &&
    (!n.encryption || n.encryption === "none") &&
    supportsFeature(core, "vless.publicTransportSecurity") &&
    !privateHost(n.server)
  )
    reject("kind");
}
