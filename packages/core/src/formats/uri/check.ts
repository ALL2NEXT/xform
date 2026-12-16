import {
  type ProxyCheck,
  securityLoss,
  unsupportedFields,
} from "../shared/check.js";

export const checkProxy: ProxyCheck = (n, _target, fail) => {
  const p = n.protocol,
    t = n.transport,
    s = n.security;
  unsupportedFields(n, fail, [
    "security.spiderX",
    "transport.host",
    ...(p === "vmess" ? [] : ["transport.grpc"]),
  ]);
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
    securityLoss(fail, "alpn");
  if (
    (p === "http" || p === "socks") &&
    ((p === "socks" && s.kind !== "none") ||
      s.sni !== undefined ||
      s.insecure !== undefined ||
      s.alpn !== undefined ||
      s.fingerprint !== undefined)
  )
    securityLoss(fail, "tls");
  if (!["vmess", "vless", "trojan"].includes(p) && s.fingerprint !== undefined)
    securityLoss(fail, "fingerprint");
  if (p === "vmess" && !["tcp", "ws", "grpc"].includes(t.kind))
    fail("transport");
  if (p === "socks" && n.version !== undefined && n.version !== "5")
    fail("version");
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
};
