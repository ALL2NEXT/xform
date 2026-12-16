import {
  type ProxyCheck,
  securityLoss,
  unsupportedFields,
} from "../shared/check.js";

export const checkProxy: ProxyCheck = (n, target, fail) => {
  const p = n.protocol,
    s = n.security,
    f = target.format;
  unsupportedFields(n, fail, f === "surge" ? ["udp"] : ["udp", "fastOpen"]);
  if (p === "ss" && n.plugin !== undefined) fail("plugin");
  if (
    s.fingerprint !== undefined ||
    s.alpn !== undefined ||
    (p !== "trojan" &&
      f !== "quantumult-x" &&
      (s.insecure !== undefined || s.sni !== undefined)) ||
    (p !== "trojan" && f === "loon" && s.kind === "tls")
  )
    securityLoss(fail, "tls");
};
