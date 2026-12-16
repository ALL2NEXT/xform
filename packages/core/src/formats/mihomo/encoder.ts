import { str } from "../../codecs/values.js";
import type { ProxyNodeIR } from "../../model/node.js";
import type { Obj } from "../../model/value.js";

export function encodeProxy(n: ProxyNodeIR): Obj {
  const p = n.protocol,
    s = n.security,
    t = n.transport;
  const out: Obj = {
    type: p === "socks" ? "socks5" : p,
    name: n.name,
    server: n.server,
    port: n.port || undefined,
    udp: n.udp,
  };
  if ("password" in n) out.password = n.password;
  if ("uuid" in n) out.uuid = n.uuid;
  if ("username" in n) out.username = n.username;
  if (p === "ssr")
    Object.assign(out, {
      protocol: n.variant,
      "protocol-param": n.variantParam,
      cipher: n.method,
      obfs: n.obfs,
      "obfs-param": n.obfsParam,
    });
  if (p === "hysteria")
    Object.assign(out, {
      up: n.upMbps,
      down: n.downMbps,
      auth: n.auth,
      "auth-str": n.authString,
      obfs: n.obfs,
    });
  if (p === "ss") {
    out.cipher = n.method;
    if (n.plugin === "obfs-local") {
      const [mode, host] = str(n.pluginOptions).split(";");
      out.plugin = "obfs";
      out["plugin-opts"] = { mode: mode.slice(5), host: host?.slice(10) };
    } else if (n.plugin !== undefined) throw Error("FIELD_UNREPRESENTABLE");
  }
  if (p === "vless")
    Object.assign(out, { flow: n.flow, encryption: n.encryption });
  if (p === "vmess")
    Object.assign(out, { alterId: n.alterId, cipher: n.cipher });
  if (p === "tuic") out["congestion-controller"] = n.congestion;
  if (p === "anytls")
    Object.assign(out, {
      "idle-session-check-interval": n.checkSeconds,
      "idle-session-timeout": n.timeoutSeconds,
      "min-idle-session": n.minIdle,
    });
  if (p === "hysteria2")
    Object.assign(out, {
      ports: n.ports?.map((v) => v.replace(":", "-")).join(","),
      "hop-interval": n.hopSeconds,
      up: n.upMbps,
      down: n.downMbps,
      obfs: n.obfs,
      "obfs-password": n.obfsPassword,
    });
  if (["vmess", "vless", "http", "socks"].includes(p))
    out.tls = s.kind !== "none";
  out[["vmess", "vless"].includes(p) ? "servername" : "sni"] = s.sni;
  out["skip-cert-verify"] = s.insecure;
  out.alpn = s.alpn;
  out["client-fingerprint"] = s.fingerprint;
  out.fingerprint = s.pin;
  if (s.kind === "reality")
    out["reality-opts"] = { "public-key": s.publicKey, "short-id": s.shortId };
  if (t.kind !== "tcp") {
    out.network = t.kind;
    out[t.kind + "-opts"] = {
      path: t.path,
      headers: t.headers,
      host: t.kind === "xhttp" ? t.host : undefined,
      mode: t.kind === "xhttp" ? t.mode : undefined,
      "grpc-service-name": t.serviceName,
      "max-early-data": t.earlyData,
      "early-data-header-name": t.earlyHeader,
    };
  }
  return out;
}
