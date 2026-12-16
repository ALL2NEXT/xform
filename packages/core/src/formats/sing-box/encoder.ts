import type { ProxyNodeIR } from "../../model/node.js";
import type { Obj } from "../../model/value.js";

const duration = (v: number | undefined) =>
  v === undefined ? undefined : v + "s";

export function encodeProxy(n: ProxyNodeIR): Obj {
  const p = n.protocol,
    s = n.security,
    t = n.transport;
  const out: Obj = {
    type: p === "ss" ? "shadowsocks" : p,
    tag: n.name,
    server: n.server,
    server_port: n.port || undefined,
  };
  if ("password" in n) out.password = n.password;
  if ("uuid" in n) out.uuid = n.uuid;
  if ("username" in n) out.username = n.username;
  if (p === "socks") out.version = n.version;
  if (p === "naive") out.quic = n.quic;
  if (p === "hysteria")
    Object.assign(out, {
      up_mbps: n.upMbps,
      down_mbps: n.downMbps,
      auth: n.auth,
      auth_str: n.authString,
      obfs: n.obfs,
    });
  if (p === "ss")
    Object.assign(out, {
      method: n.method,
      plugin: n.plugin,
      plugin_opts: n.pluginOptions,
    });
  if (p === "vless") out.flow = n.flow;
  if (p === "vmess")
    Object.assign(out, { alter_id: n.alterId, security: n.cipher });
  if (p === "tuic") out.congestion_control = n.congestion;
  if (p === "anytls")
    Object.assign(out, {
      idle_session_check_interval: duration(n.checkSeconds),
      idle_session_timeout: duration(n.timeoutSeconds),
      min_idle_session: n.minIdle,
    });
  if (p === "hysteria2")
    Object.assign(out, {
      server_ports: n.ports,
      hop_interval: duration(n.hopSeconds),
      up_mbps: n.upMbps,
      down_mbps: n.downMbps,
      obfs:
        n.obfs === undefined
          ? undefined
          : { type: n.obfs, password: n.obfsPassword },
    });
  if (s.kind !== "none")
    out.tls = {
      enabled: true,
      server_name: s.sni,
      ech: s.ech,
      certificate: s.certificates,
      insecure: s.insecure,
      alpn: s.alpn,
      utls:
        s.fingerprint !== undefined
          ? { enabled: true, fingerprint: s.fingerprint }
          : undefined,
      reality:
        s.kind === "reality"
          ? { enabled: true, public_key: s.publicKey, short_id: s.shortId }
          : undefined,
    };
  if (t.kind !== "tcp")
    out.transport = {
      type: t.kind,
      path: t.path,
      headers: t.headers,
      service_name: t.serviceName,
      max_early_data: t.earlyData,
      early_data_header_name: t.earlyHeader,
    };
  return out;
}
