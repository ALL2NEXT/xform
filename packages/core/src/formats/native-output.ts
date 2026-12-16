import { type Obj, type ProxyNodeIR, str } from "../ir.js";

const duration = (v: number | undefined, m: boolean) =>
  v === undefined || m ? v : v + "s";
export function writeNative(n: ProxyNodeIR, m: boolean): Obj {
  const p = n.protocol,
    s = n.security,
    t = n.transport;
  const out: Obj = {
    type: m ? (p === "socks" ? "socks5" : p) : p === "ss" ? "shadowsocks" : p,
    [m ? "name" : "tag"]: n.name,
    server: n.server,
    [m ? "port" : "server_port"]: n.port || undefined,
  };
  if (m) out.udp = n.udp;
  if ("password" in n) out.password = n.password;
  if ("uuid" in n) out.uuid = n.uuid;
  if ("username" in n) out.username = n.username;
  if (p === "socks" && !m) out.version = n.version;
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
      [m ? "up" : "up_mbps"]: n.upMbps,
      [m ? "down" : "down_mbps"]: n.downMbps,
      auth: n.auth,
      [m ? "auth-str" : "auth_str"]: n.authString,
      obfs: n.obfs,
    });
  if (p === "ss") {
    out[m ? "cipher" : "method"] = n.method;
    if (m && n.plugin === "obfs-local") {
      const [mode, host] = str(n.pluginOptions).split(";");
      out.plugin = "obfs";
      out["plugin-opts"] = { mode: mode.slice(5), host: host?.slice(10) };
    } else {
      out.plugin = n.plugin;
      out.plugin_opts = n.pluginOptions;
    }
  }
  if (p === "vless") {
    out.flow = n.flow;
    if (m) out.encryption = n.encryption;
  }
  if (p === "vmess") {
    out[m ? "alterId" : "alter_id"] = n.alterId;
    out[m ? "cipher" : "security"] = n.cipher;
  }
  if (p === "tuic")
    out[m ? "congestion-controller" : "congestion_control"] = n.congestion;
  if (p === "anytls") {
    out[m ? "idle-session-check-interval" : "idle_session_check_interval"] =
      duration(n.checkSeconds, m);
    out[m ? "idle-session-timeout" : "idle_session_timeout"] = duration(
      n.timeoutSeconds,
      m,
    );
    out[m ? "min-idle-session" : "min_idle_session"] = n.minIdle;
  }
  if (p === "hysteria2") {
    out[m ? "ports" : "server_ports"] = m
      ? n.ports?.map((v) => v.replace(":", "-")).join(",")
      : n.ports;
    out[m ? "hop-interval" : "hop_interval"] = duration(n.hopSeconds, m);
    out[m ? "up" : "up_mbps"] = n.upMbps;
    out[m ? "down" : "down_mbps"] = n.downMbps;
    if (n.obfs !== undefined) {
      out.obfs = m ? n.obfs : { type: n.obfs, password: n.obfsPassword };
      if (m) out["obfs-password"] = n.obfsPassword;
    }
  }
  if (m) {
    if (["vmess", "vless", "http", "socks"].includes(p))
      out.tls = s.kind !== "none";
    out[["vmess", "vless"].includes(p) ? "servername" : "sni"] = s.sni;
    out["skip-cert-verify"] = s.insecure;
    out.alpn = s.alpn;
    out["client-fingerprint"] = s.fingerprint;
    out.fingerprint = s.pin;
    if (s.kind === "reality")
      out["reality-opts"] = {
        "public-key": s.publicKey,
        "short-id": s.shortId,
      };
  } else if (s.kind !== "none")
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
  if (t.kind !== "tcp") {
    const opts: Obj = {
      path: t.path,
      headers: t.headers,
      [m ? "grpc-service-name" : "service_name"]: t.serviceName,
      [m ? "max-early-data" : "max_early_data"]: t.earlyData,
      [m ? "early-data-header-name" : "early_data_header_name"]: t.earlyHeader,
    };
    if (m) {
      out.network = t.kind;
      out[t.kind + "-opts"] = opts;
    } else out.transport = { type: t.kind, ...opts };
  }
  return out;
}
