import {
  type Base,
  list,
  type Obj,
  type Protocol,
  type ProxyNodeIR,
  type Security,
  str,
  type Transport,
} from "../ir.js";
import { headers, Reader, seconds } from "./reader.js";

function protocol(p: string, r: Reader, m: boolean): Protocol {
  const password = () => str(r.text("password")),
    uuid = () => str(r.text("uuid"));
  switch (p) {
    case "ssr":
      if (!m) throw Error("PROTOCOL_UNSUPPORTED");
      return {
        protocol: p,
        variant: str(r.text("protocol")),
        variantParam: r.text("protocol-param"),
        method: str(r.text("cipher")),
        obfs: str(r.text("obfs")),
        obfsParam: r.text("obfs-param"),
        password: password(),
      };
    case "hysteria":
      return {
        protocol: p,
        upMbps: r.num(m ? "up" : "up_mbps") ?? 0,
        downMbps: r.num(m ? "down" : "down_mbps") ?? 0,
        auth: r.text("auth"),
        authString: r.text(m ? "auth-str" : "auth_str"),
        obfs: r.text("obfs"),
      };
    case "shadowsocks":
    case "ss": {
      let plugin = r.text("plugin"),
        pluginOptions = m ? undefined : r.text("plugin_opts");
      if (m && plugin === "obfs") {
        const opts = r.child("plugin-opts"),
          mode = opts.text("mode"),
          host = opts.text("host");
        if (
          (mode !== "http" && mode !== "tls") ||
          (host !== undefined && /[;\\]/.test(host))
        )
          throw Error("FIELD_UNREPRESENTABLE");
        plugin = "obfs-local";
        pluginOptions =
          "obfs=" + mode + (host === undefined ? "" : ";obfs-host=" + host);
        opts.finish();
      }
      return {
        protocol: "ss",
        method: str(r.text(m ? "cipher" : "method", "method")),
        password: password(),
        plugin,
        pluginOptions,
      };
    }
    case "vless":
      return {
        protocol: p,
        uuid: uuid(),
        flow: r.text("flow"),
        encryption: m ? r.text("encryption") : undefined,
      };
    case "vmess":
      return {
        protocol: p,
        uuid: uuid(),
        alterId: r.num(m ? "alterId" : "alter_id") ?? 0,
        cipher: r.text(m ? "cipher" : "security") ?? "auto",
      };
    case "trojan":
      return { protocol: p, password: password() };
    case "anytls":
      return {
        protocol: p,
        password: password(),
        checkSeconds: seconds(
          r,
          m ? "idle-session-check-interval" : "idle_session_check_interval",
        ),
        timeoutSeconds: seconds(
          r,
          m ? "idle-session-timeout" : "idle_session_timeout",
        ),
        minIdle: r.num(m ? "min-idle-session" : "min_idle_session"),
      };
    case "hysteria2": {
      const o = m ? r : r.child("obfs"),
        ports = r.take(m ? "ports" : "server_ports");
      const result: Protocol = {
        protocol: p,
        password: password(),
        ports:
          ports === undefined
            ? undefined
            : m
              ? str(ports)
                  .split(",")
                  .map((v) => v.replace("-", ":"))
              : typeof ports === "string"
                ? [ports]
                : list(ports).map(str),
        hopSeconds: seconds(r, m ? "hop-interval" : "hop_interval"),
        upMbps: r.num(m ? "up" : "up_mbps"),
        downMbps: r.num(m ? "down" : "down_mbps"),
        obfs: o.text(m ? "obfs" : "type"),
        obfsPassword: o.text(m ? "obfs-password" : "password"),
      };
      if (!m) o.finish();
      return result;
    }
    case "tuic":
      return {
        protocol: p,
        uuid: uuid(),
        password: password(),
        congestion: r.text(m ? "congestion-controller" : "congestion_control"),
      };
    case "socks5":
    case "http":
    case "socks":
      return {
        protocol: p === "http" ? p : "socks",
        username: r.text("username"),
        password: r.text("password"),
        version:
          p === "socks" ? r.text("version") : p === "socks5" ? "5" : undefined,
      };
    default:
      throw Error("PROTOCOL_UNSUPPORTED");
  }
}
export function readNative(raw: Obj, base: Base, m: boolean): ProxyNodeIR {
  const r = new Reader(raw, base, m ? "mihomo" : "sing-box"),
    p = str(r.text("type", "protocol"));
  base.name = r.text(m ? "name" : "tag", "name") ?? base.id;
  const proto = protocol(p, r, m),
    t = m ? r : r.child("tls"),
    real = t.child(m ? "reality-opts" : "reality"),
    u = m ? t : t.child("utls");
  const enabled = t.flag(m ? "tls" : "enabled"),
    reality = m ? Object.keys(real.data).length > 0 : real.flag("enabled");
  const alpn = t.take("alpn");
  const security: Security = {
    kind: reality
      ? "reality"
      : (enabled ??
          (m &&
            ["anytls", "trojan", "tuic", "hysteria", "hysteria2"].includes(p)))
        ? "tls"
        : "none",
    sni: t.text(
      m
        ? ["vmess", "vless"].includes(p)
          ? "servername"
          : "sni"
        : "server_name",
      "security.sni",
    ),
    insecure: t.flag(m ? "skip-cert-verify" : "insecure"),
    alpn:
      alpn === undefined
        ? undefined
        : typeof alpn === "string"
          ? [alpn]
          : list(alpn).map(str),
    fingerprint: u.text(m ? "client-fingerprint" : "fingerprint"),
    publicKey: real.text(m ? "public-key" : "public_key"),
    shortId: real.text(m ? "short-id" : "short_id"),
    pin: m ? t.text("fingerprint") : undefined,
  };
  if (m && reality && enabled === false) throw Error("FIELD_CONFLICT");
  if (!m) {
    const cert = t.take("certificate");
    if (cert !== undefined)
      security.certificates =
        typeof cert === "string" ? [cert] : list(cert).map(str);
    if (t.data.ech !== undefined) {
      const e = t.child("ech"),
        config = e.take("config");
      security.ech = {
        enabled: e.flag("enabled"),
        config:
          config === undefined
            ? undefined
            : typeof config === "string"
              ? [config]
              : list(config).map(str),
      };
      e.finish();
    }
    const utls = u.flag("enabled");
    if (
      (utls === true) !== (security.fingerprint !== undefined) ||
      (reality && !enabled)
    )
      throw Error("FIELD_CONFLICT");
    u.finish();
    t.finish();
  }
  real.finish();
  const tr = m ? r : r.child("transport"),
    kind = tr.text(m ? "network" : "type") ?? "tcp",
    w = m && kind !== "tcp" ? r.child(kind + "-opts") : tr;
  if (!["tcp", "ws", "grpc", "httpupgrade", "http"].includes(kind))
    throw Error("TRANSPORT_UNSUPPORTED");
  const transport: Transport = { kind: kind as Transport["kind"] };
  if (kind === "grpc")
    transport.serviceName = w.text(m ? "grpc-service-name" : "service_name");
  else if (kind !== "tcp") {
    transport.path = w.text("path");
    transport.headers = headers(w.take("headers"));
    transport.earlyData = w.num(m ? "max-early-data" : "max_early_data");
    transport.earlyHeader = w.text(
      m ? "early-data-header-name" : "early_data_header_name",
    );
  }
  if (w !== r) w.finish();
  const dep = r.text(m ? "dialer-proxy" : "detour");
  if (dep !== undefined) base.dependencies = [dep];
  const server = str(r.text("server")),
    port = r.num(m ? "port" : "server_port", "port") ?? 0,
    udp = m ? r.flag("udp") : undefined;
  r.finish();
  return {
    ...base,
    ...proto,
    kind: "proxy",
    server,
    port,
    security,
    transport,
    udp,
  };
}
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
