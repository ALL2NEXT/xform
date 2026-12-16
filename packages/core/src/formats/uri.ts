import { decodeBase64, encodeBase64, split } from "../codecs.js";
import {
  type Base,
  int,
  type Obj,
  obj,
  type Protocol,
  type ProxyNodeIR,
  type Security,
  str,
  type Transport,
} from "../ir.js";
import { embedded } from "../json.js";
import { anyTime, xhttp } from "./dialects.js";
import { Reader } from "./reader.js";
import { readSSR, writeSSR } from "./ssr.js";

const enc = encodeURIComponent,
  dec = decodeURIComponent;
function kind(value = "tcp"): Transport["kind"] {
  if (value === "raw") return "tcp";
  if (value === "splithttp") return "xhttp";
  if (
    ![
      "tcp",
      "ws",
      "grpc",
      "httpupgrade",
      "xhttp",
      "http",
      "kcp",
      "quic",
    ].includes(value)
  )
    throw Error("TRANSPORT_UNSUPPORTED");
  return value as Transport["kind"];
}
function vmess(body: string, base: Base): ProxyNodeIR {
  const r = new Reader(embedded(decodeBase64(body)), base, "uri");
  base.name = r.text("ps") ?? base.id;
  if (r.num("v") !== 2) throw Error("INVALID_FIELD");
  const net = kind(r.text("net")),
    host = r.text("host"),
    path = r.text("path"),
    tls = r.text("tls");
  if (tls && tls !== "none" && tls !== "tls")
    throw Error("SECURITY_SEMANTIC_LOSS");
  if ((r.text("type") || "none") !== "none")
    throw Error("TRANSPORT_UNSUPPORTED");
  const n: ProxyNodeIR = {
    ...base,
    kind: "proxy",
    protocol: "vmess",
    uuid: str(r.text("id")),
    alterId: r.num("aid") ?? 0,
    cipher: r.text("scy") ?? "auto",
    server: str(r.text("add")),
    port: r.num("port") ?? 0,
    transport: {
      kind: net,
      headers: host ? { Host: host } : undefined,
      path: net === "grpc" ? undefined : path || undefined,
      serviceName: net === "grpc" ? path : undefined,
    } as Transport,
    security: {
      kind: tls === "tls" ? "tls" : "none",
      sni: r.text("sni") || undefined,
      alpn: r.text("alpn")?.split(",").filter(Boolean),
      fingerprint: r.text("fp") || undefined,
      insecure: r.flag("allowInsecure"),
    } as Security,
  };
  r.finish();
  return n;
}

export function readUri(raw: string, base: Base): ProxyNodeIR {
  const [head, label] = split(raw, "#"),
    [url, query] = split(head, "?"),
    [scheme, body] = split(url, "://");
  let p = scheme.toLowerCase(),
    address = str(body);
  if (
    (p === "ssr" || p === "vmess") &&
    (query !== undefined || label !== undefined)
  )
    throw Error("FIELD_UNREPRESENTABLE");
  if (p === "ssr") return readSSR(address, base);
  if (p === "vmess") return vmess(address, base);
  if (p === "hy2") p = "hysteria2";
  const params: Obj = Object.create(null);
  for (const pair of query?.split("&") ?? []) {
    if (!pair) continue;
    const [key, v] = split(pair, "="),
      k = dec(key),
      value = dec(v ?? "");
    if (["__proto__", "constructor", "prototype"].includes(k))
      throw Error("INVALID_FIELD");
    if (k in params && params[k] !== value) throw Error("FIELD_CONFLICT");
    params[k] = value;
  }
  const r = new Reader(params, base, "uri");
  const legacy = p === "ss" && !address.includes("@");
  if (legacy) address = decodeBase64(address);
  if (p === "anytls" && /^([^@]+@)?(\[[^\]]+\]|[^:/@]+):?\/?$/.test(address))
    address = address.replace(/:?\/?$/, ":443");
  const at = address.lastIndexOf("@"),
    auth = address.slice(0, Math.max(0, at)),
    match = /^(?:\[([^\]]+)\]|([^:/]+)):(\d+)\/?$/.exec(address.slice(at + 1));
  if (!match) throw Error("INVALID_FIELD");
  const server = match[1] ?? match[2],
    port = int(match[3]);
  base.name = label === undefined ? server : dec(label);
  let proto: Protocol;
  switch (p) {
    case "ss": {
      const credentials = auth.includes(":") ? auth : decodeBase64(auth),
        [method, password] = split(credentials, ":"),
        plugin = r.text("plugin"),
        [name, opts] = split(plugin ?? "", ";");
      proto = {
        protocol: p,
        method: dec(method),
        password:
          !legacy && auth.includes(":") ? dec(str(password)) : str(password),
        plugin: plugin === undefined ? undefined : name,
        pluginOptions: opts,
      };
      break;
    }
    case "vless":
      proto = {
        protocol: p,
        uuid: dec(auth),
        flow: r.text("flow"),
        encryption: r.text("encryption"),
      };
      break;
    case "anytls":
      proto = {
        protocol: p,
        password: dec(auth),
        checkSeconds: anyTime(r, "idle_session_check_interval"),
        timeoutSeconds: anyTime(r, "idle_session_timeout"),
        minIdle: anyTime(r, "min_idle_session", true),
      };
      break;
    case "trojan":
      proto = { protocol: p, password: dec(auth) };
      break;
    case "hysteria2":
      proto = {
        protocol: p,
        password: dec(auth),
        obfs: r.text("obfs"),
        obfsPassword: r.text("obfs-password"),
        ports: r
          .text("mport")
          ?.split(",")
          .map((v) => v.replace("-", ":")),
      };
      break;
    case "tuic": {
      const [uuid, password] = split(auth, ":");
      proto = {
        protocol: p,
        uuid: dec(uuid),
        password: dec(str(password)),
        congestion: r.text("congestion_control"),
      };
      break;
    }
    case "http":
    case "https":
    case "socks5": {
      const [user, password] = split(auth, ":");
      proto = {
        protocol: p === "socks5" ? "socks" : "http",
        version: p === "socks5" ? "5" : undefined,
        username: at < 0 ? undefined : dec(user),
        password: password === undefined ? undefined : dec(password),
      };
      break;
    }
    default:
      throw Error("PROTOCOL_UNSUPPORTED");
  }
  const sec =
    r.text("security") ??
    (["https", "trojan", "anytls", "hysteria2", "tuic"].includes(p)
      ? "tls"
      : "none");
  if (
    (p === "https" && sec !== "tls") ||
    !["tls", "reality", "none"].includes(sec)
  )
    throw Error("SECURITY_SEMANTIC_LOSS");
  const security = {
    kind: sec as Security["kind"],
    sni: r.text("sni"),
    fingerprint: r.text("fp"),
    alpn: r.text("alpn")?.split(","),
    insecure: r.flag(
      "insecure",
      "allowInsecure",
      "allow_insecure",
      "skip-cert-verify",
    ),
    publicKey: r.text("pbk"),
    shortId: r.text("sid"),
    spiderX: r.text("spx"),
  } as Security;
  const net = kind(r.text("type")),
    opts = net === "xhttp" ? xhttp(r) : undefined,
    host = r.text("host"),
    extra = r.text("extra");
  const transport =
    opts ??
    ({
      kind: net,
      authority: r.text("authority"),
      path: r.text("path"),
      serviceName: r.text("serviceName"),
      mode: r.text("mode"),
      extra: extra === undefined ? undefined : obj(embedded(extra)),
      headers: net === "ws" && host !== undefined ? { Host: host } : undefined,
      host: net === "ws" ? undefined : host,
    } as Transport);
  r.finish();
  for (const [path, value] of [
    ["scheme", scheme],
    ["server", server],
    ["port", port],
    ["userinfo", auth],
    ["name", label],
  ] as const)
    base.origins.push({
      sourceId: base.sourceId,
      format: "uri",
      path,
      raw: value,
      field: path,
      rule: "percent-decode",
    });
  return {
    ...base,
    ...proto,
    kind: "proxy",
    server,
    port,
    security,
    transport,
  };
}
export function writeUri(
  n: ProxyNodeIR,
  target?: import("../ir.js").TargetSpec,
) {
  const t = n.transport,
    s = n.security,
    p = n.protocol,
    host = t.host ?? t.headers?.Host ?? t.headers?.host,
    alpn = s.alpn?.join(",");
  if (p === "ssr") return writeSSR(n);
  if (p === "vmess")
    return (
      "vmess://" +
      encodeBase64(
        JSON.stringify({
          v: "2",
          ps: n.name,
          add: n.server,
          port: String(n.port),
          id: n.uuid,
          aid: String(n.alterId),
          scy: n.cipher,
          net: t.kind,
          type: "none",
          host,
          path: t.serviceName ?? t.path,
          tls: s.kind === "tls" ? "tls" : "",
          sni: s.sni,
          alpn,
          fp: s.fingerprint,
          allowInsecure: s.insecure,
        }),
      )
    );
  let scheme: string = p,
    auth = "",
    q: Obj = {};
  if (p === "ss") {
    auth = n.method.startsWith("2022-")
      ? enc(n.method) + ":" + enc(n.password)
      : encodeBase64(n.method + ":" + n.password, true);
    if (n.plugin !== undefined)
      q.plugin =
        n.plugin + (n.pluginOptions === undefined ? "" : ";" + n.pluginOptions);
  } else if (p === "socks" || p === "http") {
    scheme = p === "socks" ? "socks5" : s.kind === "tls" ? "https" : "http";
    if (n.username !== undefined)
      auth =
        enc(n.username) +
        (n.password === undefined ? "" : ":" + enc(n.password));
  } else if ("password" in n || p === "vless") {
    auth =
      p === "vless"
        ? enc(n.uuid)
        : p === "tuic"
          ? enc(n.uuid) + ":" + enc(n.password)
          : enc(str(n.password));
    q = { sni: s.sni, alpn };
    if (p === "vless" || p === "trojan")
      Object.assign(q, {
        security: s.kind,
        type: t.kind,
        host,
        path: t.path,
        serviceName: t.serviceName,
        authority: t.authority,
        mode: t.mode,
        extra: JSON.stringify(t.extra),
        fp: s.fingerprint,
        pbk: s.publicKey,
        sid: s.shortId,
        spx: s.spiderX,
      });
    if (p === "vless") {
      q.encryption = n.encryption ?? "none";
      q.flow = n.flow;
    }
    if (p === "hysteria2") {
      q.obfs = n.obfs;
      q["obfs-password"] = n.obfsPassword;
      q.mport = n.ports?.map((v) => v.replace(":", "-")).join(",");
    }
    if (p === "tuic") q.congestion_control = n.congestion;
    if (s.insecure !== undefined)
      q[
        (p === "trojan" || p === "vless") &&
        target?.client?.name.toLowerCase() !== "v2rayng"
          ? "allowInsecure"
          : "insecure"
      ] = Number(s.insecure);
  }
  const query = Object.entries(q)
    .filter(([, v]) => v !== undefined)
    .map(([k, v]) => k + "=" + enc(String(v)))
    .join("&");
  return (
    scheme +
    "://" +
    (auth ? auth + "@" : "") +
    (n.server.includes(":") ? "[" + n.server + "]" : n.server) +
    ":" +
    n.port +
    (query ? (p === "ss" ? "/?" : "?") + query : "") +
    "#" +
    enc(n.name)
  );
}
