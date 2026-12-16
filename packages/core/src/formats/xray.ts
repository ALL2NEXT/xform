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
import { headers, Reader } from "./reader.js";
export function readXray(raw: Obj, base: Base): ProxyNodeIR {
  const r = new Reader(raw, base, "xray"),
    p = r.text("protocol"),
    v = p === "vmess" || p === "vless";
  base.name = r.text("tag") ?? base.id;
  const a = r.child("settings"),
    b = a.child(v ? "vnext" : "servers", true),
    user = v ? b.child("users", true) : b;
  let proto: Protocol;
  if (v) {
    const uuid = str(user.text("id", "uuid"));
    proto =
      p === "vmess"
        ? {
            protocol: p,
            uuid,
            alterId: user.num("alterId") ?? 0,
            cipher: user.text("security") ?? "auto",
          }
        : {
            protocol: p,
            uuid,
            flow: user.text("flow"),
            encryption: user.text("encryption"),
          };
  } else if (p === "trojan" || p === "shadowsocks") {
    const password = str(b.text("password"));
    proto =
      p === "trojan"
        ? { protocol: p, password }
        : { protocol: "ss", password, method: str(b.text("method")) };
  } else if (p === "socks" || p === "http") {
    const auth = b.data.users ? b.child("users", true) : undefined;
    proto = {
      protocol: p,
      username: auth?.text("user"),
      version: p === "socks" ? "5" : undefined,
      password: auth?.text("pass"),
    };
    auth?.finish();
  } else throw Error("PROTOCOL_UNSUPPORTED");
  const server = str(b.text("address", "server")),
    port = b.num("port") ?? 0;
  const stream = r.child("streamSettings"),
    sec = stream.text("security") ?? "none",
    net = stream.text("network") ?? "tcp";
  if (!["none", "tls", "reality"].includes(sec))
    throw Error("SECURITY_SEMANTIC_LOSS");
  const s = stream.child(sec + "Settings"),
    alpn = s.take("alpn");
  const security = {
    kind: sec as Security["kind"],
    sni: s.text("serverName"),
    insecure: s.flag("allowInsecure"),
    fingerprint: s.text("fingerprint"),
    publicKey: s.text("publicKey"),
    shortId: s.text("shortId"),
    spiderX: s.text("spiderX"),
    alpn: alpn === undefined ? undefined : list(alpn).map(str),
  } as Security;
  if (
    !["tcp", "raw", "ws", "grpc", "xhttp", "splithttp", "httpupgrade"].includes(
      net,
    )
  )
    throw Error("TRANSPORT_UNSUPPORTED");
  const w = stream.child(net + "Settings");
  const transport = {
    kind:
      net === "raw"
        ? "tcp"
        : net === "splithttp"
          ? "xhttp"
          : (net as Transport["kind"]),
    path: w.text("path"),
    host: w.text("host"),
    headers: headers(w.take("headers")),
    serviceName: w.text("serviceName"),
    authority: w.text("authority"),
    mode: net === "grpc" ? grpcMode(w.flag("multiMode")) : w.text("mode"),
    extra: w.take("extra") as Obj | undefined,
  } as Transport;
  const sock = stream.child("sockopt"),
    dep = sock.text("dialerProxy");
  if (dep !== undefined) base.dependencies = [dep];
  for (const reader of [sock, w, s, stream, user, b, a, r]) reader.finish();
  return {
    ...base,
    ...proto,
    kind: "proxy",
    server,
    port,
    transport,
    security,
  };
}
export function writeXray(n: ProxyNodeIR): Obj {
  const b: Obj = { address: n.server, port: n.port },
    p = n.protocol,
    t = n.transport,
    s = n.security;
  if (p === "vmess" || p === "vless")
    b.users = [
      p === "vmess"
        ? { id: n.uuid, security: n.cipher, alterId: n.alterId }
        : { id: n.uuid, flow: n.flow, encryption: n.encryption ?? "none" },
    ];
  else if (p === "ss" || p === "trojan") {
    b.password = n.password;
    if (p === "ss") b.method = n.method;
  } else if ((p === "socks" || p === "http") && n.username !== undefined)
    b.users = [{ user: n.username, pass: n.password }];
  const stream: Obj = { network: t.kind, security: s.kind };
  if (s.kind !== "none")
    stream[s.kind + "Settings"] = {
      serverName: s.sni,
      allowInsecure: s.insecure,
      alpn: s.alpn,
      fingerprint: s.fingerprint,
      publicKey: s.publicKey,
      shortId: s.shortId,
      spiderX: s.spiderX,
    };
  if (t.kind !== "tcp")
    stream[t.kind + "Settings"] = {
      path: t.path,
      headers: t.headers,
      host: t.host,
      serviceName: t.serviceName,
      authority: t.authority,
      mode: t.kind === "grpc" ? undefined : t.mode,
      multiMode:
        t.kind === "grpc" && t.mode !== undefined
          ? t.mode === "multi"
          : undefined,
      extra: t.extra,
    };
  return {
    tag: n.name,
    protocol: p === "ss" ? "shadowsocks" : p,
    settings: { [p === "vmess" || p === "vless" ? "vnext" : "servers"]: [b] },
    streamSettings: stream,
  };
}

function grpcMode(multi?: boolean) {
  return multi === undefined ? undefined : multi ? "multi" : "gun";
}
