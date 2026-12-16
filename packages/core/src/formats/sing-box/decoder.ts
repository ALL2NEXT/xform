import { int, list, str } from "../../codecs/values.js";
import type { ProxyNodeIR, Security, Transport } from "../../model/node.js";
import type { Protocol } from "../../model/protocols.js";
import type { Base } from "../../model/provenance.js";
import { headers, Reader } from "../shared/reader.js";

function seconds(r: Reader, key: string) {
  const raw = r.text(key);
  if (raw === undefined) return;
  const match = /^(\d+)(s|m|h)$/.exec(raw);
  if (!match) throw Error("INVALID_FIELD");
  return int(int(match[1]) * ({ s: 1, m: 60, h: 3600 }[match[2]] ?? 1));
}

function protocol(p: string, r: Reader): Protocol {
  const password = () => str(r.text("password"));
  switch (p) {
    case "hysteria":
      return {
        protocol: p,
        upMbps: r.num("up_mbps") ?? 0,
        downMbps: r.num("down_mbps") ?? 0,
        auth: r.text("auth"),
        authString: r.text("auth_str"),
        obfs: r.text("obfs"),
      };
    case "ss":
    case "shadowsocks":
      return {
        protocol: "ss",
        method: str(r.text("method")),
        password: password(),
        plugin: r.text("plugin"),
        pluginOptions: r.text("plugin_opts"),
      };
    case "vless":
      return { protocol: p, uuid: str(r.text("uuid")), flow: r.text("flow") };
    case "vmess":
      return {
        protocol: p,
        uuid: str(r.text("uuid")),
        alterId: r.num("alter_id") ?? 0,
        cipher: r.text("security") ?? "auto",
      };
    case "naive":
      return {
        protocol: p,
        username: r.text("username"),
        password: r.text("password"),
        quic: r.flag("quic"),
      };
    case "trojan":
      return { protocol: p, password: password() };
    case "anytls":
      return {
        protocol: p,
        password: password(),
        checkSeconds: seconds(r, "idle_session_check_interval"),
        timeoutSeconds: seconds(r, "idle_session_timeout"),
        minIdle: r.num("min_idle_session"),
      };
    case "hysteria2": {
      const obfs = r.child("obfs"),
        ports = r.take("server_ports");
      const value: Protocol = {
        protocol: p,
        password: password(),
        ports:
          ports === undefined
            ? undefined
            : typeof ports === "string"
              ? [ports]
              : list(ports).map(str),
        hopSeconds: seconds(r, "hop_interval"),
        upMbps: r.num("up_mbps"),
        downMbps: r.num("down_mbps"),
        obfs: obfs.text("type"),
        obfsPassword: obfs.text("password"),
      };
      obfs.finish();
      return value;
    }
    case "tuic":
      return {
        protocol: p,
        uuid: str(r.text("uuid")),
        password: password(),
        congestion: r.text("congestion_control"),
      };
    case "http":
    case "socks":
    case "socks5":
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

function stringList(value: unknown) {
  return value === undefined
    ? undefined
    : typeof value === "string"
      ? [value]
      : list(value).map(str);
}

function security(r: Reader): Security {
  const tls = r.child("tls"),
    real = tls.child("reality"),
    utls = tls.child("utls");
  const enabled = tls.flag("enabled"),
    reality = real.flag("enabled");
  const value = {
    kind: reality ? "reality" : enabled ? "tls" : "none",
    sni: tls.text("server_name", "security.sni"),
    insecure: tls.flag("insecure"),
    alpn: stringList(tls.take("alpn")),
    fingerprint: utls.text("fingerprint"),
    publicKey: real.text("public_key"),
    shortId: real.text("short_id"),
    certificates: stringList(tls.take("certificate")),
  } as Security;
  if (tls.data.ech !== undefined) {
    const ech = tls.child("ech");
    value.ech = {
      enabled: ech.flag("enabled"),
      config: stringList(ech.take("config")),
    };
    ech.finish();
  }
  if (
    (utls.flag("enabled") === true) !== (value.fingerprint !== undefined) ||
    (reality && !enabled)
  )
    throw Error("FIELD_CONFLICT");
  for (const reader of [utls, real, tls]) reader.finish();
  return value;
}

function transport(r: Reader): Transport {
  const opts = r.child("transport"),
    kind = opts.text("type") ?? "tcp";
  if (!["tcp", "ws", "grpc", "httpupgrade", "http"].includes(kind))
    throw Error("TRANSPORT_UNSUPPORTED");
  const value =
    kind === "tcp"
      ? { kind }
      : kind === "grpc"
        ? {
            kind,
            serviceName: opts.text("service_name"),
          }
        : {
            kind,
            path: opts.text("path"),
            headers: headers(opts.take("headers")),
            earlyData: opts.num("max_early_data"),
            earlyHeader: opts.text("early_data_header_name"),
          };
  opts.finish();
  return value as Transport;
}

export function decodeProxy(raw: unknown, base: Base): ProxyNodeIR {
  const r = new Reader(raw, base, "sing-box");
  const p = str(r.text("type", "protocol"));
  base.name = r.text("tag", "name") ?? base.id;
  const fields = protocol(p, r);
  const tls = security(r);
  const network = transport(r);
  const dep = r.text("detour");
  if (dep !== undefined) base.dependencies = [dep];
  const server = str(r.text("server")),
    port = r.num("server_port", "port") ?? 0;
  r.finish();
  return {
    ...base,
    ...fields,
    kind: "proxy",
    server,
    port,
    security: tls,
    transport: network,
  };
}
