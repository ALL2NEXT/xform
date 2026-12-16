import { list, str } from "../../codecs/values.js";
import type { ProxyNodeIR, Security, Transport } from "../../model/node.js";
import type { Protocol } from "../../model/protocols.js";
import type { Base } from "../../model/provenance.js";
import { headers, Reader } from "../shared/reader.js";

function protocol(p: string, r: Reader): Protocol {
  const password = () => str(r.text("password"));
  switch (p) {
    case "ssr":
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
        upMbps: r.num("up") ?? 0,
        downMbps: r.num("down") ?? 0,
        auth: r.text("auth"),
        authString: r.text("auth-str"),
        obfs: r.text("obfs"),
      };
    case "ss":
    case "shadowsocks": {
      let plugin = r.text("plugin");
      let pluginOptions: string | undefined;
      if (plugin === "obfs") {
        const opts = r.child("plugin-opts");
        const mode = opts.text("mode"),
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
        method: str(r.text("cipher", "method")),
        password: password(),
        plugin,
        pluginOptions,
      };
    }
    case "vless":
      return {
        protocol: p,
        uuid: str(r.text("uuid")),
        flow: r.text("flow"),
        encryption: r.text("encryption"),
      };
    case "vmess":
      return {
        protocol: p,
        uuid: str(r.text("uuid")),
        alterId: r.num("alterId") ?? 0,
        cipher: r.text("cipher") ?? "auto",
      };
    case "trojan":
      return { protocol: p, password: password() };
    case "anytls":
      return {
        protocol: p,
        password: password(),
        checkSeconds: r.num("idle-session-check-interval"),
        timeoutSeconds: r.num("idle-session-timeout"),
        minIdle: r.num("min-idle-session"),
      };
    case "hysteria2":
      return {
        protocol: p,
        password: password(),
        ports: r
          .text("ports")
          ?.split(",")
          .map((v) => v.replace("-", ":")),
        hopSeconds: r.num("hop-interval"),
        upMbps: r.num("up"),
        downMbps: r.num("down"),
        obfs: r.text("obfs"),
        obfsPassword: r.text("obfs-password"),
      };
    case "tuic":
      return {
        protocol: p,
        uuid: str(r.text("uuid")),
        password: password(),
        congestion: r.text("congestion-controller"),
      };
    case "http":
    case "socks":
    case "socks5":
      return {
        protocol: p === "http" ? p : "socks",
        username: r.text("username"),
        password: r.text("password"),
        version:
          p === "socks5" ? "5" : p === "socks" ? r.text("version") : undefined,
      };
    default:
      throw Error("PROTOCOL_UNSUPPORTED");
  }
}

function security(r: Reader, p: string): Security {
  const real = r.child("reality-opts");
  const enabled = r.flag("tls");
  const reality = Object.keys(real.data).length > 0;
  if (reality && enabled === false) throw Error("FIELD_CONFLICT");
  const alpn = r.take("alpn");
  const value = {
    kind: reality
      ? "reality"
      : (enabled ??
          ["anytls", "trojan", "tuic", "hysteria", "hysteria2"].includes(p))
        ? "tls"
        : "none",
    sni: r.text(
      ["vmess", "vless"].includes(p) ? "servername" : "sni",
      "security.sni",
    ),
    insecure: r.flag("skip-cert-verify"),
    alpn:
      alpn === undefined
        ? undefined
        : typeof alpn === "string"
          ? [alpn]
          : list(alpn).map(str),
    fingerprint: r.text("client-fingerprint"),
    publicKey: real.text("public-key"),
    shortId: real.text("short-id"),
    pin: r.text("fingerprint"),
  } as Security;
  real.finish();
  return value;
}

function transport(r: Reader): Transport {
  const kind = r.text("network") ?? "tcp";
  if (kind === "tcp") return { kind };
  if (!["ws", "grpc", "httpupgrade", "http", "xhttp"].includes(kind))
    throw Error("TRANSPORT_UNSUPPORTED");
  const opts = r.child(kind + "-opts");
  const value =
    kind === "grpc"
      ? { kind, serviceName: opts.text("grpc-service-name") }
      : {
          kind,
          path: opts.text("path"),
          host: kind === "xhttp" ? opts.text("host") : undefined,
          mode: kind === "xhttp" ? opts.text("mode") : undefined,
          headers: headers(opts.take("headers")),
          earlyData: opts.num("max-early-data"),
          earlyHeader: opts.text("early-data-header-name"),
        };
  opts.finish();
  return value as Transport;
}

export function decodeProxy(raw: unknown, base: Base): ProxyNodeIR {
  const r = new Reader(raw, base, "mihomo");
  const p = str(r.text("type", "protocol"));
  base.name = r.text("name") ?? base.id;
  const fields = protocol(p, r);
  const tls = security(r, p);
  const network = transport(r);
  const dependency = r.text("dialer-proxy");
  if (dependency !== undefined) base.dependencies = [dependency];
  const server = str(r.text("server")),
    port = r.num("port") ?? 0,
    udp = r.flag("udp");
  r.finish();
  return {
    ...base,
    ...fields,
    kind: "proxy",
    server,
    port,
    udp,
    security: tls,
    transport: network,
  };
}
