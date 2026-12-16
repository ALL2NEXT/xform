import { decodeBase64, split } from "../../codecs/base64.js";
import { embedded } from "../../codecs/json.js";
import { obj, str } from "../../codecs/values.js";
import type { ProxyNodeIR, Security, Transport } from "../../model/node.js";
import type { Protocol } from "../../model/protocols.js";
import type { Base } from "../../model/provenance.js";
import { Reader } from "../shared/reader.js";
import { readAuthority } from "./authority.js";
import { xhttp } from "./dialects.js";
import { anyTlsAuthority, readAnyTLS } from "./protocols/anytls.js";
import { readConnect } from "./protocols/connect.js";
import { readHysteria2 } from "./protocols/hysteria2.js";
import { readShadowsocks } from "./protocols/shadowsocks.js";
import { readSSR } from "./protocols/shadowsocksr.js";
import { readTuic } from "./protocols/tuic.js";
import { readVless } from "./protocols/vless.js";
import { readVmess } from "./protocols/vmess.js";
import { readQuery } from "./query.js";
import { transportKind } from "./transport.js";

function protocol(
  scheme: string,
  userinfo: string | undefined,
  query: Reader,
  legacy: boolean,
): Protocol {
  const auth = userinfo ?? "";
  switch (scheme) {
    case "ss":
      return readShadowsocks(auth, query, legacy);
    case "vless":
      return readVless(auth, query);
    case "trojan":
      return { protocol: scheme, password: decodeURIComponent(auth) };
    case "anytls":
      return readAnyTLS(auth, query);
    case "hy2":
    case "hysteria2":
      return readHysteria2(auth, query);
    case "tuic":
      return readTuic(auth, query);
    case "http":
    case "https":
    case "socks5":
      return readConnect(scheme, userinfo);
    default:
      throw Error("PROTOCOL_UNSUPPORTED");
  }
}

function readSecurity(r: Reader, scheme: string): Security {
  const kind =
    r.text("security") ??
    (["https", "trojan", "anytls", "hy2", "hysteria2", "tuic"].includes(scheme)
      ? "tls"
      : "none");
  if (
    (scheme === "https" && kind !== "tls") ||
    !["tls", "reality", "none"].includes(kind)
  )
    throw Error("SECURITY_SEMANTIC_LOSS");
  return {
    kind,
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
}

function readTransport(r: Reader): Transport {
  const kind = transportKind(r.text("type"));
  if (kind === "xhttp") return xhttp(r);
  const host = r.text("host"),
    extra = r.text("extra");
  return {
    kind,
    authority: r.text("authority"),
    path: r.text("path"),
    serviceName: r.text("serviceName"),
    mode: r.text("mode"),
    extra: extra === undefined ? undefined : obj(embedded(extra)),
    headers: kind === "ws" && host !== undefined ? { Host: host } : undefined,
    host: kind === "ws" ? undefined : host,
  } as Transport;
}

export function readUri(raw: string, base: Base): ProxyNodeIR {
  const [head, label] = split(raw, "#"),
    [url, query] = split(head, "?"),
    [scheme, body] = split(url, "://");
  const name = scheme.toLowerCase();
  let address = str(body);
  if (name === "ssr" || name === "vmess") {
    if (query !== undefined || label !== undefined)
      throw Error("FIELD_UNREPRESENTABLE");
    return (name === "ssr" ? readSSR : readVmess)(address, base);
  }
  const legacy = name === "ss" && !address.includes("@");
  if (legacy) address = decodeBase64(address);
  if (name === "anytls") address = anyTlsAuthority(address);
  const { server, port, userinfo } = readAuthority(address);
  base.name = label === undefined ? server : decodeURIComponent(label);
  const r = new Reader(readQuery(query), base, "uri");
  const fields = protocol(name, userinfo, r, legacy);
  const security = readSecurity(r, name),
    transport = readTransport(r);
  r.finish();
  for (const [path, value] of [
    ["scheme", scheme],
    ["server", server],
    ["port", port],
    ["userinfo", userinfo ?? ""],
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
    ...fields,
    kind: "proxy",
    server,
    port,
    security,
    transport,
  };
}
