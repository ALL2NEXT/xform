import { decodeBase64, encodeBase64 } from "../../../codecs/base64.js";
import { embedded } from "../../../codecs/json.js";
import { str } from "../../../codecs/values.js";
import type { ProxyNodeIR, Security, Transport } from "../../../model/node.js";
import type { Base } from "../../../model/provenance.js";
import { Reader } from "../../shared/reader.js";
import { transportKind } from "../transport.js";
export function readVmess(body: string, base: Base): ProxyNodeIR {
  const r = new Reader(embedded(decodeBase64(body)), base, "uri");
  base.name = r.text("ps") ?? base.id;
  if (r.num("v") !== 2) throw Error("INVALID_FIELD");
  const net = transportKind(r.text("net")),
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

export function writeVmess(n: Extract<ProxyNodeIR, { protocol: "vmess" }>) {
  const t = n.transport,
    s = n.security,
    host = t.host ?? t.headers?.Host ?? t.headers?.host,
    alpn = s.alpn?.join(",");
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
}
