import type { Base } from "../../model/provenance.js";
import { str } from "../../codecs/values.js";
import type { Obj } from "../../model/value.js";
import type { Protocol } from "../../model/protocols.js";
import type { ProxyNodeIR, Transport } from "../../model/node.js";
import { decodeSecurity } from "./security.js";
import { headers, Reader } from "../shared/reader.js";
export function readXray(raw: Obj, base: Base): ProxyNodeIR {
  const r = new Reader(raw, base, "xray"),
    p = r.text("protocol"),
    v = p === "vmess" || p === "vless";
  base.name = r.text("tag") ?? base.id;
  const a = r.child("settings");
  const flat = p === "vless" && a.data.address !== undefined;
  if (flat && a.data.vnext !== undefined) throw Error("FIELD_CONFLICT");
  const b = flat ? a : a.child(v ? "vnext" : "servers", true);
  const user = v && !flat ? b.child("users", true) : b;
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
  const stream = r.child("streamSettings");
  const security = decodeSecurity(stream);
  const net = stream.text("network") ?? "tcp";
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
  for (const reader of new Set([sock, w, stream, user, b, a, r]))
    reader.finish();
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
function grpcMode(multi?: boolean) {
  return multi === undefined ? undefined : multi ? "multi" : "gun";
}
