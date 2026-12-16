import { str } from "../../codecs/values.js";
import type { ProxyNodeIR } from "../../model/node.js";
import type { TargetSpec } from "../../model/target.js";
import type { Obj } from "../../model/value.js";
import { writeAuthority } from "./authority.js";
import { writeConnect } from "./protocols/connect.js";
import { writeHysteria2 } from "./protocols/hysteria2.js";
import { writeShadowsocks } from "./protocols/shadowsocks.js";
import { writeSSR } from "./protocols/shadowsocksr.js";
import { writeTuic } from "./protocols/tuic.js";
import { writeVless } from "./protocols/vless.js";
import { writeVmess } from "./protocols/vmess.js";
import { insecureKey } from "./dialects.js";
import { writeQuery } from "./query.js";

function wrap(
  n: ProxyNodeIR,
  scheme: string,
  credentials: string,
  params: Obj = {},
) {
  const query = writeQuery(params);
  return (
    scheme +
    "://" +
    writeAuthority(n.server, n.port, credentials) +
    (query ? (scheme === "ss" ? "/?" : "?") + query : "") +
    "#" +
    encodeURIComponent(n.name)
  );
}

export function writeUri(n: ProxyNodeIR, target?: TargetSpec) {
  const p = n.protocol,
    t = n.transport,
    s = n.security;
  if (p === "ssr") return writeSSR(n);
  if (p === "vmess") return writeVmess(n);
  if (p === "ss") {
    const { credentials, query } = writeShadowsocks(n);
    return wrap(n, p, credentials, query);
  }
  if (p === "http" || p === "socks") {
    const { scheme, credentials } = writeConnect(n);
    return wrap(n, scheme, credentials);
  }
  if (p === "hysteria" || p === "naive") throw Error("FIELD_UNREPRESENTABLE");
  const auth =
    p === "vless"
      ? writeVless(n)
      : p === "tuic"
        ? writeTuic(n)
        : p === "hysteria2"
          ? writeHysteria2(n)
          : { credentials: encodeURIComponent(str(n.password)), query: {} };
  const query: Obj = { sni: s.sni, alpn: s.alpn?.join(",") };
  if (p === "vless" || p === "trojan")
    Object.assign(query, {
      security: s.kind,
      type: t.kind,
      host: t.host ?? t.headers?.Host ?? t.headers?.host,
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
  Object.assign(query, auth.query);
  if (s.insecure !== undefined)
    query[insecureKey(p, target)] = Number(s.insecure);
  return wrap(n, p, auth.credentials, query);
}
