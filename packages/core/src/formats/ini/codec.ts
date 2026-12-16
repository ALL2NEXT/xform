import { split } from "../../codecs/base64.js";
import type { Base } from "../../model/provenance.js";
import { int, str } from "../../codecs/values.js";
import type { Obj } from "../../model/value.js";
import type { Protocol } from "../../model/protocols.js";
import type { ProxyNodeIR, Security } from "../../model/node.js";
import { Reader } from "../shared/reader.js";
export type Ini = "surge" | "loon" | "quantumult-x";
export function section(text: string, format: Ini): Obj {
  const rows: string[] = [],
    policy: string[] = [];
  let active = false;
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (!line || /^[;#]/.test(line)) continue;
    if (/^\[.+\]$/.test(line)) {
      active =
        line.toLowerCase() ===
        (format === "quantumult-x" ? "[server_local]" : "[proxy]");
      if (!active) policy.push(raw);
    } else (active ? rows : policy).push(line);
  }
  if (!rows.length) throw Error("FORMAT_UNKNOWN");
  return policy.length
    ? { proxies: rows, sections: policy }
    : { proxies: rows };
}
function unquote(value: string) {
  if (value.startsWith('"') && value.endsWith('"'))
    return str(JSON.parse(value));
  if (value.includes('"')) throw Error("INVALID_FIELD");
  return value;
}
export function readIni(line: string, b: Base, f: Ini): ProxyNodeIR {
  const q = f === "quantumult-x",
    loon = f === "loon";
  const [left, tail] = split(line, "="),
    parts = str(tail)
      .split(",")
      .map((v) => v.trim());
  const type = (q ? left.trim() : str(parts.shift())).toLowerCase();
  const address = str(parts.shift());
  const [server, port] = q ? split(address, ":") : [address, parts.shift()];
  const params: Obj = Object.create(null);
  if (loon && type === "trojan") params.password = unquote(str(parts.shift()));
  if (loon && type === "shadowsocks") {
    params.method = str(parts.shift());
    params.password = unquote(str(parts.shift()));
  }
  if (
    !q &&
    ["http", "https"].includes(type) &&
    parts.length &&
    !parts[0].includes("=")
  ) {
    params.username = str(parts.shift());
    params.password = unquote(str(parts.shift()));
  }
  for (const pair of parts) {
    const [k, v] = split(pair, "=");
    if (k in params) throw Error("FIELD_CONFLICT");
    params[k] = unquote(str(v));
  }
  const r = new Reader(params, b, f);
  b.name = q ? str(r.text("tag")) : left.trim();
  const security = {
    kind:
      (!q && type === "trojan") || type === "https" || (q && r.flag("over-tls"))
        ? "tls"
        : "none",
  } as Security;
  if (q) {
    security.sni = r.text("tls-host");
    const verify = r.flag("tls-verification");
    if (verify !== undefined) security.insecure = !verify;
  }
  if (!q && type === "trojan") {
    security.sni = r.text(loon ? "tls-name" : "sni");
    security.insecure = r.flag("skip-cert-verify");
  }
  let proto: Protocol;
  if (type === "trojan")
    proto = { protocol: "trojan", password: str(r.text("password")) };
  else if (type === "http" || type === "https")
    proto = {
      protocol: "http",
      username: r.text("username"),
      password: r.text("password"),
    };
  else if (type === (q || loon ? "shadowsocks" : "ss"))
    proto = {
      protocol: "ss",
      method: str(r.text(q || loon ? "method" : "encrypt-method")),
      password: str(r.text("password")),
    };
  else throw Error("PROTOCOL_UNSUPPORTED");
  const udp = r.flag(loon ? "udp" : "udp-relay"),
    fastOpen = r.flag("fast-open");
  r.finish();
  return {
    ...b,
    ...proto,
    kind: "proxy",
    server,
    port: int(port),
    transport: { kind: "tcp" },
    security,
    udp,
    fastOpen,
  };
}
export function writeIni(n: ProxyNodeIR, f: Ini) {
  const q = f === "quantumult-x",
    loon = f === "loon",
    s = n.security;
  function safe(v: string) {
    if (!v || v.trim() !== v || /[,;"#\r\n[\]\\]/.test(v))
      throw Error("FIELD_UNREPRESENTABLE");
    return v;
  }
  if (n.server.includes(":") || n.name.includes("="))
    throw Error("FIELD_UNREPRESENTABLE");
  const parts: string[] = [];
  if (q)
    parts.push(
      (n.protocol === "ss"
        ? "shadowsocks"
        : n.protocol === "trojan"
          ? "trojan"
          : "http") +
        "=" +
        safe(n.server) +
        ":" +
        n.port,
    );
  else
    parts.push(
      safe(n.name) +
        " = " +
        (n.protocol === "ss"
          ? loon
            ? "Shadowsocks"
            : "ss"
          : n.protocol === "trojan"
            ? "trojan"
            : s.kind === "tls"
              ? "https"
              : "http"),
      safe(n.server),
      String(n.port),
    );
  if (n.protocol === "trojan") {
    parts.push(
      loon ? '"' + safe(n.password) + '"' : "password=" + safe(n.password),
    );
    if (!q && s.sni !== undefined)
      parts.push((loon ? "tls-name=" : "sni=") + safe(s.sni));
    if (!q && s.insecure !== undefined)
      parts.push("skip-cert-verify=" + s.insecure);
  } else if (n.protocol === "ss") {
    if (loon) parts.push(safe(n.method), '"' + safe(n.password) + '"');
    else
      parts.push(
        (q ? "method=" : "encrypt-method=") + safe(n.method),
        "password=" + safe(n.password),
      );
  } else if (n.protocol === "http" && n.username !== undefined) {
    if (n.username.includes("=")) throw Error("FIELD_UNREPRESENTABLE");
    const pass = safe(str(n.password));
    parts.push(
      (q ? "username=" : "") + safe(n.username),
      q ? "password=" + pass : loon ? '"' + pass + '"' : pass,
    );
  }
  if (q && s.kind === "tls") {
    parts.push("over-tls=true");
    if (s.sni !== undefined) parts.push("tls-host=" + safe(s.sni));
    if (s.insecure !== undefined) parts.push("tls-verification=" + !s.insecure);
  }
  if (n.udp !== undefined) parts.push((loon ? "udp=" : "udp-relay=") + n.udp);
  if (n.fastOpen !== undefined) parts.push("fast-open=" + n.fastOpen);
  if (q) parts.push("tag=" + safe(n.name));
  return parts.join(", ");
}
