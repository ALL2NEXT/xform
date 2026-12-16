import { decodeBase64, encodeBase64, split } from "../../../codecs/base64.js";
import type { Base } from "../../../model/provenance.js";
import { int, str } from "../../../codecs/values.js";
import type { ProxyNodeIR } from "../../../model/node.js";
import { Reader } from "../../shared/reader.js";
export function readSSR(body: string, base: Base): ProxyNodeIR {
  const [address, query] = split(decodeBase64(body), "/?");
  const parts = address.split(":");
  if (parts.length < 6) throw Error("INVALID_FIELD");
  const [port, variant, method, obfs, secret] = parts.splice(-5);
  const params = Object.create(null);
  for (const item of query?.split("&") ?? []) {
    const [key, value] = split(item, "=");
    if (key in params) throw Error("FIELD_CONFLICT");
    params[key] = str(value);
  }
  const r = new Reader(params, base, "uri");
  function field(key: string) {
    const v = r.text(key);
    return v === undefined ? undefined : decodeBase64(v);
  }
  base.name = field("remarks") ?? base.id;
  const variantParam = field("protoparam"),
    obfsParam = field("obfsparam");
  r.finish();
  return {
    ...base,
    kind: "proxy",
    protocol: "ssr",
    server: parts.join(":"),
    port: int(port),
    method,
    variant,
    variantParam,
    obfs,
    obfsParam,
    password: decodeBase64(secret),
    transport: { kind: "tcp" },
    security: { kind: "none" },
  };
}
export function writeSSR(n: Extract<ProxyNodeIR, { protocol: "ssr" }>) {
  const query = Object.entries({
    remarks: n.name,
    protoparam: n.variantParam,
    obfsparam: n.obfsParam,
  })
    .filter(([, v]) => v !== undefined)
    .map(([k, v]) => k + "=" + encodeBase64(str(v), true))
    .join("&");
  return (
    "ssr://" +
    encodeBase64(
      [
        n.server,
        n.port,
        n.variant,
        n.method,
        n.obfs,
        encodeBase64(n.password, true),
      ].join(":") +
        "/?" +
        query,
      true,
    )
  );
}
