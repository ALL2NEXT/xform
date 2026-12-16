import { split } from "../../codecs/base64.js";
import type { Obj } from "../../model/value.js";

export function readQuery(query?: string): Obj {
  const params: Obj = Object.create(null);
  for (const pair of query?.split("&") ?? []) {
    if (!pair) continue;
    const [key, raw] = split(pair, "=");
    const name = decodeURIComponent(key),
      value = decodeURIComponent(raw ?? "");
    if (["__proto__", "constructor", "prototype"].includes(name))
      throw Error("INVALID_FIELD");
    if (name in params && params[name] !== value) throw Error("FIELD_CONFLICT");
    params[name] = value;
  }
  return params;
}

export function writeQuery(query: Obj) {
  return Object.entries(query)
    .filter(([, v]) => v !== undefined)
    .map(([key, value]) => key + "=" + encodeURIComponent(String(value)))
    .join("&");
}
