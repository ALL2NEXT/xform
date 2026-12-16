import type { TargetSpec } from "../../model/target.js";
import { int, obj, str } from "../../codecs/values.js";
import type { Obj } from "../../model/value.js";
import { embedded } from "../../codecs/json.js";
import { canonical } from "../../codecs/canonical.js";
import type { Reader } from "../shared/reader.js";
export function xhttp(r: Reader) {
  const raw = r.text("xhttpOptions");
  const options = raw === undefined ? {} : obj(embedded(raw));
  const values: Obj = {};
  for (const key of ["mode", "path", "host", "extra"]) {
    const direct = r.text(key),
      nested = options[key];
    const value =
      direct === undefined
        ? undefined
        : key === "extra"
          ? obj(embedded(direct))
          : direct;
    if (
      nested !== undefined &&
      value !== undefined &&
      canonical(nested) !== canonical(value)
    )
      throw Error("FIELD_CONFLICT");
    if (nested !== undefined || value !== undefined)
      values[key] =
        key === "extra" ? obj(nested ?? value) : str(nested ?? value);
  }
  for (const [k, v] of Object.entries(options))
    if (!["mode", "path", "host", "extra"].includes(k))
      r.base.extensions["xhttpOptions." + k] = v;
  return {
    kind: "xhttp" as const,
    path: values.path as string | undefined,
    mode: values.mode as string | undefined,
    host: values.host as string | undefined,
    extra: values.extra as Obj | undefined,
  };
}
export function duration(value: string) {
  const match = /^(\d+)(s|m|h)$/.exec(value);
  if (!match) throw Error("INVALID_FIELD");
  return int(int(match[1]) * ({ s: 1, m: 60, h: 3600 }[match[2]] ?? 1));
}
export function anyTime(r: Reader, key: string, count = false) {
  let result: number | undefined;
  let bare: string | undefined;
  for (const k of [key, key.replace(/_/g, "-")]) {
    const raw = r.text(k);
    if (raw === undefined) continue;
    if (!count && /^\d+$/.test(raw)) {
      if (result !== undefined || (bare !== undefined && bare !== raw))
        throw Error("FIELD_CONFLICT");
      bare = raw;
      r.base.extensions[k] = raw;
      continue;
    }
    if (bare !== undefined) throw Error("FIELD_CONFLICT");
    const value = count ? int(raw) : duration(raw);
    if (result !== undefined && value !== result) throw Error("FIELD_CONFLICT");
    result = value;
  }
  return result;
}

export function insecureKey(protocol: string, target?: TargetSpec) {
  return (protocol === "trojan" || protocol === "vless") &&
    target?.client?.name.toLowerCase() !== "v2rayng"
    ? "allowInsecure"
    : "insecure";
}
