import { dump, load } from "js-yaml";
import { decodeBase64 } from "./codecs.js";
import { isIni, section } from "./formats/ini.js";
import { type defaults, type FormatId, type Obj, obj } from "./ir.js";
export type Limits = typeof defaults;
export interface Budget {
  limits: Limits;
  decoded: number;
  blocks: number;
  aliases: number;
}
export function limit(condition: boolean) {
  if (condition) throw Error("DECODE_LIMIT_EXCEEDED");
}
export function guard(
  data: unknown,
  b: Budget,
  depth = 0,
  seen = new Set<object>(),
) {
  b.decoded += typeof data === "string" ? data.length : 1;
  limit(depth > b.limits.depth || b.decoded > b.limits.decoded);
  if (
    typeof data === "number" &&
    (!Number.isFinite(data) ||
      (Number.isInteger(data) && !Number.isSafeInteger(data)))
  )
    throw Error("INVALID_FIELD");
  if (!data || typeof data !== "object") return;
  if (
    Object.getPrototypeOf(data) !== null &&
    Object.getPrototypeOf(data) !== Object.prototype &&
    !Array.isArray(data)
  )
    throw Error("INVALID_FIELD");
  if (seen.has(data)) limit(++b.aliases > b.limits.aliases);
  seen.add(data);
  for (const k of Object.keys(data)) {
    if (["__proto__", "prototype", "constructor"].includes(k))
      throw Error("INVALID_FIELD");
    b.decoded += k.length;
    limit(b.decoded > b.limits.decoded);
    guard((data as Obj)[k], b, depth + 1, seen);
  }
}
export const yaml = (data: Obj) =>
  dump(data, { noRefs: true, lineWidth: -1, forceQuotes: true });
export function identify(o: Obj): FormatId {
  if (Array.isArray(o.proxies)) {
    if (Array.isArray(o.outbounds)) throw Error("FORMAT_AMBIGUOUS");
    return "mihomo";
  }
  if (Array.isArray(o.endpoints)) {
    if (Array.isArray(o.outbounds) && o.outbounds.some((v) => v?.protocol))
      throw Error("FORMAT_AMBIGUOUS");
    return "sing-box";
  }
  if (Array.isArray(o.outbounds)) {
    const types = o.outbounds.some((v) => v?.type),
      protocols = o.outbounds.some((v) => v?.protocol);
    if (types === protocols) throw Error("FORMAT_AMBIGUOUS");
    return types ? "sing-box" : "xray";
  }
  throw Error("FORMAT_UNKNOWN");
}
export interface Block {
  format: FormatId;
  raw: string | Obj;
}
const uri =
  /\b(?:ssr?|vmess|vless|trojan|hy2|hysteria2?|tuic|anytls|socks5?|https?|naive\+https):\/\/[^\s<>"`]+/gi;
const yamlish = /^(?:---(?:\n|$)|[\w.-]+:[ \t]*(?!\/\/)(?:[ \t\n]|$|[[{&]))/;

import { jsonBoundary } from "./json.js";
export function* scan(
  input: string,
  b: Budget,
  forced?: FormatId,
  depth = 0,
): Generator<Block> {
  let s = input.replace(/\r\n?/g, "\n").trim();
  if (!s) throw Error("FORMAT_UNKNOWN");
  if (
    (forced && isIni(forced)) ||
    (!forced && /^\[(?:proxy|server_local)\]/im.test(s))
  ) {
    const format =
      forced ??
      (/^\[server_local\]/im.test(s)
        ? "quantumult-x"
        : /=\s*shadowsocks,/i.test(s)
          ? "loon"
          : /=\s*ss,/i.test(s)
            ? "surge"
            : undefined);
    if (!format || !isIni(format)) throw Error("FORMAT_AMBIGUOUS");
    limit(++b.blocks > b.limits.blocks);
    yield { format, raw: section(s, format) };
    return;
  }
  if (/[\uD800-\uDFFF]/u.test(s)) throw Error("INVALID_FIELD");
  if (
    forced === "wireguard" ||
    forced === "openvpn" ||
    /^\[Interface\]/im.test(s) ||
    /^(?:client|remote\s|dev tun|<ca>)/im.test(s)
  ) {
    limit(++b.blocks > b.limits.blocks);
    yield {
      format: forced ?? (/^\[Interface\]/im.test(s) ? "wireguard" : "openvpn"),
      raw: s,
    };
    return;
  }
  if (forced === "base64" || (!forced && /^[\w+/=\s-]+$/.test(s))) {
    limit(depth >= b.limits.unwrap);
    let value: string;
    try {
      value = decodeBase64(s);
    } catch {
      throw Error("FORMAT_UNKNOWN");
    }
    b.decoded += value.length;
    limit(b.decoded > b.limits.decoded);
    for (const block of scan(value, b, undefined, depth + 1))
      yield block.format === "uri" ? { ...block, format: "base64" } : block;
    return;
  }
  let found = false,
    ignored = false;
  while (s) {
    if (s.startsWith("#") || s.startsWith(";") || s.startsWith("//")) {
      const next = s.indexOf("\n");
      if (next < 0) break;
      s = s.slice(next + 1).trimStart();
      continue;
    }
    if (s.startsWith("{") || s.startsWith("[")) {
      if (forced === "uri") throw Error("FORMAT_AMBIGUOUS");
      limit(++b.blocks > b.limits.blocks);
      const end = jsonBoundary(s, b.limits.depth),
        raw = obj(JSON.parse(s.slice(0, end)));
      guard(raw, b);
      yield { format: forced ?? identify(raw), raw };
      found = true;
      s = s.slice(end).trimStart();
      continue;
    }
    if (
      forced === "mihomo" ||
      (!forced && !/^\w+:\/\//.test(s) && yamlish.test(s))
    ) {
      const boundary = /\n(?=---\s*(?:\n|$)|\{|\w+:\/\/)/.exec(s);
      const part = boundary ? s.slice(0, boundary.index) : s;
      if ((part.match(/^proxies:/gm)?.length ?? 0) > 1)
        throw Error("FORMAT_AMBIGUOUS");
      limit(++b.blocks > b.limits.blocks);
      const options = {
        maxDepth: b.limits.depth,
        maxTotalMergeKeys: b.limits.aliases,
      };
      const raw = obj(load(part, options as Parameters<typeof load>[1]));
      guard(raw, b);
      yield { format: "mihomo", raw };
      found = true;
      s = s.slice(part.length).trimStart();
      continue;
    }
    if (forced && forced !== "uri") throw Error("FORMAT_AMBIGUOUS");
    const i = s.indexOf("\n"),
      line = i < 0 ? s : s.slice(0, i);
    if (!forced && /^[\w+/-]{16,}={0,2}$/.test(line)) {
      try {
        const decoded = decodeBase64(line);
        if (/^(?:[\w+.-]+:\/\/|\{|proxies:)/.test(decoded)) {
          yield* scan(line, b, "base64", depth);
          s = i < 0 ? "" : s.slice(i + 1).trimStart();
          found = true;
          continue;
        }
      } catch (e) {
        if (e instanceof Error && e.message === "DECODE_LIMIT_EXCEEDED")
          throw e;
      }
    }
    let matched = false;
    for (const m of line.matchAll(uri)) {
      limit(++b.blocks > b.limits.blocks);
      yield { format: "uri", raw: m[0] };
      found = true;
      matched = true;
    }
    if (!matched && /^[\w+.-]+:\/\//.test(line)) {
      limit(++b.blocks > b.limits.blocks);
      yield { format: "uri", raw: line };
      found = true;
    }
    if (!matched && !/^[\w+.-]+:\/\//.test(line)) ignored = true;
    s = i < 0 ? "" : s.slice(i + 1).trimStart();
  }
  if (ignored && found) throw Error("FORMAT_AMBIGUOUS");
  if (!found) throw Error("FORMAT_UNKNOWN");
}
