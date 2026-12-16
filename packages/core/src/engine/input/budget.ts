import type { defaults } from "../../model/target.js";
import type { Obj } from "../../model/value.js";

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
