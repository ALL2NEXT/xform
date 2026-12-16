import { defaults } from "../model/target.js";
export function requireValue(ok: unknown, code = "INVALID_FIELD"): asserts ok {
  if (!ok) throw Error(code);
}
// Inspect descriptors first. Never invoke accessors on caller-provided data.
export function inspect(value: unknown, max = defaults.decoded, depth = 64) {
  let remaining = max;
  const active = new Set<object>();
  function walk(v: unknown, d: number) {
    requireValue(d <= depth && --remaining >= 0, "DECODE_LIMIT_EXCEEDED");
    if (v === undefined || v === null || typeof v === "boolean") return;
    if (typeof v === "string") {
      remaining -= v.length;
      requireValue(remaining >= 0, "DECODE_LIMIT_EXCEEDED");
      return;
    }
    if (typeof v === "number") {
      requireValue(
        Number.isFinite(v) && (!Number.isInteger(v) || Number.isSafeInteger(v)),
      );
      return;
    }
    requireValue(typeof v === "object" && !active.has(v));
    const proto = Object.getPrototypeOf(v);
    requireValue(
      Array.isArray(v)
        ? proto === Array.prototype && v.length <= remaining
        : proto === Object.prototype || proto === null,
    );
    active.add(v);
    for (const k of Object.getOwnPropertyNames(v)) {
      if (Array.isArray(v) && k === "length") continue;
      requireValue(
        !["__proto__", "constructor", "prototype", "toJSON"].includes(k),
      );
      remaining -= k.length;
      const desc = Object.getOwnPropertyDescriptor(v, k);
      requireValue(desc?.enumerable && "value" in desc);
      walk(desc.value, d + 1);
    }
    active.delete(v);
  }
  walk(value, 0);
}
