import {
  type Base,
  bool,
  type FormatId,
  int,
  list,
  type Obj,
  obj,
  str,
} from "../ir.js";
export class Reader {
  data: Obj;
  constructor(
    raw: unknown,
    readonly base: Base,
    readonly format: FormatId,
    readonly prefix = "",
  ) {
    this.data = { ...obj(raw) };
  }
  take(key: string, field = key) {
    if (!Object.prototype.hasOwnProperty.call(this.data, key)) return;
    const raw = this.data[key];
    delete this.data[key];
    this.base.origins.push({
      sourceId: this.base.sourceId,
      format: this.format,
      path: this.prefix + key,
      raw,
      field,
      rule: this.format + "." + key,
    });
    return raw;
  }
  text(key: string, field?: string) {
    const x = this.take(key, field);
    return x === undefined ? undefined : str(x);
  }
  num(key: string, field?: string) {
    const x = this.take(key, field);
    return x === undefined ? undefined : int(x);
  }
  flag(...keys: string[]) {
    let value: boolean | undefined;
    for (const key of keys) {
      const x = this.take(key);
      if (x === undefined) continue;
      const v = bool(x);
      if (value !== undefined && v !== value) throw Error("FIELD_CONFLICT");
      value = v;
    }
    return value;
  }
  child(key: string, single = false) {
    let raw = this.take(key);
    if (single) {
      const items = list(raw);
      if (items.length !== 1) throw Error("FIELD_UNREPRESENTABLE");
      raw = items[0];
    }
    return new Reader(
      raw === undefined ? {} : raw,
      this.base,
      this.format,
      this.prefix + key + (single ? "[0]" : "") + ".",
    );
  }
  finish() {
    for (const [k, v] of Object.entries(this.data))
      this.base.extensions[this.prefix + k] = v;
  }
}
export function seconds(r: Reader, k: string) {
  const x = r.take(k);
  if (x === undefined) return;
  if (r.format === "mihomo") return int(x);
  const m = /^(\d+)(s|m|h)$/.exec(str(x));
  if (!m) throw Error("INVALID_FIELD");
  return int(int(m[1]) * ({ s: 1, m: 60, h: 3600 }[m[2]] ?? 1));
}
export function headers(x: unknown) {
  if (x === undefined) return;
  return Object.fromEntries(
    Object.entries(obj(x)).map(([k, v]) => [
      k,
      Array.isArray(v) ? v.map(str) : str(v),
    ]),
  );
}
