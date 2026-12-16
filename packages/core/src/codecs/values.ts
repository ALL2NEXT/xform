import type { Obj } from "../model/value.js";
export function obj(x: unknown): Obj {
  if (!x || typeof x !== "object" || Array.isArray(x))
    throw Error("INVALID_FIELD");
  return x as Obj;
}
export function list(x: unknown): unknown[] {
  if (!Array.isArray(x)) throw Error("INVALID_FIELD");
  return x;
}
export function str(x: unknown): string {
  if (typeof x !== "string") throw Error("INVALID_FIELD");
  return x;
}
export function int(x: unknown): number {
  if (
    (typeof x !== "string" && typeof x !== "number") ||
    !/^\d+$/.test(String(x)) ||
    !Number.isSafeInteger(Number(x))
  )
    throw Error("INVALID_FIELD");
  return Number(x);
}
export function bool(x: unknown) {
  if ([true, 1, "1", "true"].includes(x as string)) return true;
  if ([false, 0, "0", "false"].includes(x as string)) return false;
  throw Error("INVALID_FIELD");
}
export const clean = <T>(x: T): T => JSON.parse(JSON.stringify(x));
