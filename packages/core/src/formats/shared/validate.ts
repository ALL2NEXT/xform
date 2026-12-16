import { requireValue as must } from "../../codecs/objects.js";
import type { Obj } from "../../model/value.js";

export function keys(o: Obj, allowed: readonly string[]) {
  must(
    Object.keys(o).every((k) => allowed.includes(k)),
    "FIELD_UNREPRESENTABLE",
  );
}

export function port(v: unknown) {
  must(typeof v === "number" && Number.isInteger(v) && v > 0 && v < 65536);
}
