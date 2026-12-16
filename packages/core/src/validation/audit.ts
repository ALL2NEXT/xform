import type { Base, Origin } from "../model/provenance.js";
import { clean } from "../codecs/values.js";
import { type Diagnostic, issue } from "../diagnostics/diagnostic.js";
import type { FieldReport } from "../diagnostics/result.js";
import type { FormatId } from "../model/target.js";
import type { NodeIR } from "../model/node.js";
import type { Obj } from "../model/value.js";
import { connection } from "./semantics.js";

export function leaves(
  v: unknown,
  path = "",
  result = new Map<string, unknown>(),
) {
  if (v === undefined) return result;
  if (v !== null && typeof v === "object" && Object.keys(v).length) {
    for (const [key, value] of Object.entries(v))
      leaves(
        value,
        Array.isArray(v)
          ? path + "[" + key + "]"
          : path
            ? path + "." + key
            : key,
        result,
      );
  } else result.set(path, v);
  return result;
}
function origin(index: Map<string, Origin>, field: string) {
  let key = field;
  while (key) {
    const o = index.get(key);
    if (o) return { o, path: o.path + field.slice(key.length) };
    const next = key.replace(/(\.[^.[]+|\[\d+\])$/, "");
    if (next === key) break;
    key = next;
  }
  if (
    ["uuid", "password", "username", "method"].includes(field) &&
    index.has("userinfo")
  )
    return { o: index.get("userinfo"), path: "userinfo" };
  return undefined;
}
function index(n: NodeIR) {
  return new Map(n.origins.map((o) => [o.field, o]));
}
export function auditRow(
  n: NodeIR,
  row: string | Obj,
  f: FormatId,
  names: ReadonlyMap<string, string>,
  readback: (raw: Obj | string, base: Base) => NodeIR,
  preserveName: boolean,
) {
  const b: Base = {
    id: n.id,
    name: n.id,
    sourceId: n.sourceId,
    raw: row,
    origins: [],
    extensions: Object.create(null),
    dependencies: [],
  };
  const data = clean(row);
  const after = readback(data, b);
  const source = index(n),
    dest = index(after);
  function view(v: NodeIR, original: boolean) {
    const fields = connection(v);
    delete fields.kind;
    if (preserveName) fields.name = v.name;
    if (v.dependencies.length)
      fields.dependencies = original
        ? v.dependencies.map((id) => names.get(id))
        : v.dependencies;
    return leaves(fields);
  }
  const before = view(n, true),
    actual = view(after, false),
    reports: FieldReport[] = [],
    errors: Diagnostic[] = [];
  if (Object.keys(after.extensions).length)
    errors.push(
      issue(
        "FIELD_UNREPRESENTABLE",
        n,
        "output.extensions",
        "unsupported",
        "encode",
      ),
    );
  // A generated security setting which was absent in the input is not equivalent.
  for (const key of actual.keys())
    if (!before.has(key) && key.startsWith("security."))
      errors.push(
        issue("SECURITY_SEMANTIC_LOSS", n, key, "unsupported", "encode"),
      );
  const equality = new Map<Origin, boolean>();
  for (const [key, value] of before) {
    const input = origin(source, key),
      output = origin(dest, key);
    const equivalent = canonical(actual.get(key)) === canonical(value);
    const implicit =
      key === "encryption" &&
      n.protocol === "vless" &&
      value === "none" &&
      !actual.has(key) &&
      f === "sing-box";
    const same =
      !!input &&
      !!output &&
      input.path === output.path &&
      (input.o && equality.has(input.o)
        ? equality.get(input.o)
        : canonical(input.o?.raw) === canonical(output.o?.raw));
    if (input?.o && input.path === output?.path) equality.set(input.o, !!same);
    const status = implicit
      ? "unknown"
      : !equivalent
        ? "lossy"
        : same
          ? "preserved"
          : output
            ? "normalized"
            : "unknown";
    if (!implicit && !equivalent)
      errors.push(
        issue(
          key.startsWith("security.")
            ? "SECURITY_SEMANTIC_LOSS"
            : "FIELD_UNREPRESENTABLE",
          n,
          key,
          "unsupported",
          "encode",
        ),
      );
    reports.push({
      nodeId: n.id,
      sourceId: n.sourceId,
      fieldPath: key,
      sourcePath: input?.path,
      mapping:
        input?.path && output?.path
          ? input.path + " -> " + output.path
          : undefined,
      outputPath: output?.path,
      status,
      rule: implicit
        ? "sing-box.vless.no-encryption"
        : (input?.o?.rule ?? "readback." + f),
    });
  }
  return { reports, errors };
}
import { canonical } from "../codecs/canonical.js";
