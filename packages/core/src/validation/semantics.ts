import { rulePredicate } from "../model/predicates.js";
import { canonical } from "../codecs/canonical.js";
import { documentOK, errorCode, inspect, optionsOK } from "./boundary.js";
import type { DocumentIR } from "../model/document.js";
import { issue } from "../diagnostics/diagnostic.js";
import type { NodeIR } from "../model/node.js";
import type { Obj } from "../model/value.js";
import type { Options } from "../model/target.js";
import type { ProfileIR } from "../model/profile.js";
export function connection(n: NodeIR): Obj {
  if (n.protocol === "openvpn" && n.client)
    return { protocol: n.protocol, kind: n.kind, client: n.client };
  const {
    extensionOrigins: _extensionOrigins,
    id: _id,
    origins: _origins,
    dependencies: _deps,
    raw: _raw,
    name: _name,
    provenance: _provenance,
    semanticId: _sid,
    sourceId: _source,
    extensions: _extensions,
    ...v
  } = n;
  return v;
}
function normalize(v: Obj) {
  const copy = { ...v };
  if (copy.protocol === "vless" && copy.encryption === undefined)
    copy.encryption = "none";
  if (copy.protocol === "socks" && copy.version === undefined)
    copy.version = "5";
  if (copy.protocol === "wireguard") {
    copy.addresses = [...new Set(copy.addresses as string[])].sort();
    copy.peers = (copy.peers as Obj[]).map((p) => ({
      ...p,
      allowed: [...new Set(p.allowed as string[])].sort(),
    }));
  }
  return copy;
}
// Intern the dependency chain bottom-up. Unresolved links and opaque
// extensions deliberately have no key, including for their dependents.
export function semanticKeys(nodes: NodeIR[]) {
  const table = new Map(nodes.map((n) => [n.id, n])),
    memo = new Map<string, string | undefined>(),
    intern = new Map<string, string>();
  function key(id: string, depth = 0): string | undefined {
    if (memo.has(id)) return memo.get(id);
    memo.set(id, undefined);
    const n = table.get(id);
    if (
      depth > 128 ||
      !n ||
      n.kind !== "proxy" ||
      Object.keys(n.extensions).length
    )
      return;
    const deps = n.dependencies.map((d) => key(d, depth + 1));
    if (deps.includes(undefined)) return;
    const signature = canonical([normalize(connection(n)), deps]),
      token = intern.get(signature) ?? "sem" + intern.size;
    intern.set(signature, token);
    memo.set(id, token);
    return token;
  }
  for (const n of nodes) key(n.id);
  return memo;
}
export interface Difference {
  path: string;
  reason: "missing" | "value" | "type" | "unknown" | "normalized";
}
export function differences(
  a: unknown,
  b: unknown,
  path = "",
  out: Difference[] = [],
): Difference[] {
  if (Object.is(a, b) || out.length >= 256) return out;
  if (
    a &&
    b &&
    typeof a === "object" &&
    typeof b === "object" &&
    Array.isArray(a) === Array.isArray(b)
  ) {
    const x = a as Obj,
      y = b as Obj;
    for (const k of new Set([...Object.keys(x), ...Object.keys(y)]))
      differences(
        x[k],
        y[k],
        Array.isArray(a) ? path + "[" + k + "]" : path ? path + "." + k : k,
        out,
      );
  } else
    out.push({
      path,
      reason:
        a === undefined || b === undefined
          ? "missing"
          : typeof a !== typeof b
            ? "type"
            : "value",
    });
  return out;
}
export interface CompareOptions {
  scope?: "nodes" | "outbounds" | "profile";
  ignoreNames?: boolean;
  limits?: Options["limits"];
}
function snapshot(d: DocumentIR, o: CompareOptions, normalized: boolean) {
  const refs = new Map(d.nodes.map((n, i) => [n.id, "n" + i]));
  const profiles = d.profiles.filter(
    (p) =>
      p.groups.length ||
      p.rules.length ||
      p.ruleSets.length ||
      p.defaultRoute !== undefined ||
      p.dns !== undefined ||
      p.inbounds !== undefined ||
      Object.keys(p.extensions).length,
  );
  for (const [i, p] of profiles.entries())
    for (const [j, g] of p.groups.entries()) refs.set(g.id, "g" + i + "." + j);
  const ref = (id: string) => (normalized ? (refs.get(id) ?? id) : id);
  const policy = (p: ProfileIR) => {
    const rules = p.rules.map((r) => ({
      predicate: rulePredicate(r) ?? {
        op: "legacy",
        match: r.match,
        args: r.args,
        flags: r.flags,
      },
      action: ref(r.action),
    }));
    if (p.defaultRoute !== undefined)
      rules.push({ predicate: { op: "all" }, action: ref(p.defaultRoute) });
    return {
      groups: p.groups.map((g) => ({
        type: g.type,
        options: g.options,
        members: g.members.map(ref),
        name: normalized && o.ignoreNames !== false ? undefined : g.name,
      })),
      rules,
      dns: p.dns,
      inbounds: p.inbounds,
      ruleSets: p.ruleSets,
    };
  };
  return {
    nodes: d.nodes.map((n) => ({
      ...(normalized ? normalize(connection(n)) : connection(n)),
      id: ref(n.id),
      name: normalized && o.ignoreNames !== false ? undefined : n.name,
      dependencies: n.dependencies.map(ref),
    })),
    profiles: !o.scope || o.scope === "profile" ? profiles.map(policy) : [],
  };
}
export function compareSemantics(
  before: DocumentIR,
  after: DocumentIR,
  options: CompareOptions = {},
) {
  try {
    inspect(options, 4096);
    if (
      options.ignoreNames !== undefined &&
      typeof options.ignoreNames !== "boolean"
    )
      throw Error();
    optionsOK({ limits: options.limits });
    if (
      options.scope !== undefined &&
      !["nodes", "profile", "outbounds"].includes(options.scope)
    )
      throw Error();
    for (const d of [before, after]) documentOK(d, options);
    const diffs = differences(
      snapshot(before, options, true),
      snapshot(after, options, true),
    );
    const unknown = [before, after].some(
      (d) =>
        d.nodes.some(
          (n) =>
            n.kind === "opaque" ||
            (n.protocol === "openvpn" && !n.client) ||
            Object.keys(n.extensions).length,
        ) ||
        d.diagnostics.some(
          (x) =>
            x.severity === "error" &&
            (x.stage !== "profile" ||
              !options.scope ||
              options.scope === "profile"),
        ) ||
        ((!options.scope || options.scope === "profile") &&
          d.profiles.some((p) => Object.keys(p.extensions).length)),
    );
    if (unknown) diffs.push({ path: "extensions", reason: "unknown" });
    const normalized =
      !diffs.length &&
      (differences(
        snapshot(before, options, false),
        snapshot(after, options, false),
      ).length > 0 ||
        before.sources.some((s, i) => s.raw !== after.sources[i]?.raw));
    return {
      status: unknown
        ? ("indeterminate" as const)
        : diffs.length
          ? ("different" as const)
          : normalized
            ? ("normalized-equivalent" as const)
            : ("equivalent" as const),
      differences: diffs,
      diagnostics: [],
    };
  } catch (e) {
    return {
      status: "indeterminate" as const,
      differences: [],
      diagnostics: [issue(errorCode(e))],
    };
  }
}
