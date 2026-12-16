import { issue } from "../diagnostics/diagnostic.js";
import type { DocumentIR } from "../model/document.js";
import type { NodeIR } from "../model/node.js";
import type { ProfileIR } from "../model/profile.js";
import { semanticKeys } from "../validation/semantics.js";
export function resolve(p: ProfileIR, nodes: NodeIR[], d: DocumentIR) {
  const names = new Map<string, string>();
  for (const n of [...nodes, ...p.groups])
    names.set(n.name, names.has(n.name) ? "" : n.id);
  const ref = (name: string) => {
    const id = names.get(name);
    if (id) return id;
    if (["DIRECT", "REJECT"].includes(name) && id === undefined)
      return "@" + name;
    d.diagnostics.push({
      ...issue("REFERENCE_DANGLING"),
      stage: "profile",
      sourceId: p.sourceId,
    });
    return "?";
  };
  for (const n of nodes) n.dependencies = n.dependencies.map(ref);
  for (const g of p.groups) g.members = g.members.map(ref);
  if (p.defaultRoute !== undefined) p.defaultRoute = ref(p.defaultRoute);
  for (const r of p.rules) r.action = ref(r.action);
}
export function merge(d: DocumentIR, dedupe: boolean) {
  const ids = new Map<string, string>(),
    keys = new Map<string, NodeIR>(),
    names = new Set<string>(),
    counts = new Map<string, number>();
  const semantics = semanticKeys(d.nodes);
  d.nodes = d.nodes.filter((n) => {
    const key = semantics.get(n.id);
    if (key) n.semanticId = key;
    const provenance = {
      sourceId: n.sourceId,
      name: n.name,
      nodeId: n.id,
      origins: n.origins,
    };
    n.provenance = [provenance];
    if (!key || !dedupe) return true;
    const prior = keys.get(key);
    if (prior) {
      ids.set(n.id, prior.id);
      prior.provenance?.push(provenance);
      d.duplicateNodes++;
      return false;
    }
    keys.set(key, n);
    return true;
  });
  const ref = (id: string) => ids.get(id) ?? id;
  for (const n of [...d.nodes, ...d.profiles.flatMap((p) => p.groups)]) {
    const base = n.name;
    let count = counts.get(base) ?? 1;
    while (names.has(n.name)) n.name = base + " (" + ++count + ")";
    counts.set(base, count);
    names.add(n.name);
  }
  for (const n of d.nodes) n.dependencies = n.dependencies.map(ref);
  for (const p of d.profiles) {
    p.nodeIds = [...new Set(p.nodeIds.map(ref))];
    if (p.defaultRoute !== undefined) p.defaultRoute = ref(p.defaultRoute);
    for (const g of p.groups) g.members = [...new Set(g.members.map(ref))];
    for (const r of p.rules) r.action = ref(r.action);
  }
}
