import { requireValue as must } from "../codecs/objects.js";

export function dependencyAvailability(
  graph: ReadonlyMap<string, readonly string[]>,
  allowed: ReadonlySet<string>,
  builtins: ReadonlySet<string> = new Set(),
) {
  const memo = new Map<string, boolean>();
  function ready(id: string, depth = 0): boolean {
    if (depth > 128) return false;
    if (builtins.has(id)) return true;
    const cached = memo.get(id);
    if (cached !== undefined) return cached;
    memo.set(id, false);
    const ok =
      allowed.has(id) &&
      (graph.get(id) ?? []).every((ref) => ready(ref, depth + 1));
    memo.set(id, ok);
    return ok;
  }
  return ready;
}

export class References {
  private graph = new Map<string, string[]>();
  private inbound = new Set<string>();
  private required: string[] = [];

  constructor(
    private readonly builtins: readonly string[] = [],
    private readonly reserved: readonly string[] = [],
  ) {}

  add(id: string, dependencies: string[]) {
    must(
      id &&
        !this.graph.has(id) &&
        !this.builtins.includes(id) &&
        !this.reserved.includes(id),
      "FIELD_CONFLICT",
    );
    this.graph.set(id, dependencies);
  }

  addInbound(id: string) {
    must(id && !this.inbound.has(id) && !this.graph.has(id), "FIELD_CONFLICT");
    this.inbound.add(id);
  }

  requireOutbound(id: string) {
    this.required.push(id);
  }

  requireInbound(id: string) {
    must(this.inbound.has(id), "REFERENCE_DANGLING");
  }

  validate() {
    const active = new Set<string>(),
      done = new Set<string>();
    const visit = (id: string) => {
      if (done.has(id) || this.builtins.includes(id)) return;
      const edges = this.graph.get(id);
      must(edges, "REFERENCE_DANGLING");
      must(!active.has(id), "DEPENDENCY_CYCLE");
      must(active.size < 128, "DECODE_LIMIT_EXCEEDED");
      active.add(id);
      for (const ref of edges) visit(ref);
      active.delete(id);
      done.add(id);
    };
    for (const id of this.graph.keys()) visit(id);
    for (const id of this.required) visit(id);
  }
}
