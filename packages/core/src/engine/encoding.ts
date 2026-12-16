import { errorCode, issue } from "../diagnostics/diagnostic.js";
import type { FieldReport } from "../diagnostics/result.js";
import {
  decodeNode,
  type EncodedNode,
  encodeNode,
} from "../formats/contract.js";
import { mapOrigins } from "../formats/shared/origins.js";
import type { NodeIR } from "../model/node.js";
import { auditRow } from "../validation/audit.js";
import { dependencyAvailability } from "../validation/references.js";
import type { Plan } from "./planning.js";

export function encodeNodes(plan: Plan) {
  const rows = new Map<string, EncodedNode>(),
    reports: FieldReport[] = [];
  const {
    diagnostics,
    adapter,
    target,
    graph,
    names,
    builtins,
    groups,
    candidates,
  } = plan;
  const canEncode = dependencyAvailability(
    graph,
    new Set([...candidates.keys(), ...groups]),
    builtins,
  );
  function fail(node: NodeIR, code: string, field: string) {
    diagnostics.push({
      ...issue(code, node, field, "unsupported", "encode"),
      target,
    });
  }
  for (const n of candidates.values()) {
    if (!canEncode(n.id)) {
      fail(n, "REFERENCE_DANGLING", "dependencies");
      continue;
    }
    try {
      const row = encodeNode(adapter, n, target, names.get(n.dependencies[0]));
      const audit = auditRow(
        n,
        row.value,
        target.format,
        names,
        (data, base) => {
          const after = decodeNode(adapter, data, base);
          mapOrigins(after);
          return after;
        },
        adapter.output?.preserveName !== false,
      );
      reports.push(...audit.reports);
      diagnostics.push(...audit.errors.map((e) => ({ ...e, target })));
      if (!audit.errors.length) rows.set(n.id, row);
    } catch (error) {
      fail(n, errorCode(error), n.kind === "endpoint" ? n.protocol : "");
    }
  }

  const ready = dependencyAvailability(
    graph,
    new Set([...rows.keys(), ...groups]),
    builtins,
  );
  for (const id of rows.keys()) {
    if (ready(id)) continue;
    const node = candidates.get(id);
    if (node) fail(node, "REFERENCE_DANGLING", "dependencies");
    rows.delete(id);
  }
  for (const g of plan.profile?.groups ?? []) {
    if (groups.has(g.id) && !g.members.some((id) => ready(id)))
      plan.loss("GROUP_EMPTY", "groups.members");
  }
  return { rows, reports, ready };
}
