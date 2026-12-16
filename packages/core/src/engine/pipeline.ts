import type { ConversionResult } from "../diagnostics/result.js";
import type { DocumentIR } from "../model/document.js";
import type { Options, TargetSpec } from "../model/target.js";
import { leaves } from "../validation/audit.js";
import { assemble } from "./assembly.js";
import { encodeNodes } from "./encoding.js";
import { planConversion } from "./planning.js";

export function project(
  d: DocumentIR,
  target: TargetSpec,
  options: Options,
): ConversionResult {
  const plan = planConversion(d, target, options);
  const encoded = encodeNodes(plan);
  const output = assemble(plan, encoded);
  const { diagnostics, valid } = plan;
  const emittedNodes = output === null ? 0 : encoded.rows.size;
  return {
    fields: [
      ...encoded.reports.map((report) =>
        output !== null && report.nodeId && encoded.rows.has(report.nodeId)
          ? report
          : { ...report, status: "unsupported" as const },
      ),
      ...(output && options.hydrate
        ? [...leaves(options.hydrate.config).keys()].map((fieldPath) => ({
            fieldPath,
            outputPath: fieldPath,
            status: "generated-by-preset" as const,
            addedBy: "preset" as const,
          }))
        : []),
      ...diagnostics.map((x) => ({
        sourceId: x.sourceId,
        nodeId: x.nodeId,
        fieldPath: x.fieldPath,
        status: x.status,
        addedBy:
          x.stage === "hydrate" && x.code === "PRESET_ADDED"
            ? ("preset" as const)
            : undefined,
      })),
    ],
    status:
      output === null
        ? "failed"
        : diagnostics.some((x) => x.severity !== "info")
          ? "partial"
          : "complete",
    output,
    nodes: d.nodes,
    extractedProfiles: d.profiles,
    diagnostics,
    statistics: {
      inputNodes: d.nodes.length + d.duplicateNodes,
      validNodes: valid.size,
      emittedNodes,
      skippedNodes: d.nodes.length - emittedNodes,
      duplicateNodes: d.duplicateNodes,
    },
  };
}
