import { checkCapabilities } from "../capabilities/check.js";
import type { ProxyNodeIR } from "../model/node.js";
import type { Target, TargetSpec } from "../model/target.js";
import { adapterFor } from "../formats/registry.js";
import { checkRepresentation } from "../validation/representation.js";

export const targetSpec = (target: Target): TargetSpec =>
  typeof target === "string" ? { format: target, scope: "nodes" } : target;

export function check(node: ProxyNodeIR, target: TargetSpec) {
  return [
    ...checkRepresentation(adapterFor(target.format), node, target),
    ...checkCapabilities(node, target),
  ];
}
