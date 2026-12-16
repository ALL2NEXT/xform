import type { CoreCapability } from "./contract.js";
import { compareVersion, isCore } from "./cores/versions.js";
import { rules } from "./registry.js";
import type { TargetSpec } from "../model/target.js";

export function resolveRule(
  rule: CoreCapability,
  version: string,
  features?: string[],
) {
  const start = compareVersion(version, rule.since);
  if (start === undefined) return "unknown";
  if (start < 0) return "unsupported";
  if (rule.removed && (compareVersion(version, rule.removed) ?? -1) >= 0)
    return "removed";
  if (rule.until && (compareVersion(version, rule.until) ?? -1) >= 0)
    return "unknown";
  if (rule.requires) {
    if (!features) return "unknown";
    if (!features.includes(rule.requires)) return "build-feature-required";
  }
  if (rule.deprecated && (compareVersion(version, rule.deprecated) ?? -1) >= 0)
    return "deprecated";
  return rule.evidence;
}

export function resolveFeature(core: TargetSpec["core"], feature: string) {
  if (!core || !isCore(core.name)) return "unknown";
  const rule = rules.find((r) => r.core === core.name && r.feature === feature);
  return rule ? resolveRule(rule, core.version, core.features) : "unknown";
}

export function supportsFeature(core: TargetSpec["core"], feature: string) {
  return [
    "deprecated",
    "runtime-verified",
    "source-confirmed",
    "documentation-confirmed",
  ].includes(resolveFeature(core, feature));
}
