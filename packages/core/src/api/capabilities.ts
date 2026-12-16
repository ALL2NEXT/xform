import { clientCapabilities } from "../capabilities/clients/registry.js";
import { clientRule } from "../capabilities/clients/resolver.js";
import {
  coreCapabilities,
  coreVersions,
  defaultVersions,
  effectiveCore,
  knownVersion,
} from "../capabilities/cores/versions.js";
import { formatCapabilities } from "../capabilities/formats/registry.js";
import { rules } from "../capabilities/registry.js";
import { resolveRule } from "../capabilities/resolver.js";
import { issue } from "../diagnostics/diagnostic.js";
import type { FormatId, Target } from "../model/target.js";
import { targetOK } from "../validation/boundary.js";

export * from "../capabilities/contract.js";
export { clientCapabilities } from "../capabilities/clients/registry.js";
export { clientKnown, clientRule } from "../capabilities/clients/resolver.js";
export { encryptionKnown } from "../capabilities/cores/encryption.js";
export {
  compareVersion,
  coreCapabilities,
  coreVersions,
  defaultVersions,
} from "../capabilities/cores/versions.js";
export { rules } from "../capabilities/registry.js";
export { resolveRule } from "../capabilities/resolver.js";

export function getSupportedFormats() {
  return Object.values(formatCapabilities).map((f) => ({
    format: f.id,
    input: f.input.length > 0,
    output: f.output.length > 0,
    profile: f.versioned ? "partial" : "unsupported",
    protocols: getSupportedProtocols(f.id),
    versions: coreCapabilities[f.id] ?? [],
    limitations: f.limitations,
    capabilities: f,
  }));
}
export function getSupportedProtocols(f?: FormatId): string[] {
  if (f === undefined)
    return [
      ...new Set(
        Object.keys(formatCapabilities).flatMap((id) =>
          getSupportedProtocols(id as FormatId),
        ),
      ),
    ];
  if (!Object.prototype.hasOwnProperty.call(formatCapabilities, f)) return [];
  const capability = formatCapabilities[f];
  return [...capability.protocols, ...capability.endpoints];
}
export function getCapabilities(target?: Target) {
  try {
    const t = target === undefined ? undefined : targetOK(target),
      c = t && clientRule(t),
      core = t && effectiveCore(t);
    return {
      formats: getSupportedFormats().filter((f) => !t || f.format === t.format),
      cores: coreCapabilities,
      coreVersions,
      defaultVersions,
      clients: clientCapabilities,
      client: c ?? { evidence: "unknown" },
      rules: rules
        .filter((r) => !core || r.core === core.name)
        .map((r) => ({
          ...r,
          state: core ? reportedState(r, core) : "unknown",
        })),
      diagnostics: [],
    };
  } catch {
    return { diagnostics: [issue("INVALID_FIELD")] };
  }
}

function reportedState(
  rule: (typeof rules)[number],
  core: NonNullable<ReturnType<typeof effectiveCore>>,
) {
  const state = resolveRule(rule, core.version, core.features);
  return !knownVersion(core.name, core.version) &&
    [
      "source-confirmed",
      "documentation-confirmed",
      "runtime-verified",
    ].includes(state)
    ? "inferred"
    : state;
}
