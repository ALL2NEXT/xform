import { checkCapabilities } from "../capabilities/check.js";
import { effectiveCore, knownVersion } from "../capabilities/cores/versions.js";
import { formatCapabilities } from "../capabilities/formats/registry.js";
import { type Diagnostic, issue } from "../diagnostics/diagnostic.js";
import type { DocumentAdapter } from "../formats/contract.js";
import { adapterFor } from "../formats/registry.js";
import type { DocumentIR } from "../model/document.js";
import type { NodeIR } from "../model/node.js";
import type { Options, TargetSpec } from "../model/target.js";
import { selectProfile } from "../transforms/profiles.js";
import { validateSemantics } from "../validation/document.js";
import { checkRepresentation } from "../validation/representation.js";

export type Plan = ReturnType<typeof planConversion>;

export function planConversion(
  document: DocumentIR,
  target: TargetSpec,
  options: Options,
) {
  const format = formatCapabilities[target.format];
  const adapter: DocumentAdapter = adapterFor(target.format);
  const full = target.scope === "profile";
  const diagnostics: Diagnostic[] = [
    ...document.diagnostics.map((x) => ({
      ...x,
      message: issue(x.code).message,
    })),
    ...validateSemantics(full ? document : { ...document, profiles: [] }),
  ].map((x) =>
    !full && x.stage === "profile"
      ? { ...x, target, severity: "info", status: "excluded-by-scope" }
      : { ...x, target },
  );
  function loss(
    code: string,
    path: string,
    excluded = false,
    stage = "projection",
  ) {
    diagnostics.push({
      ...issue(
        code,
        undefined,
        path,
        excluded ? "excluded-by-scope" : "unsupported",
        stage,
      ),
      target,
    });
  }
  const profile = selectProfile(
    document.profiles,
    full,
    !!adapter.output?.writeProfile,
    options,
    loss,
  );
  if (options.profile === "hydrate" && !options.hydrate)
    loss("PROFILE_LOSS", "hydrate");
  if (!document.nodes.length && !diagnostics.length)
    loss("INVALID_FIELD", "nodes");
  if (!format.output.includes(target.scope) && adapter.output)
    loss("PROFILE_LOSS", "scope");

  const names = new Map(document.nodes.map((n) => [n.id, n.name]));
  const graph = new Map<string, readonly string[]>(
    document.nodes.map((n) => [n.id, n.dependencies]),
  );
  const builtins = new Set(
    (profile ? (adapter.output?.builtins ?? []) : []).map((id) => "@" + id),
  );
  for (const id of builtins) names.set(id, id.slice(1));
  for (const g of profile?.groups ?? []) {
    names.set(g.id, g.name);
    graph.set(g.id, g.members);
  }

  const invalid = new Set(
    diagnostics.filter((x) => x.stage === "validate").map((x) => x.nodeId),
  );
  const valid = new Set(
    document.nodes
      .filter((n) => n.kind !== "opaque" && !invalid.has(n.id))
      .map((n) => n.id),
  );
  const bad = new Set(
    diagnostics.filter((x) => x.severity === "error").map((x) => x.nodeId),
  );
  const candidates = new Map<string, NodeIR>();
  for (const n of document.nodes) {
    if (bad.has(n.id)) continue;
    const findings =
      n.kind === "proxy"
        ? [
            ...checkRepresentation(adapter, n, target),
            ...checkCapabilities(n, target),
          ]
        : checkEndpoint(n, target);
    diagnostics.push(...findings);
    if (!findings.some((e) => e.severity === "error")) candidates.set(n.id, n);
  }
  const groups = new Set(
    format.groups
      ? (profile?.groups ?? []).filter((g) => !bad.has(g.id)).map((g) => g.id)
      : [],
  );
  return {
    target,
    options,
    adapter,
    full,
    diagnostics,
    loss,
    profile,
    names,
    graph,
    builtins,
    valid,
    candidates,
    groups,
  };
}

function checkEndpoint(n: NodeIR, target: TargetSpec) {
  const f = formatCapabilities[target.format],
    core = effectiveCore(target);
  const problems: Diagnostic[] = [];
  const add = (code: string, path: string, unknown = false) =>
    problems.push({
      ...issue(
        code,
        n,
        path,
        unknown ? "unknown" : "unsupported",
        unknown ? "analyze" : "encode",
      ),
      target,
    });
  if (
    n.kind !== "endpoint" ||
    !f.endpoints.includes(n.protocol) ||
    !f.output.length
  ) {
    add("PROTOCOL_UNSUPPORTED", "protocol");
    return problems;
  }
  if (Object.keys(n.extensions).length)
    add("FIELD_UNREPRESENTABLE", "extensions");
  if (n.dependencies.length && !f.dependencies)
    add("REFERENCE_DANGLING", "dependencies");
  if (target.client) add("CLIENT_CAPABILITY_UNKNOWN", "client", true);
  if (f.versioned && (!core || !knownVersion(core.name, core.version)))
    add("CORE_CAPABILITY_UNKNOWN", "core", true);
  return problems;
}
