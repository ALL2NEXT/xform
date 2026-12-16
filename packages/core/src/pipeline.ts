import { auditRow, leaves } from "./audit.js";
import {
  documentOK,
  errorCode,
  inspect,
  optionsOK,
  targetOK,
} from "./boundary.js";
import { coreCapabilities } from "./capabilities/rules.js";
import { check, targetSpec, validate } from "./capabilities.js";
import { encodeBase64 } from "./codecs.js";
import { checkFinal } from "./finalize.js";
import { isIni } from "./formats/ini.js";
import { writeWG } from "./formats/wireguard.js";
import { external, logical, renderPredicate } from "./ir/rules.js";
import {
  type ConversionResult,
  clean,
  type Diagnostic,
  type DocumentIR,
  issue,
  type Obj,
  type Options,
  obj,
  type ProfileIR,
  type Target,
} from "./ir.js";
import { parse, parseBatch } from "./parse.js";
import { adapters } from "./registry.js";
import { yaml } from "./scanner.js";

function hasPolicy(p: ProfileIR) {
  return !!(
    p.groups.length ||
    p.rules.length ||
    p.defaultRoute !== undefined ||
    p.ruleSets.length ||
    p.dns !== undefined ||
    p.inbounds !== undefined ||
    Object.keys(p.extensions).length
  );
}
function project(
  d: DocumentIR,
  to: Target,
  options: Options = {},
): ConversionResult {
  const target = targetSpec(to),
    f = target.format,
    adapter = adapters[f],
    full = target.scope === "profile",
    m = f === "mihomo",
    link = f === "uri" || f === "base64";
  const diagnostics: Diagnostic[] = [
    ...d.diagnostics.map((x) => ({ ...x, message: issue(x.code).message })),
    ...validate(full ? d : { ...d, profiles: [] }),
  ].map((x) =>
    !full && x.stage === "profile"
      ? { ...x, target, severity: "info", status: "excluded-by-scope" }
      : { ...x, target },
  );
  const loss = (code: string, path: string, excluded = false) =>
    diagnostics.push({
      ...issue(
        code,
        undefined,
        path,
        excluded ? "excluded-by-scope" : "unsupported",
        "projection",
      ),
      target,
    });
  const policies = d.profiles.filter(hasPolicy);
  let profile: ProfileIR | undefined;
  if (policies.length) {
    if (!full || options.profile === "hydrate")
      loss("PROFILE_LOSS", "profiles", true);
    else if (
      link ||
      (policies.length > 1 &&
        (!options.profile || options.profile === "strict"))
    )
      loss("PROFILE_LOSS", "profiles");
    else {
      profile = policies[options.profile === "last" ? policies.length - 1 : 0];
      if (policies.length > 1) loss("PROFILE_LOSS", "profiles", true);
    }
  }
  if (options.profile === "hydrate" && !options.hydrate)
    loss("PROFILE_LOSS", "hydrate");
  if (!d.nodes.length && !diagnostics.length) loss("INVALID_FIELD", "nodes");
  if (full && (link || isIni(f))) loss("PROFILE_LOSS", "scope");
  const names = new Map(d.nodes.map((n) => [n.id, n.name]));
  names.set("@DIRECT", "DIRECT");
  names.set("@REJECT", "REJECT");
  const rows = new Map<string, Obj | string>();
  for (const n of d.nodes)
    if (n.kind === "proxy") diagnostics.push(...check(n, target));
    else if (
      n.protocol !== "wireguard" &&
      !diagnostics.some((e) => e.nodeId === n.id && e.severity === "error")
    )
      diagnostics.push({
        ...issue(
          "PROTOCOL_UNSUPPORTED",
          n,
          "protocol",
          "unsupported",
          "encode",
        ),
        target,
      });
  const bad = new Set(
    diagnostics.filter((x) => x.severity === "error").map((x) => x.nodeId),
  );
  const invalid = new Set(
    diagnostics.filter((x) => x.stage === "validate").map((x) => x.nodeId),
  );
  const valid = new Set(
    d.nodes
      .filter((n) => n.kind === "proxy" && !invalid.has(n.id))
      .map((n) => n.id),
  );
  const allowed = new Set(
    d.nodes.filter((n) => valid.has(n.id) && !bad.has(n.id)).map((n) => n.id),
  );
  const endpoints: Obj[] = [],
    endpointIds = new Set<string>();
  const reports: ConversionResult["fields"] = [];
  function audited(n: DocumentIR["nodes"][number], row: Obj | string) {
    const result = auditRow(n, row, f, names);
    reports.push(...result.reports);
    for (const e of result.errors) diagnostics.push({ ...e, target });
    return !result.errors.length;
  }
  for (const n of d.nodes)
    if (n.protocol === "wireguard") {
      try {
        const { legacy, row } = writeWG(n, target);
        if (
          f === "sing-box" &&
          target.core &&
          !coreCapabilities["sing-box"].includes(target.core.version)
        )
          diagnostics.push({
            ...issue(
              "CORE_CAPABILITY_UNKNOWN",
              n,
              "core",
              "unknown",
              "analyze",
            ),
            target,
          });
        if (target.client)
          diagnostics.push({
            ...issue(
              "CLIENT_CAPABILITY_UNKNOWN",
              n,
              "client",
              "unknown",
              "analyze",
            ),
            target,
          });
        if (!audited(n, row)) continue;
        if (legacy || typeof row === "string") rows.set(n.id, row);
        else {
          endpoints.push(row);
          endpointIds.add(n.id);
        }
        valid.add(n.id);
        allowed.add(n.id);
      } catch (e) {
        diagnostics.push({
          ...issue(
            e instanceof Error ? e.message : "INVALID_FIELD",
            n,
            "wireguard",
            "unsupported",
            "encode",
          ),
          target,
        });
      }
    }
  const deps = new Map(d.nodes.map((n) => [n.id, n.dependencies]));
  if (profile)
    for (const g of profile.groups) {
      names.set(g.id, g.name);
      deps.set(g.id, g.members);
      if (!bad.has(g.id)) allowed.add(g.id);
    }
  const memo = new Map<string, boolean>();
  function ready(id: string, depth = 0): boolean {
    if (depth > 128) return false;
    if (m && profile && (id === "@DIRECT" || id === "@REJECT")) return true;
    if (memo.has(id)) return !!memo.get(id);
    memo.set(id, false);
    const ok =
      allowed.has(id) &&
      (deps.get(id) ?? []).every((dep) => ready(dep, depth + 1));
    memo.set(id, ok);
    return ok;
  }
  for (const n of d.nodes) {
    if (!adapter || n.kind !== "proxy" || !allowed.has(n.id)) continue;
    if (!ready(n.id)) {
      diagnostics.push({
        ...issue(
          "REFERENCE_DANGLING",
          n,
          "dependencies",
          "unsupported",
          "encode",
        ),
        target,
      });
      continue;
    }
    try {
      const row = adapter.encode(n, target);
      if (typeof row !== "string" && n.dependencies.length) {
        const name = names.get(n.dependencies[0]);
        if (f === "xray")
          obj(row.streamSettings).sockopt = { dialerProxy: name };
        else row[m ? "dialer-proxy" : "detour"] = name;
      }
      if (!audited(n, row)) {
        allowed.delete(n.id);
        continue;
      }
      rows.set(n.id, row);
    } catch (e) {
      allowed.delete(n.id);
      diagnostics.push({
        ...issue(
          e instanceof Error && e.message === "FIELD_UNREPRESENTABLE"
            ? e.message
            : "INVALID_FIELD",
          n,
          "",
          "unsupported",
          "encode",
        ),
        target,
      });
    }
  }
  memo.clear();
  for (const n of d.nodes)
    if (rows.has(n.id) && !ready(n.id)) {
      rows.delete(n.id);
      diagnostics.push({
        ...issue(
          "REFERENCE_DANGLING",
          n,
          "dependencies",
          "unsupported",
          "encode",
        ),
        target,
      });
    }
  if (profile)
    for (const g of profile.groups)
      if (!g.members.some((id) => ready(id)))
        loss("GROUP_EMPTY", "groups.members");
  const values = [...rows.values()],
    config: Obj = {};
  if (profile) {
    const p = profile;
    if (
      Object.keys(p.extensions).length ||
      ((p.format !== f ||
        !target.core ||
        target.core.name !== f ||
        !coreCapabilities[f]?.includes(target.core.version) ||
        options.source?.version !== target.core.version) &&
        (p.dns !== undefined || p.inbounds !== undefined))
    )
      loss("PROFILE_LOSS", "profiles.extensions");
    else {
      if (p.dns !== undefined) config.dns = p.dns;
      if (p.inbounds !== undefined) config.inbounds = p.inbounds;
    }
    if (p.groups.length) {
      if (
        f === "xray" ||
        p.groups.some(
          (g) =>
            !ready(g.id) ||
            (p.format !== f &&
              (Object.keys(g.options).length || g.type !== "select")) ||
            "default" in g.options ||
            "use" in g.options,
        )
      )
        loss("PROFILE_LOSS", "groups");
      else {
        const groups = p.groups.map((g) =>
          m
            ? {
                ...g.options,
                name: g.name,
                type: g.type === "urltest" ? "url-test" : g.type,
                proxies: g.members.map((id) => names.get(id)),
              }
            : {
                ...g.options,
                type: g.type === "select" ? "selector" : "urltest",
                tag: g.name,
                outbounds: g.members.map((id) => names.get(id)),
              },
        );
        if (m) config["proxy-groups"] = groups;
        else values.unshift(...groups);
      }
    }
    if (p.rules.length || p.defaultRoute !== undefined) {
      const rules = [...p.rules];
      if (p.defaultRoute !== undefined)
        rules.push({
          match: "MATCH",
          args: [],
          flags: [],
          action: p.defaultRoute,
        });
      if (
        rules.some(
          (r) =>
            !ready(r.action) || r.match === "RULE-SET" || external(r.predicate),
        )
      )
        loss("PROFILE_LOSS", "rules");
      else if (m) {
        if (
          rules.some((r) =>
            [...(logical(r.predicate) ? [] : r.args), names.get(r.action)].some(
              (v) => v?.includes(","),
            ),
          )
        )
          loss("PROFILE_LOSS", "rules");
        else
          config.rules = rules.flatMap((r) =>
            r.predicate && logical(r.predicate)
              ? [renderPredicate(r.predicate) + "," + names.get(r.action)]
              : (r.args.length ? r.args : [undefined]).map((arg) =>
                  [
                    r.match,
                    ...(arg === undefined ? [] : [arg]),
                    names.get(r.action),
                    ...r.flags,
                  ].join(","),
                ),
          );
      } else if (f === "sing-box") {
        const last = rules[rules.length - 1],
          final =
            last?.match === "MATCH"
              ? names.get(rules.pop()?.action ?? "")
              : undefined;
        if (
          rules.some(
            (r) =>
              !["DOMAIN", "DOMAIN-KEYWORD"].includes(r.match) || r.flags.length,
          )
        )
          loss("PROFILE_LOSS", "rules");
        else
          config.route = {
            final,
            rules: rules.map((r) => ({
              [r.match === "DOMAIN" ? "domain" : "domain_keyword"]: r.args,
              outbound: names.get(r.action),
            })),
          };
      } else loss("PROFILE_LOSS", "rules");
    }
  }
  if (options.hydrate) {
    const h = options.hydrate;
    if (
      !full ||
      link ||
      h.format !== f ||
      (h.version !== undefined && target.core?.name !== f) ||
      (h.version && h.version !== target.core?.version) ||
      Object.keys(h.config).some(
        (k) =>
          [
            "__proto__",
            "constructor",
            "prototype",
            "proxies",
            "outbounds",
            "endpoints",
          ].includes(k) || k in config,
      )
    )
      loss("FIELD_CONFLICT", "hydrate");
    else {
      Object.assign(config, h.config);
      for (const key of Object.keys(h.config))
        diagnostics.push({
          ...issue(
            "PRESET_ADDED",
            undefined,
            key,
            "generated-by-preset",
            "hydrate",
          ),
          severity: "info",
          target,
        });
    }
  }
  if (f === "wireguard" && options.hydrate)
    loss("FIELD_UNREPRESENTABLE", "hydrate");
  if (f === "wireguard" && rows.size > 1)
    loss("FIELD_UNREPRESENTABLE", "interfaces");
  if (full && !link && !isIni(f) && f !== "wireguard")
    try {
      checkFinal(f, config, values, endpoints, target.core?.version);
    } catch (e) {
      loss(errorCode(e), "final");
    }
  const partial = diagnostics.some((x) => x.severity !== "info");
  const refused =
    (f === "wireguard" && rows.size !== 1) ||
    (!rows.size && !endpoints.length) ||
    (partial &&
      (options.mode === "strict" ||
        (full && diagnostics.some((x) => x.severity === "error")))) ||
    (options.hydrate && !full);
  let output: string | null = null;
  if (!refused) {
    if (f === "wireguard") output = String(values[0]);
    else if (isIni(f))
      output =
        (f === "quantumult-x" ? "[server_local]" : "[Proxy]") +
        "\n" +
        values.join("\n");
    else if (link) {
      const lines = values.join("\n");
      output = f === "uri" ? lines : encodeBase64(lines);
    } else {
      if (endpoints.length) config.endpoints = endpoints;
      config[m ? "proxies" : "outbounds"] = values;
      inspect(config, options.limits?.output ?? 8_000_000, 270);
      output = m ? yaml(clean(config)) : JSON.stringify(config, null, 2);
    }
  }
  if (output && output.length > (options.limits?.output ?? 8_000_000)) {
    output = null;
    loss("DECODE_LIMIT_EXCEEDED", "output");
  }
  const emittedNodes = output === null ? 0 : rows.size + endpoints.length;
  return {
    fields: [
      ...reports.map((r) =>
        output && r.nodeId && (rows.has(r.nodeId) || endpointIds.has(r.nodeId))
          ? r
          : { ...r, status: "unsupported" as const },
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
        addedBy: x.stage === "hydrate" ? ("preset" as const) : undefined,
      })),
    ],
    status: output === null ? "failed" : partial ? "partial" : "complete",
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
export function encode(
  d: DocumentIR,
  to: Target,
  options: Options = {},
): ConversionResult {
  try {
    optionsOK(options);
    targetOK(to);
    documentOK(d, options);
    return project(d, to, options);
  } catch (e) {
    return {
      status: "failed",
      output: null,
      nodes: [],
      extractedProfiles: [],
      fields: [],
      diagnostics: [
        issue(errorCode(e), undefined, "input", "unsupported", "validate"),
      ],
      statistics: {
        inputNodes: 0,
        validNodes: 0,
        duplicateNodes: 0,
        skippedNodes: 0,
        emittedNodes: 0,
      },
    };
  }
}
export const convert = (input: string, target: Target, o?: Options) =>
  encode(parse(input, o), target, o);
export const convertBatch = (
  inputs: readonly string[],
  target: Target,
  o?: Options,
) => encode(parseBatch(inputs, o), target, o);
export const analyze = (d: DocumentIR, target: Target, o?: Options) =>
  encode(d, target, o).diagnostics;
export function emitOutbounds(
  d: DocumentIR,
  to: Target,
  o?: Options,
): { outbounds: Obj[]; endpoints: Obj[]; diagnostics: Diagnostic[] } {
  try {
    targetOK(to);
  } catch {
    return {
      outbounds: [],
      endpoints: [],
      diagnostics: [issue("INVALID_FIELD")],
    };
  }
  const target = { ...targetSpec(to), scope: "outbounds" as const };
  if (target.format !== "sing-box" && target.format !== "xray")
    return {
      outbounds: [],
      endpoints: [],
      diagnostics: [issue("FIELD_UNREPRESENTABLE")],
    };
  const { output, diagnostics } = encode(d, target, o);
  const fragments = output ? JSON.parse(output) : {};
  return {
    outbounds: fragments.outbounds ?? [],
    endpoints: fragments.endpoints ?? [],
    diagnostics,
  };
}

export function emitFragments(
  d: DocumentIR,
  target: Target,
  options?: Options,
) {
  const result = encode(d, target, options);
  const spec = result.output ? targetSpec(target) : undefined;
  const json =
    result.output && (spec?.format === "sing-box" || spec?.format === "xray")
      ? JSON.parse(result.output)
      : {};
  return {
    outbounds: (json.outbounds ?? []) as Obj[],
    endpoints: (json.endpoints ?? []) as Obj[],
    output: result.output,
    status: result.status,
    fields: result.fields,
    diagnostics: result.diagnostics,
  };
}
