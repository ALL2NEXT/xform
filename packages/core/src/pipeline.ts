import { check, targetSpec, validate } from "./capabilities.js";
import { encodeBase64 } from "./codecs.js";
import { isIni } from "./formats/ini.js";
import { writeWG } from "./formats/wireguard.js";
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
export function encode(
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
  const diagnostics: Diagnostic[] = [...d.diagnostics, ...validate(d)].map(
    (x) => ({ ...x, target }),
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
  const endpoints: Obj[] = [];
  for (const n of d.nodes)
    if (n.protocol === "wireguard") {
      try {
        const { legacy, row } = writeWG(n, target);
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
        if (legacy) rows.set(n.id, row);
        else endpoints.push(row);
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
      const row = adapter.encode(n);
      if (typeof row !== "string" && n.dependencies.length) {
        const name = names.get(n.dependencies[0]);
        if (f === "xray")
          obj(row.streamSettings).sockopt = { dialerProxy: name };
        else row[m ? "dialer-proxy" : "detour"] = name;
      }
      rows.set(n.id, row);
    } catch (e) {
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
  const values = [...rows.values()],
    config: Obj = {};
  if (profile) {
    const p = profile;
    if (
      Object.keys(p.extensions).length ||
      p.dns !== undefined ||
      p.inbounds !== undefined
    )
      loss("PROFILE_LOSS", "profiles.extensions");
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
      if (rules.some((r) => !ready(r.action) || r.match === "RULE-SET"))
        loss("PROFILE_LOSS", "rules");
      else if (m) {
        if (
          rules.some((r) =>
            [...r.args, names.get(r.action)].some((v) => v?.includes(",")),
          )
        )
          loss("PROFILE_LOSS", "rules");
        else
          config.rules = rules.flatMap((r) =>
            (r.args.length ? r.args : [undefined]).map((arg) =>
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
          ...issue("PRESET_ADDED", undefined, key, "preserved", "hydrate"),
          severity: "info",
          target,
        });
    }
  }
  const partial = diagnostics.some((x) => x.severity !== "info");
  const refused =
    (!rows.size && !endpoints.length) ||
    (partial &&
      (options.mode === "strict" ||
        (full && diagnostics.some((x) => x.severity === "error")))) ||
    (options.hydrate && !full);
  let output: string | null = null;
  if (!refused) {
    if (isIni(f))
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
      output = m ? yaml(clean(config)) : JSON.stringify(config, null, 2);
    }
  }
  const emittedNodes = output === null ? 0 : rows.size + endpoints.length;
  return {
    fields: [
      ...d.nodes.flatMap((n) =>
        n.origins.map((o) => ({
          nodeId: n.id,
          sourceId: n.sourceId,
          fieldPath: o.field,
          rule: o.rule,
          status:
            output && rows.has(n.id)
              ? ("normalized" as const)
              : ("unsupported" as const),
        })),
      ),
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
