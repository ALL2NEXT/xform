import { mapOrigins } from "./audit.js";
import { errorCode, optionsOK } from "./boundary.js";
import { isIni } from "./formats/ini.js";
import { openvpn } from "./formats/openvpn.js";
import { readWG } from "./formats/wireguard.js";
import {
  type Base,
  type DocumentIR,
  defaults,
  issue,
  list,
  type NodeIR,
  type Options,
  obj,
  type ProfileIR,
  str,
} from "./ir.js";
import { extract, merge, resolve } from "./profiles.js";
import { adapters } from "./registry.js";
import { type Block, type Budget, guard, limit, scan } from "./scanner.js";

function code(e: unknown) {
  if (
    e instanceof RangeError ||
    (e instanceof Error && /maxDepth|maxTotalMergeKeys/.test(e.message))
  )
    return "DECODE_LIMIT_EXCEEDED";
  return e instanceof Error &&
    [
      "DECODE_LIMIT_EXCEEDED",
      "INVALID_FIELD",
      "FIELD_CONFLICT",
      "FORMAT_UNKNOWN",
      "FORMAT_AMBIGUOUS",
      "PROTOCOL_UNSUPPORTED",
      "FIELD_UNREPRESENTABLE",
      "TRANSPORT_UNSUPPORTED",
      "SECURITY_SEMANTIC_LOSS",
      "PROFILE_LOSS",
    ].includes(e.message)
    ? e.message
    : "INVALID_FIELD";
}

function endpoint(raw: string, base: Base, wg: boolean): NodeIR {
  if (!wg) return openvpn(raw, base);
  return readWG(raw, base);
}
function block(
  d: DocumentIR,
  { format, raw }: Block,
  sourceId: string,
  b: Budget,
) {
  const nodes: NodeIR[] = [],
    root = typeof raw === "string" ? undefined : raw;
  const p: ProfileIR = {
    id: sourceId + "p" + d.profiles.length,
    format,
    sourceId,
    nodeIds: [],
    groups: [],
    rules: [],
    ruleSets: [],
    extensions: {},
  };
  const rows = root
    ? format === "mihomo" || isIni(format)
      ? list(root.proxies)
      : [...list(root.outbounds ?? []), ...list(root.endpoints ?? [])]
    : [raw];
  for (const row of rows) {
    limit(d.nodes.length >= b.limits.nodes);
    const id = sourceId + "n" + d.nodes.length,
      base: Base = {
        sourceId,
        id,
        name: id,
        raw: row,
        origins: [],
        extensions: Object.create(null),
        dependencies: [],
      };
    try {
      const adapter = adapters[format];
      let n: NodeIR;
      if (format === "sing-box" && obj(row).type === "wireguard")
        n = readWG(obj(row), base);
      else if (!adapter) {
        n = endpoint(str(row), base, format === "wireguard");
        if (format === "openvpn")
          d.diagnostics.push(issue("PROTOCOL_UNSUPPORTED", base));
        if (
          n.protocol === "openvpn" &&
          n.directives?.some((v) => ["resource", "active"].includes(v.category))
        )
          d.diagnostics.push(issue("RESOURCE_REQUIRED", base));
      } else if (
        format === "sing-box" &&
        ["selector", "urltest"].includes(String(obj(row).type))
      ) {
        const { type, tag, outbounds, ...options } = obj(row);
        if (
          typeof tag !== "string" ||
          !Array.isArray(outbounds) ||
          outbounds.some((v) => typeof v !== "string")
        ) {
          p.extensions.invalidGroup = row;
          d.diagnostics.push({
            ...issue("PROFILE_LOSS"),
            stage: "profile",
            sourceId,
          });
          continue;
        }
        p.groups.push({
          id: p.id + "g" + p.groups.length,
          name: str(tag),
          type: type === "selector" ? "select" : "urltest",
          members: list(outbounds).map(str),
          options,
        });
        continue;
      } else n = adapter.decode(row, base);
      if (typeof row === "string" && n.kind === "proxy") {
        guard(n.extensions, b);
        if (n.transport.extra) guard(n.transport.extra, b);
        if (n.protocol === "vmess" || n.protocol === "ssr") {
          b.decoded += row.length;
          limit(b.decoded > b.limits.decoded);
        }
      }
      nodes.push(n);
      d.nodes.push(n);
    } catch (e) {
      if (code(e) === "DECODE_LIMIT_EXCEEDED") throw e;
      const n: NodeIR = {
        ...base,
        origins: base.origins,
        extensions: {},
        kind: "opaque",
        protocol: "opaque",
      };
      nodes.push(n);
      d.nodes.push(n);
      d.diagnostics.push(
        issue(
          code(e),
          base,
          "",
          code(e) === "FIELD_CONFLICT" ? "conflict" : "unsupported",
        ),
      );
    }
  }
  if (root) {
    p.nodeIds = nodes.map((n) => n.id);
    try {
      extract(p, root, nodes);
    } catch (e) {
      d.diagnostics.push({ ...issue(code(e)), sourceId, stage: "profile" });
    }
    resolve(p, nodes, d);
    d.profiles.push(p);
  }
}
export function parseBatch(
  inputs: readonly string[],
  options: Options = {},
): DocumentIR {
  const d: DocumentIR = {
    schemaVersion: 1,
    nodes: [],
    profiles: [],
    sources: [],
    diagnostics: [],
    duplicateNodes: 0,
  };
  try {
    optionsOK(options);
    list(inputs);
    if (!inputs.length) return { ...d, diagnostics: [issue("FORMAT_UNKNOWN")] };
  } catch (e) {
    d.diagnostics.push(issue(errorCode(e)));
    return d;
  }
  const limits = { ...defaults, ...options.limits },
    b: Budget = { limits, decoded: 0, blocks: 0, aliases: 0 };
  if (
    Object.values(limits).some((x) => !Number.isSafeInteger(x) || x < 0) ||
    limits.depth > 256 ||
    limits.unwrap > 32
  ) {
    d.diagnostics.push(issue("INVALID_FIELD", undefined, "limits"));
    return d;
  }
  let total = 0;
  for (const input of inputs) {
    const sourceId = "s" + d.sources.length;
    try {
      total += str(input).length;
      limit(total > limits.input || d.sources.length >= limits.blocks);
      const source: DocumentIR["sources"][number] = {
        id: sourceId,
        raw: input,
        formats: [],
      };
      d.sources.push(source);
      for (const part of scan(input, b, options.format)) {
        if (!source.formats.includes(part.format))
          source.formats.push(part.format);
        block(d, part, sourceId, b);
      }
    } catch (e) {
      d.diagnostics.push({ ...issue(code(e)), sourceId });
      if (code(e) === "DECODE_LIMIT_EXCEEDED") break;
    }
  }
  for (const n of d.nodes) {
    mapOrigins(n);
    const format = d.sources[Number(n.sourceId.slice(1))]?.formats[0];
    if (Object.keys(n.extensions).length)
      n.extensionOrigins = Object.entries(n.extensions).map(([path, raw]) => ({
        sourceId: n.sourceId,
        format: n.origins[0]?.format ?? format,
        path,
        raw,
        rawType: Array.isArray(raw) ? "array" : typeof raw,
        field: "extensions." + path,
        protocol: n.protocol,
        rule: "unmapped",
        ...options.source,
      }));
  }
  for (const n of d.nodes)
    for (const origin of n.origins)
      Object.assign(origin, {
        ...options.source,
        protocol: n.protocol,
        rawType: Array.isArray(origin.raw) ? "array" : typeof origin.raw,
      });
  merge(d, options.deduplicate ?? false);
  return d;
}
export const parse = (input: string, options?: Options) =>
  parseBatch([input], options);
export const detect = (input: string, options?: Options) => {
  const d = parse(input, options),
    formats = d.sources[0]?.formats ?? [];
  return {
    format:
      formats.length === 1 ? formats[0] : formats.length ? "mixed" : "unknown",
    formats,
    diagnostics: d.diagnostics,
  };
};
