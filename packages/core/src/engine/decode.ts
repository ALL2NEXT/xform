import { str } from "../codecs/values.js";
import { decodeError, issue } from "../diagnostics/diagnostic.js";
import { decodeNode } from "../formats/contract.js";
import { adapterFor } from "../formats/registry.js";
import { mapOrigins } from "../formats/shared/origins.js";
import type { DocumentIR } from "../model/document.js";
import type { NodeIR } from "../model/node.js";
import type { ProfileIR } from "../model/profile.js";
import type { Base } from "../model/provenance.js";
import { defaults, type Options } from "../model/target.js";
import { merge, resolve } from "../transforms/document.js";
import { optionsOK } from "../validation/boundary.js";
import { type Budget, guard, limit } from "./input/budget.js";
import { type Block, scan } from "./input/scanner.js";

function decodeBlock(
  d: DocumentIR,
  { format, raw }: Block,
  sourceId: string,
  b: Budget,
  source: Options["source"],
) {
  const adapter = adapterFor(format);
  const parts = adapter.readDocument?.(raw) ?? { rows: [raw] };
  const nodes: NodeIR[] = [];
  for (const row of parts.rows) {
    limit(d.nodes.length >= b.limits.nodes);
    const id = sourceId + "n" + d.nodes.length;
    const base: Base = {
      sourceId,
      id,
      name: id,
      raw: row,
      origins: [],
      extensions: Object.create(null),
      dependencies: [],
    };
    let node: NodeIR;
    try {
      node = decodeNode(adapter, row, base);
      if (typeof row === "string" && node.kind === "proxy") {
        guard(node.extensions, b);
        if (node.transport.extra) guard(node.transport.extra, b);
        b.decoded += adapter.decodedSize?.(row, node) ?? 0;
        limit(b.decoded > b.limits.decoded);
      }
      if (adapter.nodeDiagnostics)
        d.diagnostics.push(...adapter.nodeDiagnostics(node));
    } catch (error) {
      const code = decodeError(error);
      if (code === "DECODE_LIMIT_EXCEEDED") throw error;
      node = { ...base, extensions: {}, kind: "opaque", protocol: "opaque" };
      d.diagnostics.push(
        issue(
          code,
          base,
          "",
          code === "FIELD_CONFLICT" ? "conflict" : "unsupported",
        ),
      );
    }
    nodes.push(node);
    d.nodes.push(node);
  }
  if (parts.profile) {
    const p: ProfileIR = {
      id: sourceId + "p" + d.profiles.length,
      format,
      sourceId,
      sourceVersion: source?.version,
      nodeIds: nodes.map((n) => n.id),
      groups: [],
      rules: [],
      ruleSets: [],
      extensions: {},
    };
    try {
      adapter.readProfile?.(p, parts.profile, d.diagnostics);
    } catch (error) {
      d.diagnostics.push({
        ...issue(decodeError(error)),
        sourceId,
        stage: "profile",
      });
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
    if (!Array.isArray(inputs)) throw Error("INVALID_FIELD");
    if (!inputs.length) return { ...d, diagnostics: [issue("FORMAT_UNKNOWN")] };
  } catch (error) {
    d.diagnostics.push(issue(decodeError(error)));
    return d;
  }
  const limits = { ...defaults, ...options.limits },
    b: Budget = { limits, decoded: 0, blocks: 0, aliases: 0 };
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
        decodeBlock(d, part, sourceId, b, options.source);
      }
    } catch (error) {
      const code = decodeError(error);
      d.diagnostics.push({ ...issue(code), sourceId });
      if (code === "DECODE_LIMIT_EXCEEDED") break;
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
    for (const origin of n.origins)
      Object.assign(origin, options.source, {
        protocol: n.protocol,
        rawType: Array.isArray(origin.raw) ? "array" : typeof origin.raw,
      });
  }
  merge(d, options.deduplicate ?? false);
  return d;
}
