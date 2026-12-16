import type { FormatCapability } from "../capabilities/contract.js";
import type { Diagnostic } from "../diagnostics/diagnostic.js";
import type { NodeIR, ProxyNodeIR } from "../model/node.js";
import type { ProfileIR } from "../model/profile.js";
import type { Base } from "../model/provenance.js";
import type { FormatId, TargetSpec } from "../model/target.js";
import type { ProxyCheck } from "./shared/check.js";
import type { Obj } from "../model/value.js";

/** Public node-only view retained for callers using the 0.2 registry. */
export interface FormatAdapter {
  id: FormatId;
  detect: (value: unknown) => boolean;
  decode: (value: unknown, base: Base) => ProxyNodeIR;
  encode: (node: ProxyNodeIR, target?: TargetSpec) => Obj | string;
  capabilities: FormatCapability;
}

export interface EncodedNode {
  value: Obj | string;
  placement?: "endpoint";
}

export interface DocumentParts {
  rows: unknown[];
  profile?: Obj;
}

export interface ProfileContext {
  target: TargetSpec;
  sourceVersion?: string;
  names: ReadonlyMap<string, string>;
  available: (id: string) => boolean;
  loss: (code: string, field: string) => void;
}

export interface DocumentAdapter {
  id: Exclude<FormatId, "base64">;
  checkProxy?: ProxyCheck;
  proxy?: Omit<FormatAdapter, "id" | "capabilities">;
  syntax?: "yaml";
  detectDocument?: (value: Obj) => boolean;
  detectText?: (text: string) => boolean;
  scanLine?: (text: string) => Iterable<string>;
  readDocument?: (input: string | Obj) => DocumentParts;
  decodeNode?: (raw: unknown, base: Base) => NodeIR | undefined;
  readProfile?: (
    profile: ProfileIR,
    raw: Obj,
    diagnostics: Diagnostic[],
  ) => void;
  nodeDiagnostics?: (node: NodeIR) => Diagnostic[];
  decodedSize?: (raw: unknown, node: NodeIR) => number;
  output?: {
    setDependency?: (row: Obj, dependency: string) => void;
    encodeNode?: (
      node: NodeIR,
      target: TargetSpec,
      dependency?: string,
    ) => EncodedNode;
    assemble: (nodes: readonly EncodedNode[], profile: Obj) => Obj | string;
    serialize?: (root: Obj) => string;
    writeProfile?: (profile: ProfileIR, context: ProfileContext) => Obj;
    validate?: (config: Obj, target: TargetSpec) => void;
    reservedKeys?: readonly string[];
    builtins?: readonly string[];
    maxNodes?: number;
    preserveName?: boolean;
    fragments?: (root: Obj) => { outbounds: Obj[]; endpoints: Obj[] };
  };
}

export function decodeNode(adapter: DocumentAdapter, raw: unknown, base: Base) {
  const node =
    adapter.decodeNode?.(raw, base) ?? adapter.proxy?.decode(raw, base);
  if (!node) throw Error("PROTOCOL_UNSUPPORTED");
  return node;
}

export function encodeNode(
  adapter: DocumentAdapter,
  node: NodeIR,
  target: TargetSpec,
  dependency?: string,
): EncodedNode {
  const output = adapter.output;
  if (node.kind === "proxy" && adapter.proxy && output) {
    const value = adapter.proxy.encode(node, target);
    if (dependency !== undefined && typeof value !== "string")
      output.setDependency?.(value, dependency);
    return { value };
  }
  if (output?.encodeNode) return output.encodeNode(node, target, dependency);
  throw Error("PROTOCOL_UNSUPPORTED");
}
