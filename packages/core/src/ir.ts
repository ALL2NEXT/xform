import type { SecurityIR, TransportIR } from "./ir/layers.js";

export * from "./ir/layers.js";
export type Obj = Record<string, unknown>;
export type FormatId =
  | "uri"
  | "base64"
  | "mihomo"
  | "sing-box"
  | "xray"
  | "wireguard"
  | "openvpn"
  | "surge"
  | "loon"
  | "quantumult-x";
export interface TargetSpec {
  format: FormatId;
  scope: "nodes" | "outbounds" | "profile";
  core?: { name: string; version: string; features?: string[] };
  client?: { name: string; version?: string };
}
export type Target = TargetSpec | FormatId;
export interface Options {
  source?: { version?: string; dialect?: string };
  format?: FormatId;
  mode?: "strict" | "best-effort";
  deduplicate?: boolean;
  limits?: Partial<typeof defaults>;
  profile?: "first" | "last" | "strict" | "hydrate";
  hydrate?: { format: FormatId; config: Obj; version?: string };
}
export const defaults = {
  input: 2_000_000,
  output: 8_000_000,
  decoded: 4_000_000,
  depth: 48,
  unwrap: 3,
  nodes: 5000,
  blocks: 10000,
  aliases: 100,
};
export type FieldStatus =
  | "generated-by-preset"
  | "preserved"
  | "normalized"
  | "default-equivalent"
  | "extension-supported"
  | "excluded-by-scope"
  | "lossy"
  | "unsupported"
  | "conflict"
  | "unknown";
export interface Diagnostic {
  code: string;
  severity: "info" | "warning" | "error";
  stage: string;
  sourceId?: string;
  nodeId?: string;
  fieldPath: string;
  message: string;
  target?: TargetSpec;
  status: FieldStatus;
}
export interface Origin {
  rawType?: string;
  version?: string;
  dialect?: string;
  protocol?: string;
  alias?: boolean;
  sourceId: string;
  format: FormatId;
  path: string;
  raw: unknown;
  field: string;
  rule: string;
  addedBy?: "host" | "preset";
}
export interface Base {
  extensionOrigins?: Origin[];
  semanticId?: string;
  provenance?: {
    sourceId: string;
    name: string;
    nodeId: string;
    origins: Origin[];
  }[];
  id: string;
  sourceId: string;
  name: string;
  raw: unknown;
  extensions: Obj;
  origins: Origin[];
  dependencies: string[];
}
export type Security = SecurityIR;
export type Transport = TransportIR;
export type Protocol =
  | {
      protocol: "ssr";
      method: string;
      variant: string;
      variantParam?: string;
      obfs: string;
      obfsParam?: string;
      password: string;
    }
  | {
      protocol: "hysteria";
      auth?: string;
      authString?: string;
      upMbps: number;
      downMbps: number;
      obfs?: string;
    }
  | {
      protocol: "ss";
      method: string;
      password: string;
      plugin?: string;
      pluginOptions?: string;
    }
  | { protocol: "vmess"; uuid: string; alterId: number; cipher: string }
  | { protocol: "vless"; uuid: string; flow?: string; encryption?: string }
  | { protocol: "trojan"; password: string }
  | {
      protocol: "anytls";
      password: string;
      checkSeconds?: number;
      timeoutSeconds?: number;
      minIdle?: number;
    }
  | {
      protocol: "hysteria2";
      password: string;
      ports?: string[];
      upMbps?: number;
      downMbps?: number;
      hopSeconds?: number;
      obfs?: string;
      obfsPassword?: string;
    }
  | { protocol: "tuic"; uuid: string; password: string; congestion?: string }
  | {
      protocol: "http" | "socks";
      username?: string;
      password?: string;
      version?: string;
    };
export type ProxyNodeIR = Base &
  Protocol & {
    kind: "proxy";
    server: string;
    port: number;
    security: Security;
    transport: Transport;
    udp?: boolean;
    fastOpen?: boolean;
  };
export interface Peer {
  publicKey: string;
  preSharedKey?: string;
  address?: string;
  port?: number;
  allowed: string[];
  keepalive?: number;
}
export interface WireGuard {
  protocol: "wireguard";
  kind: "endpoint";
  addresses: string[];
  privateKey: string;
  peers: Peer[];
  mtu?: number;
  listenPort?: number;
}
export type EndpointNodeIR = Base &
  (
    | WireGuard
    | {
        kind: "endpoint";
        protocol: "openvpn";
        remotes: string[];
        directives?: { key: string; value: string; category: string }[];
      }
  );
export type NodeIR =
  | ProxyNodeIR
  | EndpointNodeIR
  | (Base & { kind: "opaque"; protocol: "opaque" });
export interface GroupIR {
  id: string;
  name: string;
  type: "select" | "urltest" | "fallback" | "load-balance";
  members: string[];
  options: Obj;
}
export type Predicate =
  | { op: "all" }
  | { op: "match"; field: string; values: string[]; noResolve: boolean }
  | { op: "and" | "or" | "not"; terms: Predicate[] };
export interface RuleIR {
  predicate?: Predicate;
  raw?: unknown;
  sourceFormat?: FormatId;
  match: string;
  args: string[];
  action: string;
  flags: string[];
}
export interface ProfileIR {
  id: string;
  sourceId: string;
  format: FormatId;
  nodeIds: string[];
  groups: GroupIR[];
  rules: RuleIR[];
  defaultRoute?: string;
  ruleSets: { id: string; name: string; raw: unknown }[];
  dns?: unknown;
  inbounds?: unknown;
  extensions: Obj;
}
export interface DocumentIR {
  schemaVersion: 1;
  nodes: NodeIR[];
  profiles: ProfileIR[];
  sources: { id: string; raw: string; formats: FormatId[] }[];
  diagnostics: Diagnostic[];
  duplicateNodes: number;
}
export interface FieldReport {
  mapping?: string;
  sourcePath?: string;
  outputPath?: string;
  sourceId?: string;
  nodeId?: string;
  fieldPath: string;
  status: FieldStatus;
  rule?: string;
  addedBy?: "preset" | "host";
}
export interface ConversionResult {
  fields: FieldReport[];
  status: "complete" | "partial" | "failed";
  output: string | null;
  nodes: NodeIR[];
  extractedProfiles: ProfileIR[];
  diagnostics: Diagnostic[];
  statistics: {
    inputNodes: number;
    validNodes: number;
    emittedNodes: number;
    skippedNodes: number;
    duplicateNodes: number;
  };
}
export function issue(
  code: string,
  node?: Pick<Base, "sourceId" | "id">,
  fieldPath = "",
  status: FieldStatus = "unsupported",
  stage = "decode",
): Diagnostic {
  return {
    code,
    nodeId: node?.id,
    sourceId: node?.sourceId,
    stage,
    fieldPath,
    status,
    severity:
      status === "excluded-by-scope"
        ? "info"
        : status === "unknown" || status === "lossy"
          ? "warning"
          : "error",
    message: messages[code] ?? code.replace(/_/g, " ").toLowerCase(),
  };
}
const messages: Record<string, string> = {
  FIELD_UNREPRESENTABLE: "Target cannot represent this field",
  SECURITY_SEMANTIC_LOSS:
    "Cannot preserve security or connection settings safely",
  PROFILE_LOSS: "Profile content omitted",
  REFERENCE_DANGLING: "Required reference missing or ambiguous",
  CORE_CAPABILITY_UNKNOWN: "Core support has not been verified",
  FIELD_CONFLICT: "Conflicting values for one field",
  PROTOCOL_UNSUPPORTED: "No verified mapping for protocol",
};
export function obj(x: unknown): Obj {
  if (!x || typeof x !== "object" || Array.isArray(x))
    throw Error("INVALID_FIELD");
  return x as Obj;
}
export function list(x: unknown): unknown[] {
  if (!Array.isArray(x)) throw Error("INVALID_FIELD");
  return x;
}
export function str(x: unknown): string {
  if (typeof x !== "string") throw Error("INVALID_FIELD");
  return x;
}
export function int(x: unknown): number {
  if (
    (typeof x !== "string" && typeof x !== "number") ||
    !/^\d+$/.test(String(x)) ||
    !Number.isSafeInteger(Number(x))
  )
    throw Error("INVALID_FIELD");
  return Number(x);
}
export function bool(x: unknown) {
  if ([true, 1, "1", "true"].includes(x as string)) return true;
  if ([false, 0, "0", "false"].includes(x as string)) return false;
  throw Error("INVALID_FIELD");
}
export const clean = <T>(x: T): T => JSON.parse(JSON.stringify(x));
