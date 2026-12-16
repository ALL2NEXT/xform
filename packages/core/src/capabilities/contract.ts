import type { FormatId } from "../model/target.js";

export type Evidence =
  | "runtime-verified"
  | "source-confirmed"
  | "documentation-confirmed"
  | "inferred"
  | "unknown";

export interface CoreCapability {
  core: string;
  feature: string;
  since: string;
  until?: string;
  deprecated?: string;
  removed?: string;
  requires?: string;
  fieldType?: string;
  defaultValue?: unknown;
  aliases?: string[];
  evidence: Evidence;
  reference: string;
}

export interface ClientCapability {
  version: string;
  reference: string;
  evidence: Evidence;
  protocols: string[];
  keys: string[];
}

// Kept as the public node-level capability view introduced in 0.2.
export interface FormatCapability {
  protocols: string[];
  transports: string[];
  dependencies: boolean;
}

export interface FormatSurface extends FormatCapability {
  id: FormatId;
  input: readonly ("links" | "profile" | "endpoint" | "wrapped")[];
  output: readonly ("nodes" | "outbounds" | "profile")[];
  endpoints: readonly ("wireguard" | "openvpn")[];
  groups: boolean;
  externalReferences: boolean;
  versioned: boolean;
  dialects: boolean;
  limitations: string;
}
