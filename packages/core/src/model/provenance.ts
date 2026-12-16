import type { FormatId } from "./target.js";
import type { Obj } from "./value.js";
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
