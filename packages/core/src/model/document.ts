import type { FormatId } from "./target.js";
import type { NodeIR } from "./node.js";
import type { ProfileIR } from "./profile.js";
import type { Diagnostic } from "../diagnostics/diagnostic.js";
export interface DocumentIR {
  schemaVersion: 1;
  nodes: NodeIR[];
  profiles: ProfileIR[];
  sources: { id: string; raw: string; formats: FormatId[] }[];
  diagnostics: Diagnostic[];
  duplicateNodes: number;
}
