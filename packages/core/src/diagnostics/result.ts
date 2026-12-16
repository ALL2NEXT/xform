import type { Diagnostic, FieldStatus } from "./diagnostic.js";
import type { NodeIR } from "../model/node.js";
import type { ProfileIR } from "../model/profile.js";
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
