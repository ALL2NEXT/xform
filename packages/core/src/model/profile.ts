import type { FormatId } from "./target.js";
import type { Obj } from "./value.js";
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
  sourceVersion?: string;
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
