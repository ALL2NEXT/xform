import { list, obj } from "../../codecs/values.js";
import type { Obj } from "../../model/value.js";
import type { DocumentParts, EncodedNode } from "../contract.js";

export function document(raw: string | Obj, nodeKey: string): DocumentParts {
  const root = obj(raw);
  return { rows: list(root[nodeKey] ?? []), profile: root };
}

export function outbounds(nodes: readonly EncodedNode[], profile: Obj) {
  const endpoints = nodes
    .filter((row) => row.placement === "endpoint")
    .map((row) => row.value);
  const rows = nodes
    .filter((row) => row.placement !== "endpoint")
    .map((row) => row.value);
  return {
    ...profile,
    ...(endpoints.length ? { endpoints } : {}),
    outbounds: [...list(profile.outbounds ?? []), ...rows],
  };
}

export function fragments(root: Obj) {
  return {
    outbounds: list(root.outbounds ?? []).map(obj),
    endpoints: list(root.endpoints ?? []).map(obj),
  };
}

export const json = (root: Obj) => JSON.stringify(root, null, 2);
export const lines = (rows: readonly EncodedNode[]) =>
  rows.map((row) => row.value).join("\n");
