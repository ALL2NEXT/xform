import type { DocumentAdapter } from "../../formats/contract.js";
import { formats } from "../../formats/registry.js";
import type { Obj } from "../../model/value.js";

const registered: DocumentAdapter[] = Object.values(formats);
export const yamlFormat = registered.find(
  (f) => f.syntax === "yaml",
) as DocumentAdapter;
export const lineFormats = registered.filter((f) => f.scanLine);

export function identifyText(text: string) {
  const matches = registered.filter((f) => f.detectText?.(text));
  if (matches.length > 1) throw Error("FORMAT_AMBIGUOUS");
  return matches[0];
}

export function identifyDocument(raw: Obj, fallback?: DocumentAdapter["id"]) {
  const matches = registered.filter((f) => f.detectDocument?.(raw));
  if (
    matches.length > 1 ||
    (matches.length === 0 && Array.isArray(raw.outbounds))
  )
    throw Error("FORMAT_AMBIGUOUS");
  const id = matches[0]?.id ?? fallback;
  if (!id) throw Error("FORMAT_UNKNOWN");
  return id;
}
