import {
  errorCode,
  issue,
  type Diagnostic,
} from "../diagnostics/diagnostic.js";
import type { ConversionResult } from "../diagnostics/result.js";
import { project } from "../engine/pipeline.js";
import { adapterFor } from "../formats/registry.js";
import type { DocumentIR } from "../model/document.js";
import type { Options, Target } from "../model/target.js";
import type { Obj } from "../model/value.js";
import { documentOK, optionsOK, targetOK } from "../validation/boundary.js";
import { parse, parseBatch } from "./input.js";

export function encode(
  d: DocumentIR,
  to: Target,
  options: Options = {},
): ConversionResult {
  try {
    optionsOK(options);
    const target = targetOK(to);
    documentOK(d, options);
    return project(d, target, options);
  } catch (error) {
    return {
      status: "failed",
      output: null,
      nodes: [],
      extractedProfiles: [],
      fields: [],
      diagnostics: [
        issue(errorCode(error), undefined, "input", "unsupported", "validate"),
      ],
      statistics: {
        inputNodes: 0,
        validNodes: 0,
        duplicateNodes: 0,
        skippedNodes: 0,
        emittedNodes: 0,
      },
    };
  }
}

export const convert = (input: string, target: Target, options?: Options) =>
  encode(parse(input, options), target, options);
export const convertBatch = (
  inputs: readonly string[],
  target: Target,
  options?: Options,
) => encode(parseBatch(inputs, options), target, options);
export const analyze = (
  document: DocumentIR,
  target: Target,
  options?: Options,
) => encode(document, target, options).diagnostics;

function fragments(output: string | null, target: Target) {
  if (output) {
    const read = adapterFor(targetOK(target).format).output?.fragments;
    if (read) return read(JSON.parse(output));
  }
  return { outbounds: [] as Obj[], endpoints: [] as Obj[] };
}

export function emitOutbounds(
  d: DocumentIR,
  to: Target,
  options?: Options,
): { outbounds: Obj[]; endpoints: Obj[]; diagnostics: Diagnostic[] } {
  try {
    const target = { ...targetOK(to), scope: "outbounds" as const };
    if (!adapterFor(target.format).output?.fragments)
      return {
        ...fragments(null, target),
        diagnostics: [issue("FIELD_UNREPRESENTABLE")],
      };
    const { output, diagnostics } = encode(d, target, options);
    return { ...fragments(output, target), diagnostics };
  } catch {
    return { ...fragments(null, to), diagnostics: [issue("INVALID_FIELD")] };
  }
}

export function emitFragments(
  d: DocumentIR,
  target: Target,
  options?: Options,
) {
  const { output, status, fields, diagnostics } = encode(d, target, options);
  return { ...fragments(output, target), output, status, fields, diagnostics };
}
