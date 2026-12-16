import { targetOK } from "../validation/boundary.js";
import { issue } from "../diagnostics/diagnostic.js";
import type { Options, Target } from "../model/target.js";
import { parse } from "./input.js";
import { encode } from "./conversion.js";
import { compareSemantics } from "../validation/semantics.js";
export function roundtrip(
  input: string,
  target: Target,
  options: Options = {},
) {
  const before = parse(input, options),
    conversion = encode(before, target, options);
  if (!conversion.output)
    return {
      status: "indeterminate" as const,
      differences: [],
      diagnostics: conversion.diagnostics,
      conversion,
      before,
      after: null,
    };
  const spec = targetOK(target);
  const after = parse(conversion.output, {
    limits: options.limits,
    format: spec.format,
  });
  const comparison = compareSemantics(before, after, {
    scope: spec.scope,
    limits: options.limits,
  });
  const diagnostics = [
    ...conversion.diagnostics,
    ...after.diagnostics,
    ...comparison.diagnostics,
  ];
  if (comparison.status === "different")
    diagnostics.push(
      issue("ROUNDTRIP_MISMATCH", undefined, "", "lossy", "compare"),
    );
  return { ...comparison, diagnostics, conversion, before, after };
}
