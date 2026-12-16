import { targetOK } from "./boundary.js";
import { issue, type Options, type Target } from "./ir.js";
import { parse } from "./parse.js";
import { encode } from "./pipeline.js";
import { compareSemantics } from "./semantic.js";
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
