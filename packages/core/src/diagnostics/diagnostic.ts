import type { TargetSpec } from "../model/target.js";
import type { Base } from "../model/provenance.js";
export type FieldStatus =
  | "generated-by-preset"
  | "preserved"
  | "normalized"
  | "default-equivalent"
  | "extension-supported"
  | "excluded-by-scope"
  | "lossy"
  | "unsupported"
  | "conflict"
  | "unknown";
export interface Diagnostic {
  code: string;
  severity: "info" | "warning" | "error";
  stage: string;
  sourceId?: string;
  nodeId?: string;
  fieldPath: string;
  message: string;
  target?: TargetSpec;
  status: FieldStatus;
}
export function issue(
  code: string,
  node?: Pick<Base, "sourceId" | "id">,
  fieldPath = "",
  status: FieldStatus = "unsupported",
  stage = "decode",
): Diagnostic {
  return {
    code,
    nodeId: node?.id,
    sourceId: node?.sourceId,
    stage,
    fieldPath,
    status,
    severity:
      status === "excluded-by-scope"
        ? "info"
        : status === "unknown" || status === "lossy"
          ? "warning"
          : "error",
    message: messages[code] ?? code.replace(/_/g, " ").toLowerCase(),
  };
}
const messages: Record<string, string> = {
  FIELD_UNREPRESENTABLE: "Target cannot represent this field",
  SECURITY_SEMANTIC_LOSS:
    "Cannot preserve security or connection settings safely",
  PROFILE_LOSS: "Profile content omitted",
  REFERENCE_DANGLING: "Required reference missing or ambiguous",
  CORE_BUILD_FEATURE_REQUIRED: "Core build needs an explicit feature",
  CORE_CAPABILITY_UNKNOWN: "Core support has not been verified",
  FIELD_CONFLICT: "Conflicting values for one field",
  PROTOCOL_UNSUPPORTED: "No verified mapping for protocol",
};

export function decodeError(e: unknown) {
  if (
    e instanceof RangeError ||
    (e instanceof Error && /maxDepth|maxTotalMergeKeys/.test(e.message))
  )
    return "DECODE_LIMIT_EXCEEDED";
  return e instanceof Error &&
    [
      "DECODE_LIMIT_EXCEEDED",
      "INVALID_FIELD",
      "FIELD_CONFLICT",
      "FORMAT_UNKNOWN",
      "FORMAT_AMBIGUOUS",
      "PROTOCOL_UNSUPPORTED",
      "FIELD_UNREPRESENTABLE",
      "TRANSPORT_UNSUPPORTED",
      "SECURITY_SEMANTIC_LOSS",
      "PROFILE_LOSS",
    ].includes(e.message)
    ? e.message
    : "INVALID_FIELD";
}

export function errorCode(e: unknown) {
  return e instanceof Error &&
    [
      "DECODE_LIMIT_EXCEEDED",
      "FIELD_CONFLICT",
      "REFERENCE_DANGLING",
      "GROUP_EMPTY",
      "DEPENDENCY_CYCLE",
      "SECURITY_SEMANTIC_LOSS",
      "FIELD_UNREPRESENTABLE",
      "VERSION_UNSUPPORTED",
      "CORE_CAPABILITY_UNKNOWN",
      "CORE_BUILD_FEATURE_REQUIRED",
      "PROTOCOL_UNSUPPORTED",
      "PROFILE_LOSS",
    ].includes(e.message)
    ? e.message
    : "INVALID_FIELD";
}
