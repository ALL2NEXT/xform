import type { ProxyNodeIR } from "../../model/node.js";
import type { TargetSpec } from "../../model/target.js";

export type RejectField = (field: string, code?: string) => void;
export type ProxyCheck = (
  node: ProxyNodeIR,
  target: TargetSpec,
  fail: RejectField,
) => void;

export function securityLoss(fail: RejectField, field: string) {
  fail("security." + field, "SECURITY_SEMANTIC_LOSS");
}

export function unsupportedFields(
  node: ProxyNodeIR,
  fail: RejectField,
  supported: readonly string[],
) {
  for (const [field, value] of Object.entries({
    fastOpen: node.fastOpen,
    udp: node.udp,
    "security.pin": node.security.pin,
    "security.ech": node.security.ech,
    "security.certificates": node.security.certificates,
    "security.certificateSha256": node.security.certificateSha256,
    "security.verifyNames": node.security.verifyNames,
    "security.spiderX": node.security.spiderX,
    "transport.host": node.transport.host,
    "transport.earlyData":
      node.transport.earlyData ?? node.transport.earlyHeader,
    "transport.grpc":
      node.transport.kind === "grpc"
        ? (node.transport.authority ?? node.transport.mode)
        : undefined,
  }))
    if (value !== undefined && !supported.includes(field))
      fail(
        field,
        field.startsWith("security.") ? "SECURITY_SEMANTIC_LOSS" : undefined,
      );
}
