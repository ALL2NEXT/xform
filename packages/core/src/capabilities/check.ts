import { type Diagnostic, issue } from "../diagnostics/diagnostic.js";
import type { ProxyNodeIR } from "../model/node.js";
import type { TargetSpec } from "../model/target.js";
import { clientKnown } from "./clients/resolver.js";
import { checkCore } from "./core.js";
import { encryptionKnown } from "./cores/encryption.js";

export function checkCapabilities(n: ProxyNodeIR, target: TargetSpec) {
  const errors: Diagnostic[] = [];
  const p = n.protocol;
  if (
    p === "vless" &&
    n.encryption !== undefined &&
    n.encryption !== "none" &&
    !encryptionKnown(target, n.encryption)
  )
    errors.push({
      ...issue(
        "SECURITY_SEMANTIC_LOSS",
        n,
        "security.encryption",
        "unsupported",
        "encode",
      ),
      target,
    });
  errors.push(...checkCore(n, target));
  if (target.client && !clientKnown(n, target))
    errors.push({
      ...issue("CLIENT_CAPABILITY_UNKNOWN", n, "client", "unknown", "analyze"),
      target,
    });
  return errors;
}
