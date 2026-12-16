import { formatCapabilities } from "../capabilities/formats/registry.js";
import { type Diagnostic, issue } from "../diagnostics/diagnostic.js";
import type { FormatId, TargetSpec } from "../model/target.js";
import type { ProxyNodeIR } from "../model/node.js";

type CheckProxy = (
  node: ProxyNodeIR,
  target: TargetSpec,
  fail: (field: string, code?: string) => void,
) => void;

export function checkRepresentation(
  adapter: { id: FormatId; checkProxy?: CheckProxy },
  n: ProxyNodeIR,
  target: TargetSpec,
) {
  const errors: Diagnostic[] = [],
    caps = formatCapabilities[adapter.id];
  const fail = (field: string, code = "FIELD_UNREPRESENTABLE") =>
    errors.push({ ...issue(code, n, field, "unsupported", "encode"), target });
  if (!caps.protocols.includes(n.protocol))
    fail("protocol", "PROTOCOL_UNSUPPORTED");
  if (!caps.transports.includes(n.transport.kind))
    fail("transport.kind", "TRANSPORT_UNSUPPORTED");
  if (n.dependencies.length && !caps.dependencies)
    fail("dependencies", "REFERENCE_DANGLING");
  if (n.protocol === "ss" && n.pluginOptions !== undefined && !n.plugin)
    fail("pluginOptions", "INVALID_FIELD");
  const uriContext =
    caps.input.includes("links") &&
    typeof n.raw === "string" &&
    n.origins.some((o) => o.format === caps.id);
  for (const [i, key] of Object.keys(n.extensions).entries()) {
    const path =
      "extensions." +
      (/^[\w.[\]-]{1,48}$/.test(key) && !/[0-9a-f]{8}/i.test(key)
        ? key
        : "#" + i);
    if (
      uriContext &&
      !/idle|xhttp|extra|mode|authority|header|transport|path|host|alpn|hop|port|congestion|packet|bandwidth/i.test(
        key,
      ) &&
      !/tls|security|insecure|pin|cert|verify|ech|auth|key|finger|sni|password|proxy|detour|flow|obfs|plugin|encrypt/i.test(
        key,
      )
    )
      errors.push({
        ...issue("FIELD_UNREPRESENTABLE", n, path, "lossy", "encode"),
        target,
      });
    else
      fail(
        path,
        /tls|security|insecure|pin|cert|verify|ech/i.test(key)
          ? "SECURITY_SEMANTIC_LOSS"
          : "FIELD_UNREPRESENTABLE",
      );
  }
  adapter.checkProxy?.(n, target, fail);
  return errors;
}
