import { validateOpenVpnClient } from "./openvpn.js";
import {
  type Diagnostic,
  errorCode,
  issue,
} from "../diagnostics/diagnostic.js";
import type { DocumentIR } from "../model/document.js";
import { documentOK } from "./boundary.js";
import { validateWireGuard } from "./wireguard.js";
export function validate(d: DocumentIR, _options?: unknown): Diagnostic[] {
  try {
    documentOK(d);
  } catch (e) {
    return [issue(errorCode(e))];
  }
  return validateSemantics(d);
}

export function validateSemantics(d: DocumentIR): Diagnostic[] {
  const errors: Diagnostic[] = [];
  const graph = new Map<string, string[]>();
  for (const n of d.nodes) {
    graph.set(n.id, n.dependencies);
    if (n.protocol === "wireguard") {
      try {
        validateWireGuard(n);
      } catch (error) {
        errors.push(
          issue(errorCode(error), n, "wireguard", "unsupported", "validate"),
        );
      }
    }
    if (n.protocol === "openvpn" && n.client) {
      try {
        validateOpenVpnClient(n.client);
      } catch (error) {
        errors.push(
          issue(errorCode(error), n, "openvpn", "unsupported", "validate"),
        );
      }
    }
    if (n.kind !== "proxy") continue;
    const bad = (path: string, code = "INVALID_FIELD") =>
      errors.push(issue(code, n, path, "unsupported", "validate"));
    if (
      !n.server ||
      /[\s[\]@/?#\\]/.test(n.server) ||
      (n.server.includes(":") && !/^[\da-f:.]+$/i.test(n.server))
    )
      bad("server");
    if (
      !Number.isInteger(n.port) ||
      n.port > 65535 ||
      (n.port < 1 && !(n.protocol === "hysteria2" && n.ports?.length))
    )
      bad("port");
    if ("uuid" in n && !n.uuid) bad("uuid");
    if ("password" in n && !("username" in n) && n.password === "")
      bad("password");
    if (
      n.protocol === "hysteria" &&
      (!n.upMbps ||
        !n.downMbps ||
        (n.auth !== undefined && n.authString !== undefined))
    )
      bad("hysteria");
    if (
      n.security.kind === "reality" &&
      (n.security.pin !== undefined ||
        n.security.certificates !== undefined ||
        n.security.ech !== undefined)
    )
      bad("security.reality", "SECURITY_SEMANTIC_LOSS");
    if (n.protocol === "ss" && !n.method) bad("method");
    if (
      (n.protocol === "http" ||
        n.protocol === "socks" ||
        n.protocol === "naive") &&
      n.password !== undefined &&
      n.username === undefined
    )
      bad("username");
    if (n.protocol === "hysteria2") {
      if (n.obfsPassword !== undefined && !n.obfs) bad("obfs");
      for (const range of n.ports ?? []) {
        const [a, b = a] = range.split(":").map(Number);
        if (!/^\d+(:\d+)?$/.test(range) || a < 1 || b < a || b > 65535)
          bad("ports");
      }
    }
    const t = n.transport,
      s = n.security;
    if (t.kind !== "tcp" && !["vmess", "vless", "trojan"].includes(n.protocol))
      bad("transport", "TRANSPORT_UNSUPPORTED");
    if (
      (t.kind === "tcp" &&
        Object.values({ ...t, kind: undefined }).some(
          (x) => x !== undefined,
        )) ||
      (t.kind !== "grpc" &&
        (t.serviceName !== undefined || t.authority !== undefined)) ||
      (t.kind !== "xhttp" &&
        ((t.mode !== undefined &&
          (t.kind !== "grpc" || !["gun", "multi"].includes(t.mode))) ||
          t.extra !== undefined)) ||
      (t.kind === "grpc" && (t.path !== undefined || t.headers || t.host))
    )
      bad("transport", "TRANSPORT_UNSUPPORTED");
    if (
      (["trojan", "anytls", "hysteria", "hysteria2", "tuic", "naive"].includes(
        n.protocol,
      ) &&
        s.kind === "none") ||
      ((n.protocol === "ss" || n.protocol === "ssr") && s.kind !== "none")
    )
      bad("security", "SECURITY_SEMANTIC_LOSS");
    if (
      (s.kind === "none" &&
        Object.values({ ...s, kind: undefined }).some(
          (v) => v !== undefined,
        )) ||
      (s.kind !== "reality" &&
        (s.publicKey !== undefined ||
          s.shortId !== undefined ||
          s.spiderX !== undefined))
    )
      bad("security", "SECURITY_SEMANTIC_LOSS");
    if (
      s.kind === "reality" &&
      (!s.publicKey ||
        n.protocol !== "vless" ||
        s.insecure !== undefined ||
        (s.shortId !== undefined && !/^(?:[0-9a-f]{2}){0,8}$/i.test(s.shortId)))
    )
      bad("security.reality");
    if (n.protocol === "vless" && n.flow && t.kind !== "tcp")
      bad("flow", "TRANSPORT_UNSUPPORTED");
    if (
      t.kind !== "ws" &&
      (t.earlyData !== undefined || t.earlyHeader !== undefined)
    )
      bad("transport.earlyData");
    if (n.dependencies.length > 1) bad("dependencies");
  }
  for (const p of d.profiles)
    for (const g of p.groups) {
      graph.set(g.id, g.members);
      if (!g.members.length)
        errors.push(
          issue(
            "GROUP_EMPTY",
            { id: g.id, sourceId: p.sourceId },
            "members",
            "unsupported",
            "validate",
          ),
        );
    }
  const done = new Set<string>(),
    active = new Set<string>();
  function visit(id: string, depth: number) {
    if (done.has(id) || id === "@DIRECT" || id === "@REJECT") return;
    if (depth > 128 || active.has(id) || !graph.has(id)) {
      errors.push(
        issue(
          depth > 128
            ? "DECODE_LIMIT_EXCEEDED"
            : active.has(id)
              ? "DEPENDENCY_CYCLE"
              : "REFERENCE_DANGLING",
          { id, sourceId: id.split(/[np]/)[0] },
          "dependencies",
          "unsupported",
          "validate",
        ),
      );
      return;
    }
    active.add(id);
    for (const dep of graph.get(id) ?? []) visit(dep, depth + 1);
    active.delete(id);
    done.add(id);
  }
  for (const id of graph.keys()) visit(id, 0);
  return errors;
}
