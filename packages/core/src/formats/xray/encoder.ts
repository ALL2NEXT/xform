import { effectiveCore } from "../../capabilities/cores/versions.js";
import { supportsFeature } from "../../capabilities/resolver.js";
import { encodeSecurity } from "./security.js";
import type { TargetSpec } from "../../model/target.js";
import type { ProxyNodeIR } from "../../model/node.js";
import type { Obj } from "../../model/value.js";
export function writeXray(n: ProxyNodeIR, target?: TargetSpec): Obj {
  const b: Obj = { address: n.server, port: n.port },
    p = n.protocol,
    t = n.transport,
    s = n.security;
  if (p === "vmess" || p === "vless")
    b.users = [
      p === "vmess"
        ? { id: n.uuid, security: n.cipher, alterId: n.alterId }
        : { id: n.uuid, flow: n.flow, encryption: n.encryption ?? "none" },
    ];
  else if (p === "ss" || p === "trojan") {
    b.password = n.password;
    if (p === "ss") b.method = n.method;
  } else if ((p === "socks" || p === "http") && n.username !== undefined)
    b.users = [{ user: n.username, pass: n.password }];
  const stream: Obj = { network: t.kind, security: s.kind };
  if (s.kind !== "none")
    stream[s.kind + "Settings"] = encodeSecurity(s, target);
  if (t.kind !== "tcp")
    stream[t.kind + "Settings"] = {
      path: t.path,
      headers: t.headers,
      host: t.host,
      serviceName: t.serviceName,
      authority: t.authority,
      mode: t.kind === "grpc" ? undefined : t.mode,
      multiMode:
        t.kind === "grpc" && t.mode !== undefined
          ? t.mode === "multi"
          : undefined,
      extra: t.extra,
    };
  return {
    tag: n.name,
    protocol: p === "ss" ? "shadowsocks" : p,
    settings:
      p === "vless" &&
      target &&
      supportsFeature(effectiveCore(target), "vless.flat")
        ? {
            address: n.server,
            port: n.port,
            id: n.uuid,
            flow: n.flow,
            encryption: n.encryption ?? "none",
          }
        : { [p === "vmess" || p === "vless" ? "vnext" : "servers"]: [b] },
    streamSettings: stream,
  };
}
