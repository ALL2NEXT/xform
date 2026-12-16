import type { ProxyNodeIR } from "../../../model/node.js";
import type { Protocol } from "../../../model/protocols.js";
import { readUserInfo, writeUserInfo } from "../authority.js";

export function readConnect(
  scheme: "http" | "https" | "socks5",
  userinfo?: string,
): Protocol {
  return {
    protocol: scheme === "socks5" ? "socks" : "http",
    version: scheme === "socks5" ? "5" : undefined,
    ...readUserInfo(userinfo),
  };
}

export function writeConnect(
  n: Extract<ProxyNodeIR, { protocol: "http" | "socks" }>,
) {
  return {
    scheme:
      n.protocol === "socks"
        ? "socks5"
        : n.security.kind === "tls"
          ? "https"
          : "http",
    credentials:
      n.username === undefined ? "" : writeUserInfo(n.username, n.password),
  };
}
