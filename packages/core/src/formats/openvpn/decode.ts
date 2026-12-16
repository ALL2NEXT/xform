import { decodeClient } from "./client.js";
import type { Base } from "../../model/provenance.js";
import type { EndpointNodeIR } from "../../model/endpoints.js";
export function openvpn(raw: string, b: Base): EndpointNodeIR {
  const directives: { key: string; value: string; category: string }[] = [],
    remotes: string[] = [];
  let tag = "",
    contents: string[] = [];
  for (const line of raw.split("\n")) {
    const v = line.trim();
    if (tag) {
      if (v.toLowerCase() === "</" + tag + ">") {
        directives.push({
          key: tag,
          value: contents.join("\n"),
          category: "inline",
        });
        tag = "";
        contents = [];
      } else contents.push(line);
      continue;
    }
    if (!v || /^[#;]/.test(v)) continue;
    if (/^<[\w-]+>$/.test(v)) {
      tag = v.slice(1, -1).toLowerCase();
      continue;
    }
    const [key, ...args] = v.split(/\s+/);
    if (key === "remote") remotes.push(v);
    const category =
      /^(up|down|route-up|plugin|client-connect|client-disconnect|script-security|tls-verify|auth-user-pass-verify|ipchange|learn-address)$/.test(
        key,
      )
        ? "active"
        : /^(config|ca|cert|key|pkcs12|tls-auth|tls-crypt|crl-verify|auth-user-pass)$/.test(
              key,
            ) && args.length
          ? "resource"
          : key.startsWith("tls-")
            ? "tls"
            : key.startsWith("auth")
              ? "auth"
              : /^(route|redirect)/.test(key)
                ? "route"
                : key === "remote"
                  ? "remote"
                  : "other";
    directives.push({ key, value: args.join(" "), category });
  }
  if (tag) throw Error("FORMAT_AMBIGUOUS");
  return {
    ...b,
    kind: "endpoint",
    protocol: "openvpn",
    remotes,
    directives,
    client: decodeClient(directives),
  };
}
