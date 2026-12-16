import type { Protocol } from "../../../model/protocols.js";
import type { Reader } from "../../shared/reader.js";

export function readVless(auth: string, r: Reader): Protocol {
  return {
    protocol: "vless",
    uuid: decodeURIComponent(auth),
    flow: r.text("flow"),
    encryption: r.text("encryption"),
  };
}

export function writeVless(n: Extract<Protocol, { protocol: "vless" }>) {
  return {
    credentials: encodeURIComponent(n.uuid),
    query: { encryption: n.encryption ?? "none", flow: n.flow },
  };
}
