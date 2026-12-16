import { encodeClient } from "./client.js";
import { issue } from "../../diagnostics/diagnostic.js";
import { str } from "../../codecs/values.js";
import type { DocumentAdapter } from "../contract.js";
import { openvpn } from "./decode.js";

export const openvpnAdapter: DocumentAdapter = {
  id: "openvpn",
  detectText: (text) => /^(?:client|remote\s|dev tun|<ca>)/im.test(text),
  nodeDiagnostics(node) {
    if (node.protocol === "openvpn" && node.client) return [];
    const diagnostics = [issue("PROTOCOL_UNSUPPORTED", node)];
    if (
      node.protocol === "openvpn" &&
      node.directives?.some(
        (d) => d.category === "resource" || d.category === "active",
      )
    )
      diagnostics.push(issue("RESOURCE_REQUIRED", node));
    return diagnostics;
  },
  decodeNode: (raw, base) => openvpn(str(raw), base),
  output: {
    encodeNode(node) {
      if (node.protocol !== "openvpn" || !node.client)
        throw Error("PROTOCOL_UNSUPPORTED");
      return { value: encodeClient(node.client) };
    },
    assemble: (rows) => str(rows[0].value),
    maxNodes: 1,
    preserveName: false,
  },
};
