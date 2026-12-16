import { str } from "../../codecs/values.js";
import type { DocumentAdapter } from "../contract.js";
import { readWireGuard, writeWireGuard } from "./codec.js";

export const wireguard: DocumentAdapter = {
  id: "wireguard",
  detectText: (text) => /^\[Interface\]/im.test(text),
  decodeNode: (raw, base) => readWireGuard(str(raw), base),
  output: {
    encodeNode(node) {
      if (node.protocol !== "wireguard") throw Error("PROTOCOL_UNSUPPORTED");
      return { value: writeWireGuard(node) };
    },
    assemble: (rows) => str(rows[0].value),
    maxNodes: 1,
    preserveName: false,
  },
};
