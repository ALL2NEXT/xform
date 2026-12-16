import { readWireGuard, writeWireGuard } from "./wireguard.js";
import { checkProxy } from "./check.js";
import { obj } from "../../codecs/values.js";
import type { DocumentAdapter } from "../contract.js";
import { document, fragments, json, outbounds } from "../shared/documents.js";
import { readXray } from "./decoder.js";
import { writeXray } from "./encoder.js";
import { readProfile, writeProfile } from "./profile.js";
import { validateOutput } from "./validate.js";

export const xray: DocumentAdapter = {
  id: "xray",
  checkProxy,
  detectDocument: (root) =>
    Array.isArray(root.outbounds) &&
    root.outbounds.some((row) => row?.protocol),
  readDocument: (raw) => document(raw, "outbounds"),
  readProfile,
  decodeNode: (raw, base) =>
    obj(raw).protocol === "wireguard" ? readWireGuard(raw, base) : undefined,
  proxy: {
    detect: (v) => !!v && typeof v === "object" && "protocol" in v,
    decode: (raw, base) => readXray(obj(raw), base),
    encode: (node, target) => writeXray(node, target),
  },
  output: {
    encodeNode(node, target, dependency) {
      if (node.protocol !== "wireguard") throw Error("PROTOCOL_UNSUPPORTED");
      return { value: writeWireGuard(node, target, dependency) };
    },
    setDependency: (row, dependency) => {
      obj(row.streamSettings).sockopt = { dialerProxy: dependency };
    },
    assemble: outbounds,
    serialize: json,
    writeProfile,
    validate: validateOutput,
    fragments,
    reservedKeys: ["proxies", "outbounds", "endpoints"],
  },
};
