import { readWireGuard, writeWireGuard } from "./wireguard.js";
import { obj } from "../../codecs/values.js";
import { checkProxy } from "./check.js";
import { yaml } from "../../codecs/yaml.js";
import type { DocumentAdapter } from "../contract.js";
import { document } from "../shared/documents.js";
import { decodeProxy } from "./decoder.js";
import { encodeProxy } from "./encoder.js";
import { readProfile, writeProfile } from "./profile.js";
import { builtins, validateOutput } from "./validate.js";

export const mihomo: DocumentAdapter = {
  id: "mihomo",
  checkProxy,
  syntax: "yaml",
  detectDocument: (root) => Array.isArray(root.proxies),
  readDocument: (raw) => document(raw, "proxies"),
  readProfile,
  decodeNode: (raw, base) =>
    obj(raw).type === "wireguard" ? readWireGuard(raw, base) : undefined,
  proxy: {
    detect: (v) => !!v && typeof v === "object" && "proxies" in v,
    decode: decodeProxy,
    encode: (node) => encodeProxy(node),
  },
  output: {
    encodeNode(node, target, dependency) {
      if (node.protocol !== "wireguard") throw Error("PROTOCOL_UNSUPPORTED");
      return { value: writeWireGuard(node, target, dependency) };
    },
    setDependency: (row, dependency) => {
      row["dialer-proxy"] = dependency;
    },
    assemble: (nodes, profile) => ({
      ...profile,
      proxies: nodes.map((row) => row.value),
    }),
    serialize: yaml,
    writeProfile,
    validate: validateOutput,
    reservedKeys: ["proxies", "outbounds", "endpoints"],
    builtins,
  },
};
