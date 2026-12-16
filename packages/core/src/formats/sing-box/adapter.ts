import { decodeOpenVpn, encodeOpenVpn } from "./openvpn.js";
import { checkProxy } from "./check.js";
import { list, obj } from "../../codecs/values.js";
import type { DocumentAdapter } from "../contract.js";
import { fragments, json, outbounds } from "../shared/documents.js";
import { decodeProxy } from "./decoder.js";
import { encodeProxy } from "./encoder.js";
import { readWireGuard, writeWireGuard } from "./endpoint.js";
import { isGroup, readProfile, writeProfile } from "./profile.js";
import { validateOutput } from "./validate.js";

export const singBox: DocumentAdapter = {
  id: "sing-box",
  checkProxy,
  detectDocument: (root) =>
    Array.isArray(root.endpoints) ||
    (Array.isArray(root.outbounds) && root.outbounds.some((row) => row?.type)),
  readDocument(raw) {
    const root = obj(raw);
    return {
      profile: root,
      rows: [
        ...list(root.outbounds ?? []).filter((v) => !isGroup(v)),
        ...list(root.endpoints ?? []),
      ],
    };
  },
  readProfile,
  proxy: {
    detect: (v) => !!v && typeof v === "object" && "type" in v,
    decode: decodeProxy,
    encode: (node) => encodeProxy(node),
  },
  decodeNode(raw, base) {
    const type = obj(raw).type;
    if (type === "wireguard") return readWireGuard(raw, base);
    if (type === "openvpn-client") return decodeOpenVpn(raw, base);
  },
  output: {
    encodeNode(node, target, dependency) {
      if (node.protocol === "wireguard")
        return writeWireGuard(node, target, dependency);
      if (node.protocol === "openvpn" && node.client)
        return {
          value: encodeOpenVpn(node.client, node.name, target),
          placement: "endpoint",
        };
      throw Error("PROTOCOL_UNSUPPORTED");
    },
    setDependency: (row, dependency) => {
      row.detour = dependency;
    },
    assemble: outbounds,
    serialize: json,
    writeProfile,
    validate: validateOutput,
    fragments,
    reservedKeys: ["proxies", "outbounds", "endpoints"],
  },
};
