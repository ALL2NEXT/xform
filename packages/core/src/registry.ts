import { type Ini, readIni, writeIni } from "./formats/ini.js";
import { readNative, writeNative } from "./formats/native.js";
import { readUri, writeUri } from "./formats/uri.js";
import { readXray, writeXray } from "./formats/xray.js";
import {
  type Base,
  type FormatId,
  type Obj,
  obj,
  type ProxyNodeIR,
  str,
} from "./ir.js";
export interface FormatCapability {
  protocols: string[];
  transports: string[];
  dependencies: boolean;
}
export interface FormatAdapter {
  id: FormatId;
  detect: (v: unknown) => boolean;
  decode: (v: unknown, b: Base) => ProxyNodeIR;
  encode: (
    n: ProxyNodeIR,
    target?: import("./ir.js").TargetSpec,
  ) => Obj | string;
  capabilities: FormatCapability;
}
const common = ["ss", "vmess", "vless", "trojan", "http", "socks"],
  all = [...common, "hysteria2", "anytls", "tuic"];
const links = {
  protocols: [...all, "ssr"],
  transports: ["tcp", "ws", "grpc", "xhttp", "httpupgrade"],
  dependencies: false,
};
const uri = {
  detect: (v: unknown) => typeof v === "string" && v.includes("://"),
  decode: (v: unknown, b: Base) => readUri(str(v), b),
  encode: writeUri,
  capabilities: links,
};
function native(m: boolean): FormatAdapter {
  return {
    id: m ? "mihomo" : "sing-box",
    detect: (v) =>
      !!v && typeof v === "object" && (m ? "proxies" in v : "type" in v),
    decode: (v, b) => readNative(obj(v), b, m),
    encode: (n) => writeNative(n, m),
    capabilities: {
      protocols: [...all, "hysteria", ...(m ? ["ssr"] : [])],
      transports: m
        ? ["tcp", "ws", "grpc"]
        : ["tcp", "ws", "grpc", "httpupgrade"],
      dependencies: true,
    },
  };
}

function ini(id: Ini): FormatAdapter {
  return {
    id,
    detect: (v) =>
      typeof v === "string" &&
      v.includes(id === "quantumult-x" ? "[server_local]" : "[Proxy]"),
    decode: (v, b) => readIni(str(v), b, id),
    encode: (n) => writeIni(n, id),
    capabilities: {
      protocols: ["http", "ss", "trojan"],
      transports: ["tcp"],
      dependencies: false,
    },
  };
}
export const adapters: Partial<Record<FormatId, FormatAdapter>> = {
  surge: ini("surge"),
  loon: ini("loon"),
  "quantumult-x": ini("quantumult-x"),
  uri: { id: "uri", ...uri },
  base64: {
    id: "base64",
    ...uri,
    detect: (v) => typeof v === "string" && /^[\w+/=-]+$/.test(v),
  },
  mihomo: native(true),
  "sing-box": native(false),
  xray: {
    id: "xray",
    decode: (v, b) => readXray(obj(v), b),
    encode: writeXray,
    detect: (v) => !!v && typeof v === "object" && "protocol" in v,
    capabilities: { ...links, protocols: common, dependencies: true },
  },
};
