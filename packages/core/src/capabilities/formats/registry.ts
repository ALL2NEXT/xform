import type { FormatId } from "../../model/target.js";
import type { FormatCapability, FormatSurface } from "../contract.js";

const common = ["ss", "vmess", "vless", "trojan", "http", "socks"];
const native = [...common, "hysteria2", "anytls", "tuic", "hysteria"];
const links = {
  protocols: [...common, "hysteria2", "anytls", "tuic", "ssr"],
  transports: ["tcp", "ws", "grpc", "xhttp", "httpupgrade"],
  dependencies: false,
};
function surface(
  id: FormatId,
  capability: FormatCapability,
  details: Partial<FormatSurface> = {},
): FormatSurface {
  return {
    id,
    ...capability,
    input: ["links"],
    output: ["nodes"],
    endpoints: [],
    groups: false,
    externalReferences: false,
    versioned: false,
    dialects: false,
    limitations: "field and combination checks required",
    ...details,
  };
}
const profile = {
  input: ["profile"],
  output: ["nodes", "outbounds", "profile"],
  versioned: true,
} as const;
const ini = {
  protocols: ["http", "ss", "trojan"],
  transports: ["tcp"],
  dependencies: false,
};
const empty = { protocols: [], transports: [], dependencies: false };
export const formatCapabilities = {
  uri: surface("uri", links, {
    dialects: true,
    output: ["nodes", "outbounds"],
  }),
  base64: surface("base64", links, {
    input: ["wrapped"],
    dialects: true,
    output: ["nodes", "outbounds"],
  }),
  "sing-box": surface(
    "sing-box",
    {
      protocols: [...native, "naive"],
      transports: ["tcp", "ws", "grpc", "httpupgrade"],
      dependencies: true,
    },
    { ...profile, groups: true, endpoints: ["wireguard", "openvpn"] },
  ),
  mihomo: surface(
    "mihomo",
    {
      protocols: [...native, "ssr"],
      transports: ["tcp", "ws", "grpc", "xhttp"],
      dependencies: true,
    },
    { ...profile, groups: true, endpoints: ["wireguard"] },
  ),
  xray: surface(
    "xray",
    { protocols: common, transports: links.transports, dependencies: true },
    { ...profile, endpoints: ["wireguard"] },
  ),
  wireguard: surface("wireguard", empty, {
    input: ["endpoint"],
    output: ["nodes", "outbounds", "profile"],
    endpoints: ["wireguard"],
    limitations: "one interface",
  }),
  openvpn: surface("openvpn", empty, {
    input: ["endpoint"],
    output: ["nodes", "outbounds"],
    endpoints: ["openvpn"],
    limitations: "single TLS client with inline CA and explicit route-nopull",
  }),
  surge: surface("surge", ini, {
    input: ["profile"],
    output: ["nodes", "outbounds"],
    dialects: true,
  }),
  loon: surface("loon", ini, {
    input: ["profile"],
    output: ["nodes", "outbounds"],
    dialects: true,
  }),
  "quantumult-x": surface("quantumult-x", ini, {
    input: ["profile"],
    output: ["nodes", "outbounds"],
    dialects: true,
  }),
} satisfies Record<FormatId, FormatSurface>;
