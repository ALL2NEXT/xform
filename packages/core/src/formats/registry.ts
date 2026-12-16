import { formatCapabilities } from "../capabilities/formats/registry.js";
import type { FormatId } from "../model/target.js";
import type { DocumentAdapter, FormatAdapter } from "./contract.js";
import { iniAdapter } from "./ini/adapter.js";
import { mihomo } from "./mihomo/adapter.js";
import { openvpnAdapter } from "./openvpn/adapter.js";
import { singBox } from "./sing-box/adapter.js";
import { uri } from "./uri/adapter.js";
import { wireguard } from "./wireguard/adapter.js";
import { xray } from "./xray/adapter.js";

export const formats = {
  uri,
  mihomo,
  "sing-box": singBox,
  xray,
  wireguard,
  openvpn: openvpnAdapter,
  surge: iniAdapter("surge"),
  loon: iniAdapter("loon"),
  "quantumult-x": iniAdapter("quantumult-x"),
} satisfies Record<DocumentAdapter["id"], DocumentAdapter>;

export function adapterFor(id: FormatId): DocumentAdapter {
  const format: DocumentAdapter = formats[id === "base64" ? "uri" : id];
  const proxy = adapters[id];
  return format.proxy && proxy ? { ...format, proxy } : format;
}

export const adapters: Partial<Record<FormatId, FormatAdapter>> = {};
for (const spec of Object.values(formatCapabilities)) {
  const format: DocumentAdapter =
    formats[spec.id === "base64" ? "uri" : spec.id];
  const node = format.proxy;
  if (!node) continue;
  adapters[spec.id] = {
    id: spec.id,
    ...node,
    detect:
      spec.id === "base64"
        ? (v) => typeof v === "string" && /^[\w+/=-]+$/.test(v)
        : node.detect,
    capabilities: {
      protocols: [...spec.protocols],
      transports: [...spec.transports],
      dependencies: spec.dependencies,
    },
  };
}
export type { FormatAdapter } from "./contract.js";
