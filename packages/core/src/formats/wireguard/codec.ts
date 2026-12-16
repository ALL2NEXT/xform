import { int, str } from "../../codecs/values.js";
import type { WireGuard } from "../../model/endpoints.js";
import type { Base } from "../../model/provenance.js";
import type { Obj } from "../../model/value.js";
import { Reader } from "../shared/reader.js";

function fields(part: string) {
  const out: Obj = Object.create(null);
  for (const line of part.split("\n")) {
    const content = line.split("#")[0].trim();
    if (!content || /^\[Interface\]$/i.test(content)) continue;
    const match = /^(\w+)\s*=\s*(.+)$/.exec(content);
    if (!match) throw Error("INVALID_FIELD");
    const [, k, v] = match;
    if (k in out) {
      if (k !== "Address" && k !== "AllowedIPs") throw Error("FIELD_CONFLICT");
      out[k] = str(out[k]) + "," + v;
    } else out[k] = v;
  }
  return out;
}

const addresses = (value?: string) =>
  value?.split(",").map((s) => s.trim()) ?? [];

export function readWireGuard(raw: string, base: Base): Base & WireGuard {
  const parts = raw.split(/^\[Peer\][^\n]*$/im);
  const local = new Reader(fields(parts.shift() ?? ""), base, "wireguard");
  const peers = parts.map((part, i) => {
    const prefix = "peers[" + i + "].";
    const r = new Reader(fields(part), base, "wireguard", prefix);
    const endpoint = r.text("Endpoint", prefix + "address");
    const match = endpoint && /^(?:\[([^\]]+)\]|([^:]+)):(\d+)$/.exec(endpoint);
    if (endpoint && !match) base.extensions[prefix + "Endpoint"] = endpoint;
    if (endpoint)
      base.origins.push({
        sourceId: base.sourceId,
        format: "wireguard",
        path: prefix + "Endpoint",
        field: prefix + "port",
        raw: endpoint,
        rule: "wireguard.Endpoint",
      });
    const peer = {
      address: match ? (match[1] ?? match[2]) : undefined,
      port: match ? int(match[3]) : undefined,
      publicKey: r.text("PublicKey", prefix + "publicKey") ?? "",
      preSharedKey: r.text("PresharedKey", prefix + "preSharedKey"),
      allowed: addresses(r.text("AllowedIPs", prefix + "allowed")),
      keepalive: r.num("PersistentKeepalive", prefix + "keepalive"),
    };
    r.finish();
    return peer;
  });
  const fieldsIR = {
    privateKey: local.text("PrivateKey", "privateKey") ?? "",
    addresses: addresses(local.text("Address", "addresses")),
    listenPort: local.num("ListenPort", "listenPort"),
    mtu: local.num("MTU", "mtu"),
  };
  local.finish();
  return {
    ...base,
    ...fieldsIR,
    protocol: "wireguard",
    kind: "endpoint",
    peers,
  };
}

export function writeWireGuard(n: WireGuard) {
  const lines = [
    "[Interface]",
    "PrivateKey = " + n.privateKey,
    "Address = " + n.addresses.join(", "),
  ];
  if (n.mtu !== undefined) lines.push("MTU = " + n.mtu);
  if (n.listenPort !== undefined) lines.push("ListenPort = " + n.listenPort);
  for (const p of n.peers) {
    const address = str(p.address);
    lines.push(
      "",
      "[Peer]",
      "PublicKey = " + p.publicKey,
      "AllowedIPs = " + p.allowed.join(", "),
      "Endpoint = " +
        (address.includes(":") ? "[" + address + "]" : address) +
        ":" +
        p.port,
    );
    if (p.preSharedKey !== undefined)
      lines.push("PresharedKey = " + p.preSharedKey);
    if (p.keepalive !== undefined)
      lines.push("PersistentKeepalive = " + p.keepalive);
  }
  return lines.join("\n");
}
