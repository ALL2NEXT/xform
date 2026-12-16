import { effectiveCore } from "../../capabilities/cores/versions.js";
import { supportsFeature } from "../../capabilities/resolver.js";
import { list, str } from "../../codecs/values.js";
import type { WireGuard } from "../../model/endpoints.js";
import type { Base } from "../../model/provenance.js";
import type { TargetSpec } from "../../model/target.js";
import type { Obj } from "../../model/value.js";
import { Reader } from "../shared/reader.js";

export function readWireGuard(raw: unknown, base: Base): Base & WireGuard {
  const r = new Reader(raw, base, "mihomo");
  r.take("type");
  base.name = r.text("name") ?? base.id;
  const ip = r.text("ip", "addresses[0]"),
    ipv6 = r.text("ipv6", ip ? "addresses[1]" : "addresses[0]");
  const addresses = [
    ip && (ip.includes("/") ? ip : ip + "/32"),
    ipv6 && (ipv6.includes("/") ? ipv6 : ipv6 + "/128"),
  ].filter((v): v is string => !!v);
  const privateKey = str(r.text("private-key", "privateKey")),
    mtu = r.num("mtu");
  const keepalive = r.num("persistent-keepalive");
  const udp = r.flag("udp");
  if (udp !== true) base.extensions.udp = udp ?? false;
  const dep = r.text("dialer-proxy", "dependencies");
  if (dep !== undefined) base.dependencies = [dep];
  const rows = r.take("peers");
  const peers = (
    rows === undefined
      ? [r]
      : list(rows).map(
          (raw, i) => new Reader(raw, base, "mihomo", "peers[" + i + "]."),
        )
  ).map((p, i) => {
    const field = "peers[" + i + "].";
    const peer = {
      address: p.text("server", field + "address"),
      port: p.num("port", field + "port"),
      publicKey: str(p.text("public-key", field + "publicKey")),
      preSharedKey: p.text("pre-shared-key", field + "preSharedKey"),
      allowed: list(
        p.take("allowed-ips", field + "allowed") ??
          (p === r ? ["0.0.0.0/0", "::/0"] : []),
      ).map(str),
      keepalive,
    };
    if (p !== r) p.finish();
    return peer;
  });
  r.finish();
  return {
    ...base,
    kind: "endpoint",
    protocol: "wireguard",
    addresses,
    privateKey,
    mtu,
    peers,
  };
}

export function writeWireGuard(
  n: Base & WireGuard,
  target: TargetSpec,
  dependency?: string,
): Obj {
  const core = effectiveCore(target);
  if (core?.name !== "mihomo" || !supportsFeature(core, "wireguard.outbound"))
    throw Error("VERSION_UNSUPPORTED");
  const ipv4 = n.addresses.filter((v) => !v.includes(":"));
  const ipv6 = n.addresses.filter((v) => v.includes(":"));
  const keepalive = n.peers[0].keepalive;
  if (
    n.listenPort !== undefined ||
    ipv4.length > 1 ||
    ipv6.length > 1 ||
    n.peers.some((p) => p.keepalive !== keepalive)
  )
    throw Error("FIELD_UNREPRESENTABLE");
  return {
    type: "wireguard",
    name: n.name,
    "private-key": n.privateKey,
    ip: ipv4[0],
    ipv6: ipv6[0],
    mtu: n.mtu,
    udp: true,
    "dialer-proxy": dependency,
    "persistent-keepalive": keepalive,
    peers: n.peers.map((p) => ({
      server: p.address,
      port: p.port,
      "public-key": p.publicKey,
      "pre-shared-key": p.preSharedKey,
      "allowed-ips": p.allowed,
    })),
  };
}
