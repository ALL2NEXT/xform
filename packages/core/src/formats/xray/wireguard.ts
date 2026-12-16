import { effectiveCore } from "../../capabilities/cores/versions.js";
import { supportsFeature } from "../../capabilities/resolver.js";
import { endpoint, splitEndpoint } from "../../codecs/network.js";
import { list, str } from "../../codecs/values.js";
import type { WireGuard } from "../../model/endpoints.js";
import type { Base } from "../../model/provenance.js";
import type { TargetSpec } from "../../model/target.js";
import type { Obj } from "../../model/value.js";
import { Reader } from "../shared/reader.js";

export function readWireGuard(raw: unknown, base: Base): Base & WireGuard {
  const r = new Reader(raw, base, "xray");
  r.take("protocol");
  base.name = r.text("tag", "name") ?? base.id;
  const s = r.child("settings");
  const addresses = list(s.take("address", "addresses")).map(str);
  const privateKey = str(s.text("secretKey", "privateKey"));
  const mtu = s.num("mtu");
  const peers = list(s.take("peers")).map((raw, index) => {
    const field = "peers[" + index + "].",
      p = new Reader(raw, base, "xray", s.prefix + field);
    const address = p.text("endpoint", field + "address");
    const parsed = address && splitEndpoint(address);
    if (!parsed) throw Error("INVALID_FIELD");
    base.origins.push({
      sourceId: base.sourceId,
      format: "xray",
      path: p.prefix + "endpoint",
      raw: address,
      field: field + "port",
      rule: "xray.wireguard.endpoint",
    });
    const peer = {
      ...parsed,
      publicKey: str(p.text("publicKey", field + "publicKey")),
      preSharedKey: p.text("preSharedKey", field + "preSharedKey"),
      allowed: list(
        p.take("allowedIPs", field + "allowed") ?? ["0.0.0.0/0", "::/0"],
      ).map(str),
      keepalive: p.num("keepAlive", field + "keepalive"),
    };
    p.finish();
    return peer;
  });
  // Only the empty stream plus an ordinary dialer reference is semantically shared.
  const stream = r.child("streamSettings"),
    sock = stream.child("sockopt");
  const dep = sock.text("dialerProxy", "dependencies");
  if (dep !== undefined) base.dependencies = [dep];
  for (const reader of [sock, stream, s, r]) reader.finish();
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
  if (core?.name !== "xray" || !supportsFeature(core, "wireguard.outbound"))
    throw Error("VERSION_UNSUPPORTED");
  if (n.listenPort !== undefined) throw Error("FIELD_UNREPRESENTABLE");
  return {
    tag: n.name,
    protocol: "wireguard",
    settings: {
      address: n.addresses,
      secretKey: n.privateKey,
      mtu: n.mtu,
      peers: n.peers.map((p) => ({
        endpoint: endpoint(str(p.address), p.port ?? 0),
        publicKey: p.publicKey,
        preSharedKey: p.preSharedKey,
        allowedIPs: p.allowed,
        keepAlive: p.keepalive,
      })),
    },
    streamSettings:
      dependency === undefined
        ? undefined
        : { sockopt: { dialerProxy: dependency } },
  };
}
