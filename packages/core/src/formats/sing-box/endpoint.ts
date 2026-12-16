import { effectiveCore } from "../../capabilities/cores/versions.js";
import { supportsFeature } from "../../capabilities/resolver.js";
import { list, str } from "../../codecs/values.js";
import type { WireGuard } from "../../model/endpoints.js";
import type { Base } from "../../model/provenance.js";
import type { TargetSpec } from "../../model/target.js";
import type { Obj } from "../../model/value.js";
import type { EncodedNode } from "../contract.js";
import { Reader } from "../shared/reader.js";

function addresses(value: unknown): string[] {
  return typeof value === "string"
    ? value.split(",").map((s) => s.trim())
    : list(value ?? []).map(str);
}

export function readWireGuard(row: unknown, base: Base): Base & WireGuard {
  const r = new Reader(row, base, "sing-box");
  const legacy = "local_address" in r.data;
  r.take("type", "protocol");
  base.name = r.text("tag", "name") ?? base.id;
  const peers = list(r.take("peers") ?? []).map((raw, i) => {
    const prefix = "peers[" + i + "].";
    const p = new Reader(raw, base, "sing-box", prefix);
    const peer = {
      address: p.text(legacy ? "server" : "address", prefix + "address"),
      port: p.num(legacy ? "server_port" : "port", prefix + "port"),
      publicKey: p.text("public_key", prefix + "publicKey") ?? "",
      preSharedKey: p.text("pre_shared_key", prefix + "preSharedKey"),
      allowed: addresses(p.take("allowed_ips", prefix + "allowed")),
      keepalive: p.num("persistent_keepalive_interval", prefix + "keepalive"),
    };
    p.finish();
    return peer;
  });
  const fields = {
    privateKey: r.text("private_key", "privateKey") ?? "",
    addresses: addresses(
      r.take(legacy ? "local_address" : "address", "addresses"),
    ),
    listenPort: r.num("listen_port", "listenPort"),
    mtu: r.num("mtu"),
  };
  const detour = r.text("detour", "dependencies");
  if (detour !== undefined) base.dependencies = [detour];
  r.finish();
  return { ...base, ...fields, protocol: "wireguard", kind: "endpoint", peers };
}

export function writeWireGuard(
  n: Base & WireGuard,
  target: TargetSpec,
  dependency?: string,
): EncodedNode {
  const core = effectiveCore(target);
  if (
    core?.name !== "sing-box" ||
    (!supportsFeature(core, "wireguard.endpoint") &&
      !supportsFeature(core, "wireguard.outbound"))
  )
    throw Error("CORE_CAPABILITY_UNKNOWN");
  const legacy = !supportsFeature(core, "wireguard.endpoint");
  if (
    legacy &&
    (n.listenPort !== undefined ||
      n.peers.some((p) => p.keepalive !== undefined))
  )
    throw Error("VERSION_UNSUPPORTED");
  const value: Obj = {
    type: "wireguard",
    tag: n.name,
    detour: dependency,
    private_key: n.privateKey,
    [legacy ? "local_address" : "address"]: n.addresses,
    mtu: n.mtu,
    listen_port: n.listenPort,
    peers: n.peers.map((p) => ({
      [legacy ? "server" : "address"]: p.address,
      [legacy ? "server_port" : "port"]: p.port,
      public_key: p.publicKey,
      pre_shared_key: p.preSharedKey,
      allowed_ips: p.allowed,
      persistent_keepalive_interval: p.keepalive,
    })),
  };
  return { value, placement: legacy ? undefined : "endpoint" };
}
