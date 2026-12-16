import { ipv4Words, ipv6Words } from "../codecs/network.js";
import type { WireGuard } from "../model/endpoints.js";

export function validateWireGuard(n: WireGuard) {
  const bounded = (v: number | undefined) =>
    v === undefined || (Number.isInteger(v) && v >= 0 && v <= 65535);
  const prefix = (value: string) => {
    const [address, bits, extra] = value.split("/");
    if (extra !== undefined || !/^\d{1,3}$/.test(bits ?? "")) return false;
    return address.includes(":")
      ? Number(bits) <= 128 && !!ipv6Words(address)
      : Number(bits) <= 32 && !!ipv4Words(address);
  };
  const key = /^[A-Za-z0-9+/]{43}=$/;
  if (
    !bounded(n.listenPort) ||
    !bounded(n.mtu) ||
    !key.test(n.privateKey) ||
    !n.addresses.length ||
    !n.addresses.every(prefix) ||
    !n.peers.length ||
    n.peers.some(
      (p) =>
        !bounded(p.keepalive) ||
        !bounded(p.port) ||
        !p.port ||
        !p.allowed.length ||
        !p.allowed.every(prefix) ||
        !p.address ||
        !/^[a-zA-Z0-9.:_-]+$/.test(p.address) ||
        !key.test(p.publicKey) ||
        (p.preSharedKey !== undefined && !key.test(p.preSharedKey)),
    )
  )
    throw Error("INVALID_FIELD");
}
