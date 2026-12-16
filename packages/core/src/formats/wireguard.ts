import {
  type Base,
  type EndpointNodeIR,
  int,
  list,
  type Obj,
  obj,
  str,
  type TargetSpec,
  type WireGuard,
} from "../ir.js";

const items = (v: unknown) =>
  typeof v === "string"
    ? v.split(",").map((s) => s.trim())
    : list(v ?? []).map(str);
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
export function readWG(raw: string | Obj, b: Base): Base & WireGuard {
  const conf = typeof raw === "string";
  const parts = conf ? raw.split(/^\[Peer\][^\n]*$/im) : [];
  const local = conf ? fields(parts.shift() ?? "") : { ...raw };
  const legacy = "local_address" in local;
  let peerIndex = -1;
  function read(o: Obj, k: string, alt: string) {
    const key = conf ? k : alt,
      v = o[key];
    if (v !== undefined) {
      const prefix = peerIndex < 0 ? "" : "peers[" + peerIndex + "].";
      const labels: Record<string, string> = {
        Address: "addresses",
        PrivateKey: "privateKey",
        ListenPort: "listenPort",
        MTU: "mtu",
        AllowedIPs: "allowed",
        Endpoint: "address",
        PublicKey: "publicKey",
        PresharedKey: "preSharedKey",
        PersistentKeepalive: "keepalive",
        tag: "name",
        server: "address",
        server_port: "port",
      };
      const field = prefix + (labels[k || alt] ?? alt);
      b.origins.push({
        sourceId: b.sourceId,
        format: conf ? "wireguard" : "sing-box",
        path: prefix + key,
        field,
        raw: v,
        rule: "wireguard." + key,
      });
      if (key === "Endpoint")
        b.origins.push({
          sourceId: b.sourceId,
          format: "wireguard",
          path: prefix + key,
          field: prefix + "port",
          raw: v,
          rule: "wireguard.Endpoint",
        });
    }
    delete o[key];
    return v;
  }
  const text = (o: Obj, k: string, a: string) => {
    const v = read(o, k, a);
    return v === undefined ? undefined : str(v);
  };
  const number = (o: Obj, k: string, a: string) => {
    const v = read(o, k, a);
    return v === undefined ? undefined : int(v);
  };
  if (!conf) {
    b.name = text(local, "", "tag") ?? b.id;
    delete local.type;
  }
  const rows = conf
    ? parts.map(fields)
    : list(local.peers ?? []).map((v) => ({ ...obj(v) }));
  delete local.peers;
  const peers = rows.map((o, i) => {
    peerIndex = i;
    let address: string | undefined, port: number | undefined;
    if (conf) {
      const endpoint = text(o, "Endpoint", "");
      if (endpoint) {
        const match = /^(?:\[([^\]]+)\]|([^:]+)):(\d+)$/.exec(endpoint);
        if (match) {
          address = match[1] ?? match[2];
          port = int(match[3]);
        } else b.extensions["peers." + i + ".Endpoint"] = endpoint;
      }
    } else {
      address = text(o, "", legacy ? "server" : "address");
      port = number(o, "", legacy ? "server_port" : "port");
    }
    const peer = {
      address,
      port,
      publicKey: text(o, "PublicKey", "public_key") ?? "",
      preSharedKey: text(o, "PresharedKey", "pre_shared_key"),
      allowed: items(read(o, "AllowedIPs", "allowed_ips")),
      keepalive: number(
        o,
        "PersistentKeepalive",
        "persistent_keepalive_interval",
      ),
    };
    for (const [k, v] of Object.entries(o))
      b.extensions["peers." + i + "." + k] = v;
    return peer;
  });
  peerIndex = -1;
  const data = {
    privateKey: text(local, "PrivateKey", "private_key") ?? "",
    addresses: items(
      read(local, "Address", legacy ? "local_address" : "address"),
    ),
    listenPort: number(local, "ListenPort", "listen_port"),
    mtu: number(local, "MTU", "mtu"),
  };
  for (const [k, v] of Object.entries(local)) b.extensions[k] = v;
  return { ...b, ...data, protocol: "wireguard", kind: "endpoint", peers };
}
export function writeWG(
  n: Extract<EndpointNodeIR, { protocol: "wireguard" }>,
  target: TargetSpec,
) {
  const conf = target.format === "wireguard";
  if (!conf && target.format !== "sing-box")
    throw Error("PROTOCOL_UNSUPPORTED");
  if (
    !conf &&
    (target.core?.name !== "sing-box" ||
      !/^v?1\.(?:10|11|12)\.(?:0|[1-9]\d{0,4})$/.test(target.core.version))
  )
    throw Error("CORE_CAPABILITY_UNKNOWN");
  const legacy = !conf && /^v?1\.10\./.test(target.core?.version ?? "");
  if (Object.keys(n.extensions).length) throw Error("FIELD_UNREPRESENTABLE");
  if (
    legacy &&
    (n.listenPort !== undefined ||
      n.peers.some((p) => p.keepalive !== undefined))
  )
    throw Error("VERSION_UNSUPPORTED");
  const bounded = (v: number | undefined) =>
    v === undefined || (Number.isInteger(v) && v >= 0 && v <= 65535);
  const prefix = (value: string) =>
    /^[a-f0-9:.]+\/\d{1,3}$/i.test(value) &&
    Number(value.split("/")[1]) <= (value.includes(":") ? 128 : 32);
  if (
    !bounded(n.listenPort) ||
    !bounded(n.mtu) ||
    !n.addresses.every(prefix) ||
    n.peers.some(
      (p) =>
        !bounded(p.keepalive) ||
        !bounded(p.port) ||
        !p.allowed.every(prefix) ||
        !p.address ||
        !/^[a-zA-Z0-9.:_-]+$/.test(p.address),
    )
  )
    throw Error("INVALID_FIELD");
  const key = /^[A-Za-z0-9+/]{43}=$/;
  if (
    !key.test(n.privateKey) ||
    !n.addresses.length ||
    !n.peers.length ||
    n.peers.some(
      (p) =>
        !key.test(p.publicKey) ||
        !p.allowed.length ||
        !p.address ||
        !p.port ||
        p.port > 65535 ||
        (p.preSharedKey !== undefined && !key.test(p.preSharedKey)),
    )
  )
    throw Error("INVALID_FIELD");
  if (conf) {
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
    return { legacy: true as const, row: lines.join("\n") };
  }
  return {
    legacy,
    row: {
      type: "wireguard",
      tag: n.name,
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
    },
  };
}
