import type { OpenVpnClient } from "../../model/openvpn.js";
import { validateOpenVpnClient } from "../../validation/openvpn.js";

type Directive = { key: string; value: string; category: string };

export function decodeClient(rows: Directive[]): OpenVpnClient | undefined {
  const values = new Map(rows.map((r) => [r.key, r]));
  if (
    values.size !== rows.length ||
    rows.some((r) => r.category === "resource" || r.category === "active")
  )
    return;
  const required = [
    "client",
    "dev",
    "proto",
    "remote",
    "route-nopull",
    "remote-cert-tls",
    "data-ciphers",
    "tls-version-min",
    "ca",
  ];
  if (
    rows.length !== required.length ||
    required.some((key) => !values.has(key))
  )
    return;
  if (
    values.get("client")?.value !== "" ||
    values.get("dev")?.value !== "tun" ||
    values.get("route-nopull")?.value !== "" ||
    values.get("remote-cert-tls")?.value !== "server" ||
    values.get("ca")?.category !== "inline"
  )
    return;
  const remote = values.get("remote")?.value.split(/\s+/) ?? [];
  if (remote.length !== 2 || !/^\d+$/.test(remote[1])) return;
  const proto = values.get("proto")?.value,
    tlsMin = values.get("tls-version-min")?.value;
  if (
    (proto !== "udp" && proto !== "tcp-client") ||
    (tlsMin !== "1.2" && tlsMin !== "1.3")
  )
    return;
  const client: OpenVpnClient = {
    server: remote[0],
    port: Number(remote[1]),
    network: proto === "tcp-client" ? "tcp" : "udp",
    ca: values.get("ca")?.value.trim() ?? "",
    tlsMin,
    dataCiphers: values.get("data-ciphers")?.value.split(":") ?? [],
  };
  try {
    validateOpenVpnClient(client);
  } catch {
    return;
  }
  return client;
}

export function encodeClient(client: OpenVpnClient) {
  return [
    "client",
    "dev tun",
    "proto " + (client.network === "tcp" ? "tcp-client" : "udp"),
    "remote " + client.server + " " + client.port,
    "route-nopull",
    "remote-cert-tls server",
    "tls-version-min " + client.tlsMin,
    "data-ciphers " + client.dataCiphers.join(":"),
    "<ca>",
    client.ca,
    "</ca>",
  ].join("\n");
}
