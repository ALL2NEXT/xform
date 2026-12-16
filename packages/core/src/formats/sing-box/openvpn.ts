import { effectiveCore } from "../../capabilities/cores/versions.js";
import { resolveFeature } from "../../capabilities/resolver.js";
import { list, str } from "../../codecs/values.js";
import type { EndpointNodeIR } from "../../model/endpoints.js";
import type { OpenVpnClient } from "../../model/openvpn.js";
import type { Base } from "../../model/provenance.js";
import type { TargetSpec } from "../../model/target.js";
import type { Obj } from "../../model/value.js";
import { validateOpenVpnClient } from "../../validation/openvpn.js";
import { Reader } from "../shared/reader.js";

export function decodeOpenVpn(raw: unknown, b: Base): EndpointNodeIR {
  const r = new Reader(raw, b, "sing-box");
  r.take("type", "protocol");
  b.name = r.text("tag", "name") ?? b.id;
  const system = r.flag("system"),
    mode = r.text("mode"),
    noPull = r.flag("route_no_pull");
  const tls = r.child("tls"),
    network = r.text("network"),
    tlsMin = tls.text("version_min");
  const verify = tls.text("remote_certificate_tls");
  if (
    (mode !== undefined && mode !== "tls") ||
    system === true ||
    noPull !== true ||
    verify !== "server" ||
    (network !== "tcp" && network !== "udp") ||
    (tlsMin !== "1.2" && tlsMin !== "1.3")
  )
    throw Error("FIELD_UNREPRESENTABLE");
  const certificate = tls.take("certificate", "client.ca");
  const ca =
    typeof certificate === "string"
      ? certificate
      : list(certificate).map(str).join("\n");
  const client: OpenVpnClient = {
    server: str(r.text("server", "client.server")),
    port: r.num("server_port", "client.port") ?? 0,
    network,
    tlsMin,
    ca: ca.trim(),
    dataCiphers: list(r.take("data_ciphers", "client.dataCiphers")).map(str),
  };
  validateOpenVpnClient(client);
  tls.finish();
  r.finish();
  return {
    ...b,
    kind: "endpoint",
    protocol: "openvpn",
    client,
    remotes: ["remote " + client.server + " " + client.port],
  };
}

export function encodeOpenVpn(
  client: OpenVpnClient,
  name: string,
  target: TargetSpec,
): Obj {
  const core = effectiveCore(target);
  if (core?.name !== "sing-box") throw Error("VERSION_UNSUPPORTED");
  for (const feature of ["openvpn.endpoint", "openvpn.userspace"]) {
    const state = resolveFeature(core, feature);
    if (state === "unsupported" || state === "removed")
      throw Error("VERSION_UNSUPPORTED");
    if (state !== "source-confirmed")
      throw Error("CORE_BUILD_FEATURE_REQUIRED");
  }
  return {
    type: "openvpn-client",
    tag: name,
    mode: "tls",
    system: false,
    server: client.server,
    server_port: client.port,
    network: client.network,
    route_no_pull: true,
    tls: {
      remote_certificate_tls: "server",
      version_min: client.tlsMin,
      certificate: [client.ca],
    },
    data_ciphers: client.dataCiphers,
  };
}
