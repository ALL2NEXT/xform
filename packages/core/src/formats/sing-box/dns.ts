import {
  effectiveCore,
  knownVersion,
} from "../../capabilities/cores/versions.js";
import { supportsFeature } from "../../capabilities/resolver.js";
import {
  ipv4Words,
  ipv6Words,
  endpoint,
  splitEndpoint,
} from "../../codecs/network.js";
import { list, obj, str } from "../../codecs/values.js";
import type { TargetSpec } from "../../model/target.js";
import { keys, port } from "../shared/validate.js";

function address(value: string) {
  const [prefix, rest] = value.includes("://")
    ? value.split("://")
    : ["udp", value];
  if ((prefix !== "udp" && prefix !== "tcp") || !rest)
    throw Error("PROFILE_LOSS");
  if (ipv4Words(rest) || ipv6Words(rest)) return { type: prefix, server: rest };
  const parsed = splitEndpoint(rest);
  if (!parsed || (!ipv4Words(parsed.address) && !ipv6Words(parsed.address)))
    throw Error("PROFILE_LOSS");
  port(parsed.port);
  return { type: prefix, server: parsed.address, server_port: parsed.port };
}

export function migrateDns(
  raw: unknown,
  version: string,
  target: TargetSpec,
  names: ReadonlyMap<string, string>,
) {
  const core = effectiveCore(target);
  if (
    !core ||
    core.name !== "sing-box" ||
    !knownVersion(core.name, core.version) ||
    !knownVersion(core.name, version)
  )
    throw Error("PROFILE_LOSS");
  const dns = obj(raw),
    source = { name: core.name, version };
  keys(dns, ["servers", "final"]);
  const servers = list(dns.servers).map((raw) => {
    const o = obj(raw);
    if (o.type === undefined) {
      keys(o, ["address", "tag", "detour"]);
      if (!supportsFeature(source, "dns.legacy")) throw Error("PROFILE_LOSS");
      if (supportsFeature(core, "dns.legacy")) return o;
      if (o.address === "local" && o.detour === undefined)
        return { type: "local", tag: o.tag };
      if (o.detour === undefined) throw Error("PROFILE_LOSS");
      return { ...address(str(o.address)), tag: o.tag, detour: str(o.detour) };
    }
    keys(o, ["type", "server", "server_port", "tag", "detour"]);
    if (!supportsFeature(source, "dns.typed")) throw Error("PROFILE_LOSS");
    if (supportsFeature(core, "dns.typed")) return o;
    if (
      o.type === "local" &&
      o.detour === undefined &&
      o.server === undefined &&
      o.server_port === undefined
    )
      return { address: "local", tag: o.tag };
    const server = str(o.server);
    if (
      (o.type !== "udp" && o.type !== "tcp") ||
      (!ipv4Words(server) && !ipv6Words(server)) ||
      o.detour === undefined
    )
      throw Error("PROFILE_LOSS");
    const suffix =
      o.server_port === undefined
        ? server
        : endpoint(server, Number(o.server_port));
    if (o.server_port !== undefined) port(o.server_port);
    if (![...names.values()].includes(str(o.detour)))
      throw Error("REFERENCE_DANGLING");
    return {
      address: o.type + "://" + suffix,
      tag: o.tag,
      detour: str(o.detour),
    };
  });
  return { ...dns, servers };
}
