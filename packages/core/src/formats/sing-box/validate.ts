import { effectiveCore } from "../../capabilities/cores/versions.js";
import { resolveFeature } from "../../capabilities/resolver.js";
import { requireValue as must } from "../../codecs/objects.js";
import { list, obj, str } from "../../codecs/values.js";
import type { TargetSpec } from "../../model/target.js";
import type { Obj } from "../../model/value.js";
import { References } from "../../validation/references.js";
import { keys, port } from "../shared/validate.js";

export function validateOutput(config: Obj, target: TargetSpec) {
  keys(config, ["outbounds", "endpoints", "inbounds", "route", "dns", "log"]);
  const core = effectiveCore(target),
    refs = new References();
  for (const raw of [
    ...list(config.outbounds),
    ...list(config.endpoints ?? []),
  ]) {
    const o = obj(raw),
      id = str(o.tag);
    if (o.outbounds !== undefined) {
      const members = list(o.outbounds).map(str);
      must(members.length, "GROUP_EMPTY");
      keys(o, [
        "type",
        "tag",
        "outbounds",
        "url",
        "interval",
        "tolerance",
        "idle_timeout",
        "interrupt_exist_connections",
        "default",
      ]);
      must(["selector", "urltest"].includes(str(o.type)));
      if (o.default !== undefined)
        must(members.includes(str(o.default)), "REFERENCE_DANGLING");
      refs.add(id, members);
    } else refs.add(id, o.detour === undefined ? [] : [str(o.detour)]);
  }
  if (config.log !== undefined)
    keys(obj(config.log), ["level", "disabled", "timestamp"]);
  for (const raw of list(config.inbounds ?? [])) {
    const o = obj(raw);
    keys(o, ["listen", "listen_port", "type", "tag"]);
    must(o.listen === "127.0.0.1" || o.listen === "::1");
    port(o.listen_port);
    must(["mixed", "http", "socks"].includes(str(o.type)));
    if (o.tag !== undefined) refs.addInbound(str(o.tag));
  }
  const route = obj(config.route ?? {});
  keys(route, ["rules", "final"]);
  if (route.final !== undefined) refs.requireOutbound(str(route.final));
  for (const raw of list(route.rules ?? [])) {
    const r = obj(raw);
    keys(r, ["domain", "domain_keyword", "outbound", "action", "inbound"]);
    refs.requireOutbound(str(r.outbound));
    for (const key of ["domain", "domain_keyword"])
      if (r[key] !== undefined) checkList(r[key]);
    if (r.inbound !== undefined)
      checkList(r.inbound).forEach((id) => {
        refs.requireInbound(id);
      });
    if (r.action !== undefined)
      must(
        r.action === "route" &&
          resolveFeature(core, "route.action") !== "unsupported",
        "FIELD_UNREPRESENTABLE",
      );
  }
  if (config.dns !== undefined) {
    const dns = obj(config.dns),
      servers = new Set<string>();
    keys(dns, ["servers", "final"]);
    for (const raw of list(dns.servers)) {
      const o = obj(raw);
      if (o.detour !== undefined) refs.requireOutbound(str(o.detour));
      if (o.tag !== undefined) {
        const tag = str(o.tag);
        must(!servers.has(tag), "FIELD_CONFLICT");
        servers.add(tag);
      }
      if (o.type !== undefined) {
        keys(o, ["type", "server", "server_port", "tag", "detour"]);
        must(
          resolveFeature(core, "dns.typed") !== "unsupported",
          "FIELD_UNREPRESENTABLE",
        );
        must(["udp", "tcp", "tls", "https", "local"].includes(str(o.type)));
        if (o.type !== "local") str(o.server);
        else
          must(
            o.server === undefined &&
              o.server_port === undefined &&
              o.detour === undefined,
            "FIELD_UNREPRESENTABLE",
          );
        if (o.server_port !== undefined) port(o.server_port);
      } else {
        keys(o, ["address", "tag", "detour"]);
        must(
          resolveFeature(core, "dns.legacy") !== "removed",
          "FIELD_UNREPRESENTABLE",
        );
        str(o.address);
      }
    }
    if (dns.final !== undefined)
      must(servers.has(str(dns.final)), "REFERENCE_DANGLING");
  }
  refs.validate();
}
function checkList(value: unknown) {
  const items = typeof value === "string" ? [value] : list(value).map(str);
  must(items.length && items.every(Boolean));
  return items;
}
