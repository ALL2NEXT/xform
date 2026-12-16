import { list, obj, str } from "../../codecs/values.js";
import type { ProfileIR } from "../../model/profile.js";
import type { Obj } from "../../model/value.js";
import type { ProfileContext } from "../contract.js";
import { localSettings, routeRules } from "../shared/policy.js";

export function readProfile(p: ProfileIR, root: Obj) {
  const { outbounds: _outbounds, inbounds, routing, ...extensions } = root;
  p.inbounds = inbounds;
  p.extensions = extensions;
  if (routing === undefined) return;
  const { rules, ...rest } = obj(routing);
  if (Object.keys(rest).length) p.extensions.routing = rest;
  const rows = list(rules ?? []);
  for (const [i, raw] of rows.entries()) {
    const { type, domain, network, outboundTag, ...unknown } = obj(raw);
    if ((type !== undefined && type !== "field") || Object.keys(unknown).length)
      throw Error("PROFILE_LOSS");
    const action = str(outboundTag);
    if (
      network === "tcp,udp" &&
      domain === undefined &&
      i === rows.length - 1
    ) {
      p.defaultRoute = action;
      continue;
    }
    if (network !== undefined) throw Error("PROFILE_LOSS");
    const items = list(domain).map(str);
    if (!items.length) throw Error("PROFILE_LOSS");
    const match = items.every((v) => v.startsWith("full:"))
      ? "DOMAIN"
      : items.every((v) => v.startsWith("keyword:"))
        ? "DOMAIN-KEYWORD"
        : undefined;
    if (!match) throw Error("PROFILE_LOSS");
    const args = items.map((v) => v.slice(v.indexOf(":") + 1));
    p.rules.push({
      match,
      args,
      action,
      flags: [],
      raw,
      sourceFormat: p.format,
      predicate: { op: "match", field: match, values: args, noResolve: false },
    });
  }
}

export function writeProfile(p: ProfileIR, context: ProfileContext): Obj {
  const config = localSettings(p, context);
  if (p.groups.length) context.loss("PROFILE_LOSS", "groups");
  const rules: Obj[] = [];
  const source = routeRules(p, context);
  for (const [i, r] of source.entries()) {
    const outboundTag = context.names.get(r.action),
      predicate = r.predicate;
    if (
      (predicate?.op === "all" || (!predicate && r.match === "MATCH")) &&
      i === source.length - 1
    ) {
      rules.push({ type: "field", network: "tcp,udp", outboundTag });
      continue;
    }
    const match = predicate?.op === "match" ? predicate.field : r.match;
    const values = predicate?.op === "match" ? predicate.values : r.args;
    const prefix =
      match === "DOMAIN"
        ? "full:"
        : match === "DOMAIN-KEYWORD"
          ? "keyword:"
          : undefined;
    if (
      !prefix ||
      !values.length ||
      (predicate && predicate.op !== "match") ||
      (predicate?.op === "match" ? predicate.noResolve : r.flags.length)
    ) {
      context.loss("PROFILE_LOSS", "rules");
      return config;
    }
    rules.push({
      type: "field",
      domain: values.map((v) => prefix + v),
      outboundTag,
    });
  }
  if (rules.length) config.routing = { rules };
  return config;
}
