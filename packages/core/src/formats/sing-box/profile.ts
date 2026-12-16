import { effectiveCore } from "../../capabilities/cores/versions.js";
import { supportsFeature } from "../../capabilities/resolver.js";
import { list, obj, str } from "../../codecs/values.js";
import { type Diagnostic, issue } from "../../diagnostics/diagnostic.js";
import type { ProfileIR } from "../../model/profile.js";
import type { Obj } from "../../model/value.js";
import type { ProfileContext } from "../contract.js";
import { migrateDns } from "./dns.js";
import {
  groupsAvailable,
  localSettings,
  routeRules,
} from "../shared/policy.js";

const fields: Record<string, string> = {
  domain: "DOMAIN",
  domain_keyword: "DOMAIN-KEYWORD",
};
export const isGroup = (row: unknown) =>
  !!row &&
  typeof row === "object" &&
  ["selector", "urltest"].includes(String((row as Obj).type));

export function readProfile(
  p: ProfileIR,
  root: Obj,
  diagnostics: Diagnostic[],
) {
  const {
    outbounds,
    endpoints: _endpoints,
    dns,
    inbounds,
    route: rawRoute,
    ...extensions
  } = root;
  p.dns = dns;
  p.inbounds = inbounds;
  p.extensions = extensions;
  for (const row of list(outbounds ?? []).filter(isGroup)) {
    const { type, tag, outbounds, ...options } = obj(row);
    if (
      typeof tag !== "string" ||
      !Array.isArray(outbounds) ||
      outbounds.some((v) => typeof v !== "string")
    ) {
      p.extensions.invalidGroup = row;
      diagnostics.push({
        ...issue("PROFILE_LOSS"),
        stage: "profile",
        sourceId: p.sourceId,
      });
      continue;
    }
    p.groups.push({
      id: p.id + "g" + p.groups.length,
      name: tag,
      type: type === "selector" ? "select" : "urltest",
      members: outbounds as string[],
      options,
    });
  }
  if (rawRoute === undefined) return;
  const { final, rule_set, rules, ...route } = obj(rawRoute);
  if (Object.keys(route).length) p.extensions.route = route;
  if (final !== undefined) p.defaultRoute = str(final);
  p.ruleSets = list(rule_set ?? []).map((raw, i) => ({
    id: p.id + "r" + i,
    name: str(obj(raw).tag),
    raw,
  }));
  for (const raw of list(rules ?? [])) {
    const { outbound, action, ...rest } = obj(raw);
    const keys = Object.keys(rest),
      key = keys[0];
    if (
      keys.length !== 1 ||
      !Object.prototype.hasOwnProperty.call(fields, key) ||
      (action !== undefined && action !== "route")
    )
      throw Error("PROFILE_LOSS");
    const args =
      typeof rest[key] === "string"
        ? [str(rest[key])]
        : list(rest[key]).map(str);
    if (!args.length) throw Error("PROFILE_LOSS");
    p.rules.push({
      match: fields[key],
      sourceFormat: p.format,
      raw,
      predicate: {
        op: "match",
        field: fields[key],
        values: args,
        noResolve: false,
      },
      action: str(outbound),
      args,
      flags: [],
    });
  }
}

export function writeProfile(p: ProfileIR, context: ProfileContext): Obj {
  const config = localSettings(p, context, (dns, version, target) =>
    migrateDns(dns, version, target, context.names),
  );
  if (p.groups.length && groupsAvailable(p, context)) {
    if (p.groups.some((g) => g.type !== "select" && g.type !== "urltest"))
      context.loss("PROFILE_LOSS", "groups");
    else
      config.outbounds = p.groups.map((g) => ({
        ...g.options,
        type: g.type === "select" ? "selector" : "urltest",
        tag: g.name,
        outbounds: g.members.map((id) => context.names.get(id)),
      }));
  }
  const rules = routeRules(p, context);
  if (!rules.length) return config;
  const last = rules[rules.length - 1];
  const final =
    last.predicate?.op === "all" || (!last.predicate && last.match === "MATCH")
      ? context.names.get(rules.pop()?.action ?? "")
      : undefined;
  const action = supportsFeature(effectiveCore(context.target), "route.action")
    ? "route"
    : undefined;
  const nativeRules: Obj[] = [];
  for (const r of rules) {
    const predicate = r.predicate;
    const match = predicate?.op === "match" ? predicate.field : r.match;
    const values = predicate?.op === "match" ? predicate.values : r.args;
    const key = Object.keys(fields).find((k) => fields[k] === match);
    if (
      !key ||
      (predicate && predicate.op !== "match") ||
      (predicate?.op === "match" ? predicate.noResolve : r.flags.length)
    ) {
      context.loss("PROFILE_LOSS", "rules");
      return config;
    }
    nativeRules.push({
      [key]: values,
      action,
      outbound: context.names.get(r.action),
    });
  }
  config.route = { final, rules: nativeRules };
  return config;
}
