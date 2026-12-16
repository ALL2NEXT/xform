import { rulePredicate } from "../../model/predicates.js";
import {
  compareVersion,
  effectiveCore,
  knownVersion,
} from "../../capabilities/cores/versions.js";
import type { Predicate, ProfileIR } from "../../model/profile.js";
import type { Obj } from "../../model/value.js";
import type { ProfileContext } from "../contract.js";

export function usesExternal(rule?: Predicate): boolean {
  if (!rule || rule.op === "all") return false;
  return rule.op === "match"
    ? rule.field === "RULE-SET"
    : rule.terms.some(usesExternal);
}

export function routeRules(p: ProfileIR, context: ProfileContext) {
  const rules = [...p.rules];
  if (p.defaultRoute !== undefined)
    rules.push({
      match: "MATCH",
      args: [],
      flags: [],
      action: p.defaultRoute,
      predicate: { op: "all" },
    });
  if (
    rules.length &&
    p.format !== context.target.format &&
    rulePredicate(rules[rules.length - 1])?.op !== "all"
  ) {
    context.loss("PROFILE_LOSS", "rules.default");
    return [];
  }
  if (
    rules.some(
      (r) =>
        !context.available(r.action) ||
        r.match === "RULE-SET" ||
        usesExternal(r.predicate),
    )
  ) {
    context.loss("PROFILE_LOSS", "rules");
    return [];
  }
  return rules;
}

export function groupsAvailable(p: ProfileIR, context: ProfileContext) {
  const valid = p.groups.every(
    (g) =>
      context.available(g.id) &&
      (p.format === context.target.format ||
        (!Object.keys(g.options).length && g.type === "select")) &&
      !("default" in g.options) &&
      !("use" in g.options),
  );
  if (!valid) context.loss("PROFILE_LOSS", "groups");
  return valid;
}

export function localSettings(
  p: ProfileIR,
  context: ProfileContext,
  migrateDns?: (
    dns: unknown,
    sourceVersion: string,
    target: ProfileContext["target"],
  ) => unknown,
): Obj {
  const config: Obj = {};
  const core = effectiveCore(context.target);
  const sourceVersion = context.sourceVersion ?? p.sourceVersion;
  const sameFormat =
    p.format === context.target.format && core?.name === p.format;
  const sameVersion =
    sameFormat &&
    sourceVersion !== undefined &&
    knownVersion(core.name, core.version) &&
    compareVersion(sourceVersion, core.version) === 0;

  if (Object.keys(p.extensions).length || p.ruleSets.length)
    context.loss("PROFILE_LOSS", "profiles.extensions");
  if (p.inbounds !== undefined) {
    if (!sameVersion) context.loss("PROFILE_LOSS", "profiles.extensions");
    else config.inbounds = p.inbounds;
  }
  if (p.dns !== undefined) {
    if (sameVersion) config.dns = p.dns;
    else if (sameFormat && sourceVersion && migrateDns) {
      try {
        config.dns = migrateDns(p.dns, sourceVersion, context.target);
      } catch {
        context.loss("PROFILE_LOSS", "profiles.dns");
      }
    } else context.loss("PROFILE_LOSS", "profiles.extensions");
  }
  return config;
}
