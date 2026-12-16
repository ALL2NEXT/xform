import { list, obj, str } from "../../codecs/values.js";
import type { GroupIR, ProfileIR } from "../../model/profile.js";
import type { Obj } from "../../model/value.js";
import type { ProfileContext } from "../contract.js";
import {
  groupsAvailable,
  localSettings,
  routeRules,
} from "../shared/policy.js";
import { logical, readRule, renderPredicate } from "./rules.js";

export function readProfile(p: ProfileIR, root: Obj) {
  const {
    proxies: _proxies,
    dns,
    "proxy-groups": groups,
    rules,
    ...extensions
  } = root;
  p.dns = dns;
  p.extensions = extensions;
  if (extensions["rule-providers"])
    p.ruleSets = Object.entries(obj(extensions["rule-providers"])).map(
      ([name, raw], i) => ({ id: p.id + "r" + i, name, raw }),
    );
  for (const row of list(groups ?? [])) {
    const { name, type, proxies, ...options } = obj(row);
    if (!["select", "url-test", "fallback", "load-balance"].includes(str(type)))
      throw Error("PROFILE_LOSS");
    p.groups.push({
      id: p.id + "g" + p.groups.length,
      name: str(name),
      type: type === "url-test" ? "urltest" : (type as GroupIR["type"]),
      members: list(proxies).map(str),
      options,
    });
  }
  p.rules = list(rules ?? []).map((line) => readRule(str(line)));
}

export function writeProfile(p: ProfileIR, context: ProfileContext): Obj {
  const config = localSettings(p, context);
  if (p.groups.length && groupsAvailable(p, context))
    config["proxy-groups"] = p.groups.map((g) => ({
      ...g.options,
      name: g.name,
      type: g.type === "urltest" ? "url-test" : g.type,
      proxies: g.members.map((id) => context.names.get(id)),
    }));
  const rules = routeRules(p, context);
  if (rules.length) {
    if (
      rules.some((r) =>
        [
          ...(logical(r.predicate)
            ? []
            : r.predicate?.op === "match"
              ? r.predicate.values
              : r.args),
          context.names.get(r.action),
        ].some((v) => v?.includes(",")),
      )
    )
      context.loss("PROFILE_LOSS", "rules");
    else
      config.rules = rules.flatMap((r) => {
        const ref = context.names.get(r.action);
        const predicate = r.predicate;
        if (predicate && logical(predicate))
          return [renderPredicate(predicate) + "," + ref];
        if (predicate?.op === "all") return ["MATCH," + ref];
        const values = predicate?.op === "match" ? predicate.values : r.args;
        const flags =
          predicate?.op === "match"
            ? predicate.noResolve
              ? ["no-resolve"]
              : []
            : r.flags;
        return (values.length ? values : [undefined]).map((arg) =>
          [
            predicate?.op === "match" ? predicate.field : r.match,
            ...(arg === undefined ? [] : [arg]),
            ref,
            ...flags,
          ].join(","),
        );
      });
  }
  return config;
}
