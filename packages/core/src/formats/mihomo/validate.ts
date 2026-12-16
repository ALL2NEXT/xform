import { requireValue as must } from "../../codecs/objects.js";
import { list, obj, str } from "../../codecs/values.js";
import type { Obj } from "../../model/value.js";
import { References } from "../../validation/references.js";
import { usesExternal } from "../shared/policy.js";
import { keys, port } from "../shared/validate.js";
import { readRule } from "./rules.js";

export const builtins = ["DIRECT", "REJECT"] as const;

export function validateOutput(config: Obj) {
  keys(config, [
    "proxies",
    "mixed-port",
    "allow-lan",
    "log-level",
    "rules",
    "proxy-groups",
    "dns",
  ]);
  const refs = new References(builtins, ["GLOBAL"]);
  for (const raw of list(config.proxies)) {
    const o = obj(raw);
    refs.add(
      str(o.name),
      o["dialer-proxy"] === undefined ? [] : [str(o["dialer-proxy"])],
    );
  }
  for (const raw of list(config["proxy-groups"] ?? [])) {
    const o = obj(raw),
      members = list(o.proxies).map(str);
    must(members.length, "GROUP_EMPTY");
    keys(o, [
      "name",
      "type",
      "proxies",
      "url",
      "interval",
      "tolerance",
      "lazy",
      "strategy",
      "timeout",
      "max-failed-times",
    ]);
    must(
      ["select", "fallback", "load-balance", "url-test"].includes(str(o.type)),
    );
    refs.add(str(o.name), members);
  }
  if (config["log-level"] !== undefined) str(config["log-level"]);
  if (config["mixed-port"] !== undefined) port(config["mixed-port"]);
  must(config["allow-lan"] === undefined || config["allow-lan"] === false);
  for (const raw of list(config.rules ?? [])) {
    const rule = readRule(str(raw));
    must(!usesExternal(rule.predicate), "REFERENCE_DANGLING");
    refs.requireOutbound(rule.action);
  }
  if (config.dns !== undefined) {
    const dns = obj(config.dns);
    keys(dns, ["enable", "nameserver"]);
    must(typeof dns.enable === "boolean");
    list(dns.nameserver).forEach(str);
  }
  refs.validate();
}
