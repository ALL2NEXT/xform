import { isIni } from "./formats/ini.js";
import { readRule } from "./ir/rules.js";
import {
  type DocumentIR,
  type GroupIR,
  issue,
  list,
  type NodeIR,
  type Obj,
  obj,
  type ProfileIR,
  str,
} from "./ir.js";
import { semanticKeys } from "./semantic.js";
export function extract(p: ProfileIR, o: Obj, nodes: NodeIR[]) {
  const m = p.format === "mihomo";
  const root = { ...o };
  delete root[m || isIni(p.format) ? "proxies" : "outbounds"];
  if (!m) delete root.endpoints;
  p.extensions = root;
  if (m || p.format === "sing-box") {
    p.dns = root.dns;
    delete root.dns;
  }
  if (!m) {
    p.inbounds = root.inbounds;
    delete root.inbounds;
  }
  if (m && root["rule-providers"])
    p.ruleSets = Object.entries(obj(root["rule-providers"])).map(
      ([name, raw], i) => ({ id: p.id + "r" + i, name, raw }),
    );
  if (p.format === "sing-box" && root.route !== undefined) {
    const route = { ...obj(root.route) };
    if (route.final !== undefined) {
      p.defaultRoute = str(route.final);
      delete route.final;
    }
    if (route.rule_set)
      p.ruleSets = list(route.rule_set).map((raw, i) => ({
        id: p.id + "r" + i,
        name: str(obj(raw).tag),
        raw,
      }));
    if (route.rules) {
      const fields: Record<string, string> = {
        domain: "DOMAIN",
        domain_keyword: "DOMAIN-KEYWORD",
      };
      for (const raw of list(route.rules)) {
        const { outbound, action, ...rest } = obj(raw);
        const keys = Object.keys(rest),
          key = keys[0];
        if (
          keys.length !== 1 ||
          !Object.keys(fields).includes(key) ||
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
      delete route.rules;
    }
    if (!Object.keys(route).length) delete root.route;
    else root.route = route;
  }
  if (m && root["proxy-groups"]) {
    for (const row of list(root["proxy-groups"])) {
      const { name, type, proxies, ...options } = obj(row);
      if (
        !["select", "url-test", "fallback", "load-balance"].includes(str(type))
      )
        throw Error("PROFILE_LOSS");
      p.groups.push({
        id: p.id + "g" + p.groups.length,
        name: str(name),
        type: type === "url-test" ? "urltest" : (type as GroupIR["type"]),
        members: list(proxies).map(str),
        options,
      });
    }
    delete root["proxy-groups"];
  }
  if (m && root.rules) {
    for (const line of list(root.rules)) {
      p.rules.push(readRule(str(line)));
    }
    delete root.rules;
  }
  p.nodeIds = nodes.map((n) => n.id);
}
export function resolve(p: ProfileIR, nodes: NodeIR[], d: DocumentIR) {
  const names = new Map<string, string>();
  for (const n of [...nodes, ...p.groups])
    names.set(n.name, names.has(n.name) ? "" : n.id);
  const ref = (name: string) => {
    const id = names.get(name);
    if (id) return id;
    if (["DIRECT", "REJECT"].includes(name) && id === undefined)
      return "@" + name;
    d.diagnostics.push({
      ...issue("REFERENCE_DANGLING"),
      stage: "profile",
      sourceId: p.sourceId,
    });
    return "?";
  };
  for (const n of nodes) n.dependencies = n.dependencies.map(ref);
  for (const g of p.groups) g.members = g.members.map(ref);
  if (p.defaultRoute !== undefined) p.defaultRoute = ref(p.defaultRoute);
  for (const r of p.rules) r.action = ref(r.action);
}
export function merge(d: DocumentIR, dedupe: boolean) {
  const ids = new Map<string, string>(),
    keys = new Map<string, NodeIR>(),
    names = new Set<string>(),
    counts = new Map<string, number>();
  const semantics = semanticKeys(d.nodes);
  d.nodes = d.nodes.filter((n) => {
    const key = semantics.get(n.id);
    if (key) n.semanticId = key;
    const provenance = {
      sourceId: n.sourceId,
      name: n.name,
      nodeId: n.id,
      origins: n.origins,
    };
    n.provenance = [provenance];
    if (!key || !dedupe) return true;
    const prior = keys.get(key);
    if (prior) {
      ids.set(n.id, prior.id);
      prior.provenance?.push(provenance);
      d.duplicateNodes++;
      return false;
    }
    keys.set(key, n);
    return true;
  });
  const ref = (id: string) => ids.get(id) ?? id;
  for (const n of [...d.nodes, ...d.profiles.flatMap((p) => p.groups)]) {
    const base = n.name;
    let count = counts.get(base) ?? 1;
    while (names.has(n.name)) n.name = base + " (" + ++count + ")";
    counts.set(base, count);
    names.add(n.name);
  }
  for (const n of d.nodes) n.dependencies = n.dependencies.map(ref);
  for (const p of d.profiles) {
    p.nodeIds = [...new Set(p.nodeIds.map(ref))];
    if (p.defaultRoute !== undefined) p.defaultRoute = ref(p.defaultRoute);
    for (const g of p.groups) g.members = [...new Set(g.members.map(ref))];
    for (const r of p.rules) r.action = ref(r.action);
  }
}
