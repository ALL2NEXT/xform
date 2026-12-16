import { isIni } from "./formats/ini.js";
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
      const [match, ...args] = str(line).split(",");
      if (
        ![
          "DOMAIN",
          "DOMAIN-SUFFIX",
          "DOMAIN-KEYWORD",
          "IP-CIDR",
          "IP-CIDR6",
          "GEOIP",
          "RULE-SET",
          "MATCH",
        ].includes(match)
      )
        throw Error("PROFILE_LOSS");
      const flags =
        args[args.length - 1] === "no-resolve" ? [str(args.pop())] : [];
      const action = str(args.pop());
      if (args.length !== (match === "MATCH" ? 0 : 1))
        throw Error("PROFILE_LOSS");
      p.rules.push({ match, args, action, flags });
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
      sourceId: p.sourceId,
    });
    return "?";
  };
  for (const n of nodes) n.dependencies = n.dependencies.map(ref);
  for (const g of p.groups) g.members = g.members.map(ref);
  if (p.defaultRoute !== undefined) p.defaultRoute = ref(p.defaultRoute);
  for (const r of p.rules) r.action = ref(r.action);
}
function stable(x: unknown): string {
  if (Array.isArray(x)) return "[" + x.map(stable).join(",") + "]";
  if (x && typeof x === "object")
    return (
      "{" +
      Object.keys(x)
        .sort()
        .filter((k) => obj(x)[k] !== undefined)
        .map((k) => JSON.stringify(k) + ":" + stable(obj(x)[k]))
        .join(",") +
      "}"
    );
  return JSON.stringify(x);
}
export function merge(d: DocumentIR, dedupe: boolean) {
  const ids = new Map<string, string>(),
    keys = new Map<string, string>(),
    names = new Set<string>(),
    counts = new Map<string, number>();
  if (dedupe)
    d.nodes = d.nodes.filter((n) => {
      if (n.kind !== "proxy") return true;
      const {
        id,
        name: _name,
        raw: _raw,
        sourceId: _source,
        origins: _origins,
        ...value
      } = n;
      const key = stable(
          value.protocol === "vless"
            ? { ...value, encryption: value.encryption ?? "none" }
            : value,
        ),
        prior = keys.get(key);
      if (prior) {
        ids.set(id, prior);
        d.duplicateNodes++;
        return false;
      }
      keys.set(key, id);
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
