import { requireValue as must } from "./boundary.js";
import { external, readRule } from "./ir/rules.js";
import { type FormatId, list, type Obj, obj, str } from "./ir.js";

function keys(o: Obj, allowed: string[]) {
  must(
    Object.keys(o).every((k) => allowed.includes(k)),
    "FIELD_UNREPRESENTABLE",
  );
}
function port(v: unknown) {
  must(typeof v === "number" && Number.isInteger(v) && v > 0 && v < 65536);
}
// Deliberately small set of inert, locally checkable profile components.
export function checkFinal(
  f: FormatId,
  config: Obj,
  values: (Obj | string)[],
  endpoints: Obj[],
  version?: string,
) {
  const m = f === "mihomo",
    sing = f === "sing-box";
  keys(
    config,
    m
      ? ["mixed-port", "allow-lan", "log-level", "rules", "proxy-groups", "dns"]
      : sing
        ? ["inbounds", "route", "dns", "log"]
        : ["inbounds", "routing", "log"],
  );
  const tags = new Set<string>(),
    graph = new Map<string, string[]>(),
    refs: string[] = [];
  function add(name: unknown) {
    const tag = str(name);
    must(
      tag &&
        !tags.has(tag) &&
        !(m && ["DIRECT", "REJECT", "GLOBAL"].includes(tag)),
      "FIELD_CONFLICT",
    );
    tags.add(tag);
    return tag;
  }
  for (const row of [
    ...values,
    ...endpoints,
    ...list(config["proxy-groups"] ?? []),
  ]) {
    const o = obj(row),
      id = add(m ? o.name : o.tag);
    const members = m ? o.proxies : o.outbounds;
    if (members !== undefined) {
      must(list(members).length, "GROUP_EMPTY");
      keys(
        o,
        m
          ? [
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
            ]
          : [
              "type",
              "tag",
              "outbounds",
              "url",
              "interval",
              "tolerance",
              "idle_timeout",
              "interrupt_exist_connections",
              "default",
            ],
      );
      must(
        (m
          ? ["select", "fallback", "load-balance", "url-test"]
          : ["selector", "urltest"]
        ).includes(str(o.type)),
      );
      if (o.default !== undefined)
        must(list(members).includes(o.default), "REFERENCE_DANGLING");
      graph.set(id, list(members).map(str));
    } else {
      const dep = m
        ? o["dialer-proxy"]
        : sing
          ? o.detour
          : obj(obj(o.streamSettings ?? {}).sockopt ?? {}).dialerProxy;
      graph.set(id, dep === undefined ? [] : [str(dep)]);
    }
  }
  function exists(id: string) {
    must(
      tags.has(id) || (m && ["DIRECT", "REJECT"].includes(id)),
      "REFERENCE_DANGLING",
    );
  }
  const active = new Set<string>(),
    done = new Set<string>();
  function visit(id: string) {
    exists(id);
    if (done.has(id)) return;
    must(!active.has(id), "DEPENDENCY_CYCLE");
    must(active.size < 128, "DECODE_LIMIT_EXCEEDED");
    active.add(id);
    for (const ref of graph.get(id) ?? []) visit(ref);
    active.delete(id);
    done.add(id);
  }
  for (const id of tags) visit(id);
  if (config["log-level"] !== undefined) str(config["log-level"]);
  if (config.log !== undefined)
    keys(
      obj(config.log),
      sing ? ["level", "disabled", "timestamp"] : ["loglevel"],
    );
  if (config["mixed-port"] !== undefined) port(config["mixed-port"]);
  must(config["allow-lan"] === undefined || config["allow-lan"] === false);
  const inbound = new Set<string>();
  for (const raw of list(config.inbounds ?? [])) {
    const o = obj(raw);
    keys(
      o,
      sing
        ? ["listen", "listen_port", "type", "tag"]
        : ["listen", "port", "protocol", "settings", "tag"],
    );
    must(o.listen === "127.0.0.1" || o.listen === "::1");
    port(sing ? o.listen_port : o.port);
    must(["mixed", "http", "socks"].includes(str(sing ? o.type : o.protocol)));
    if (o.settings !== undefined) {
      keys(obj(o.settings), ["auth"]);
      must(obj(o.settings).auth === "noauth");
    }
    if (o.tag !== undefined) {
      const id = str(o.tag);
      must(!inbound.has(id) && !tags.has(id), "FIELD_CONFLICT");
      inbound.add(id);
    }
  }
  if (m) {
    for (const raw of list(config.rules ?? [])) {
      const r = readRule(str(raw));
      must(!external(r.predicate), "REFERENCE_DANGLING");
      refs.push(r.action);
    }
  } else {
    const route = obj(config[sing ? "route" : "routing"] ?? {});
    keys(route, sing ? ["rules", "final"] : ["rules"]);
    if (route.final !== undefined) refs.push(str(route.final));
    for (const raw of list(route.rules ?? [])) {
      const r = obj(raw);
      keys(
        r,
        sing
          ? ["domain", "domain_keyword", "outbound", "action", "inbound"]
          : ["type", "domain", "outboundTag", "inboundTag"],
      );
      refs.push(str(sing ? r.outbound : r.outboundTag));
      const ins = sing ? r.inbound : r.inboundTag;
      if (ins !== undefined)
        for (const v of typeof ins === "string" ? [ins] : list(ins))
          must(inbound.has(str(v)), "REFERENCE_DANGLING");
      if (r.action !== undefined) must(r.action === "route");
    }
  }
  if (config.dns !== undefined) {
    const dns = obj(config.dns);
    if (m) {
      keys(dns, ["enable", "nameserver"]);
      must(typeof dns.enable === "boolean");
      list(dns.nameserver).forEach(str);
    } else {
      keys(dns, ["servers", "final"]);
      const servers = new Set<string>();
      for (const raw of list(dns.servers)) {
        const o = obj(raw);
        if (o.type !== undefined && version)
          must(!/^v?1\.(10|11)\./.test(version), "FIELD_UNREPRESENTABLE");
        keys(o, ["type", "server", "server_port", "address", "tag", "detour"]);
        if (o.detour !== undefined) refs.push(str(o.detour));
        if (o.tag !== undefined) {
          const tag = str(o.tag);
          must(!servers.has(tag), "FIELD_CONFLICT");
          servers.add(tag);
        }
        if (o.type !== undefined) {
          must(["udp", "tcp", "tls", "https", "local"].includes(str(o.type)));
          if (o.type !== "local") str(o.server);
        } else str(o.address);
        if (o.server_port !== undefined) port(o.server_port);
      }
      if (dns.final !== undefined)
        must(servers.has(str(dns.final)), "REFERENCE_DANGLING");
    }
  }
  refs.forEach(exists);
}
